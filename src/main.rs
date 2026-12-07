// SPDX-License-Identifier: Apache-2.0

//! CLI entrypoint for `vallum-bastion`.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
#[cfg(unix)]
use vallum_bastion::agent::{
    bind_agent_socket, connect_via_agent, serve_agent_on_listener, AgentConfig, AgentRequest,
};
use vallum_bastion::auth::{
    hint_hex_from_public_line, issue_grant, parse_ca_public_line, verify_grant_token,
    LiveAuthorizer, PolicyPaths,
};
use vallum_bastion::server::{serve_on_listener, Clock, ServeConfig};
use vallum_bastion::transport::{
    dial_bastion, BastionStream, ClientSocket, ConnectOptions, DialConfig, TlsConnectors,
};
use vallum_bastion::vault::{
    derive_identity, generate_seed, load_seed, save_encrypted_seed, save_raw_seed, scrub_bytes,
};
use vallum_bastion::{current_unix_secs, hex_encode, parse_suite};
use vallum_protocol::sans_io::core::handshake::peer_hint;
use vallum_protocol::{PeerIdentity, Suite};

type BoxError = Box<dyn Error + Send + Sync>;

#[derive(Debug, Parser)]
#[command(
    name = "vallum-bastion",
    version,
    about = "Post-RSA Ephemeral Access Bastion"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate a static bastion key pair and print its `vallum1:` public line.
    Keygen(KeygenArgs),
    /// Derive and print the `vallum1:` public line from an existing seed file.
    Pubkey(PubkeyArgs),
    /// Encrypt an existing raw seed file into an Argon2id `"ORGB"` v2 (`orgb2:`) blob.
    EncryptKey(EncryptKeyArgs),
    /// Run a local `0600` Unix-socket key agent holding an unlocked `orgb2:` key in memory.
    #[cfg(unix)]
    Agent(AgentArgs),
    /// Print an OpenSSH `Host` stanza with `ProxyCommand` and `ControlMaster` multiplexing.
    SshConfig(SshConfigArgs),
    /// Manage the Bastion Grant Certificate Authority.
    Ca {
        #[command(subcommand)]
        action: CaCommand,
    },
    /// Issue, verify, or revoke ephemeral `vgrant1:` authorization grants.
    Grant {
        #[command(subcommand)]
        action: GrantCommand,
    },
    /// Run the hardened Post-RSA Bastion relay daemon.
    Serve(ServeArgs),
    /// OpenSSH `ProxyCommand` client mode bridging stdio over Vallum.
    Proxy(ConnectArgs),
    /// Connect to a bastion endpoint, report handshake telemetry, and read upstream banner.
    Probe(ConnectArgs),
}

#[derive(Debug, Args, Default)]
struct PassphraseArgs {
    /// Environment variable holding the passphrase to unlock or create an `orgb2:` key blob.
    #[arg(long)]
    passphrase_env: Option<String>,
    /// File path holding the passphrase (first line trimmed) for an `orgb2:` key blob.
    #[arg(long)]
    passphrase_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct KeygenArgs {
    /// Suite ID in hex (`0006` preferred default, `0007` decaf448+Ed448 opt-in).
    #[arg(long, default_value = "0006")]
    suite: String,
    /// Output seed file path (mode `0600`).
    #[arg(long)]
    out: PathBuf,
    /// Derive a KEM-only (P1) identity without hybrid signatures.
    #[arg(long)]
    kem_only: bool,
    /// Encrypt seed at rest as an `"ORGB"` v2 (`orgb2:`) blob using Argon2id.
    #[arg(long)]
    encrypt: bool,
    #[command(flatten)]
    pass: PassphraseArgs,
}

#[derive(Debug, Args)]
struct PubkeyArgs {
    /// Suite ID in hex (`0006` or `0007`).
    #[arg(long, default_value = "0006")]
    suite: String,
    /// Path to seed or `orgb2:` key file.
    #[arg(long)]
    key: PathBuf,
    /// Derive KEM-only public line.
    #[arg(long)]
    kem_only: bool,
    #[command(flatten)]
    pass: PassphraseArgs,
}

#[derive(Debug, Args)]
struct EncryptKeyArgs {
    /// Input raw 32-byte hex seed file.
    #[arg(long = "in")]
    input: PathBuf,
    /// Output encrypted `orgb2:` file (mode `0600`).
    #[arg(long)]
    out: PathBuf,
    #[command(flatten)]
    pass: PassphraseArgs,
}

#[cfg(unix)]
#[derive(Debug, Args)]
struct AgentArgs {
    /// Path for the `0600` Unix domain socket.
    #[arg(long)]
    socket: PathBuf,
    /// Suite ID in hex (`0006` or `0007`).
    #[arg(long, default_value = "0006")]
    suite: String,
    /// Path to seed or encrypted `orgb2:` key file.
    #[arg(long)]
    key: PathBuf,
    /// Derive KEM-only (P1) identity.
    #[arg(long)]
    kem_only: bool,
    /// Agent lifetime in seconds before auto-lock exit (`0` = no expiry).
    #[arg(long, default_value_t = 28_800)]
    ttl: u64,
    /// Maximum concurrent proxied sessions.
    #[arg(long, default_value_t = 64)]
    max_connections: usize,
    #[command(flatten)]
    pass: PassphraseArgs,
}

#[derive(Debug, Args)]
struct SshConfigArgs {
    /// OpenSSH `Host` alias to emit.
    #[arg(long)]
    host: String,
    /// Remote bastion endpoint (`host:port`).
    #[arg(long)]
    remote: String,
    /// Remote bastion `vallum1:` public key file.
    #[arg(long)]
    server_pub: PathBuf,
    /// Local client seed or `orgb2:` key file (omit when using `--agent-socket`).
    #[arg(long)]
    key: Option<PathBuf>,
    /// Local `vallum-bastion agent` Unix socket path.
    #[arg(long)]
    agent_socket: Option<PathBuf>,
    /// Optional SSH remote username.
    #[arg(long)]
    user: Option<String>,
    /// Optional SSH `IdentityFile` path.
    #[arg(long)]
    identity_file: Option<PathBuf>,
    /// Enable outer TLS (`--tls`) for HTTPS `:443` reverse proxies.
    #[arg(long)]
    tls: bool,
    /// Override TLS SNI server name.
    #[arg(long)]
    tls_sni: Option<String>,
    /// Enable `HTTP/1.1 Upgrade: vallum` (`--http-upgrade-host`).
    #[arg(long)]
    http_upgrade_host: Option<String>,
    /// Path or command name for `vallum-bastion` in `ProxyCommand`.
    #[arg(long, default_value = "vallum-bastion")]
    binary: String,
    /// OpenSSH `ControlPersist` duration (e.g. `10m`).
    #[arg(long, default_value = "10m")]
    control_persist: String,
}

#[derive(Debug, Subcommand)]
enum CaCommand {
    /// Generate a P3-signed CA key pair and print its `vallum1:` public line.
    Init {
        #[arg(long, default_value = "0006")]
        suite: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        encrypt: bool,
        #[command(flatten)]
        pass: PassphraseArgs,
    },
    /// Print the `vallum1:` public line of an existing CA key.
    Pubkey {
        #[arg(long, default_value = "0006")]
        suite: String,
        #[arg(long)]
        key: PathBuf,
        #[command(flatten)]
        pass: PassphraseArgs,
    },
}

#[derive(Debug, Subcommand)]
enum GrantCommand {
    /// Issue a signed ephemeral `vgrant1:` authorization token for a peer.
    Issue {
        #[arg(long, default_value = "0006")]
        suite: String,
        #[arg(long)]
        ca_key: PathBuf,
        /// Path to the subject's `vallum1:` public file.
        #[arg(long)]
        subject: PathBuf,
        /// Identity label recorded in the grant.
        #[arg(long)]
        label: String,
        /// Grant lifetime in seconds.
        #[arg(long, default_value_t = 3600)]
        ttl: u64,
        #[command(flatten)]
        pass: PassphraseArgs,
    },
    /// Verify a `vgrant1:` token file against a CA public file and current wall clock.
    Verify {
        #[arg(long, default_value = "0006")]
        suite: String,
        #[arg(long)]
        ca_pub: PathBuf,
        #[arg(long)]
        grant: PathBuf,
    },
    /// Append a subject's `peer_hint` (from a `vallum1:` file or raw 16-hex hint) to revocations.
    Revoke {
        /// Either a 16-hex peer hint or a path to a `vallum1:` public key file.
        #[arg(long)]
        target: String,
        #[arg(long)]
        revocations: PathBuf,
    },
}

#[derive(Debug, Args)]
struct ServeArgs {
    /// Socket address to listen on (e.g. `0.0.0.0:4433`).
    #[arg(long)]
    listen: String,
    /// Upstream TCP address to forward authenticated traffic to (e.g. `127.0.0.1:2222`).
    #[arg(long)]
    upstream: String,
    /// Suite ID in hex (`0006` or `0007`).
    #[arg(long, default_value = "0006")]
    suite: String,
    /// Path to server seed or `orgb2:` key file.
    #[arg(long)]
    key: PathBuf,
    /// Operate server in KEM-only (P1) mode.
    #[arg(long)]
    kem_only: bool,
    /// Optional file of pinned `vallum1:` peer public lines.
    #[arg(long)]
    peers: Option<PathBuf>,
    /// Optional CA `vallum1:` public file for validating ephemeral grants.
    #[arg(long)]
    ca_pub: Option<PathBuf>,
    /// Optional directory of `vgrant1:` grant files.
    #[arg(long)]
    grants_dir: Option<PathBuf>,
    /// Optional newline-delimited revocations file (`peer_hint` hex or `vallum1:` lines).
    #[arg(long)]
    revocations: Option<PathBuf>,
    /// Handshake timeout in seconds.
    #[arg(long, default_value_t = 10)]
    handshake_timeout: u64,
    /// Maximum concurrent in-flight handshakes.
    #[arg(long, default_value_t = 32)]
    max_pending: usize,
    /// Maximum total concurrent connections.
    #[arg(long, default_value_t = 256)]
    max_connections: usize,
    /// Disable pre-KEM `MAC1` requirement (not recommended).
    #[arg(long)]
    no_mac1: bool,
    #[command(flatten)]
    pass: PassphraseArgs,
}

#[derive(Debug, Args)]
struct ConnectArgs {
    /// Remote bastion endpoint (`host:port`).
    #[arg(long)]
    remote: String,
    /// Local client seed or `orgb2:` key file (omit when using `--agent-socket`).
    #[arg(long)]
    key: Option<PathBuf>,
    /// Local `vallum-bastion agent` Unix socket path.
    #[cfg(unix)]
    #[arg(long)]
    agent_socket: Option<PathBuf>,
    /// Remote bastion `vallum1:` public key file.
    #[arg(long)]
    server_pub: PathBuf,
    /// Optional `Host` header to send an `HTTP/1.1 Upgrade: vallum` prelude before handshake.
    #[arg(long)]
    http_upgrade_host: Option<String>,
    /// Wrap outbound TCP in TLS 1.3/1.2 (for traversing HTTPS `:443` reverse proxies such as Caddy).
    #[arg(long)]
    tls: bool,
    /// Override TLS SNI server name (defaults to `--http-upgrade-host` or `--remote` hostname).
    #[arg(long)]
    tls_sni: Option<String>,
    /// Omit `MAC1` on `InitHello`.
    #[arg(long)]
    no_mac1: bool,
    #[command(flatten)]
    pass: PassphraseArgs,
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("vallum-bastion: error: {err}");
        process::exit(1);
    }
}

async fn run() -> Result<(), BoxError> {
    let cli = Cli::parse();
    match cli.command {
        Command::Keygen(args) => cmd_keygen(args),
        Command::Pubkey(args) => cmd_pubkey(args),
        Command::EncryptKey(args) => cmd_encrypt_key(args),
        #[cfg(unix)]
        Command::Agent(args) => cmd_agent(args).await,
        Command::SshConfig(args) => cmd_ssh_config(&args),
        Command::Ca { action } => cmd_ca(action),
        Command::Grant { action } => cmd_grant(action),
        Command::Serve(args) => cmd_serve(args).await,
        Command::Proxy(args) => cmd_proxy(args).await,
        Command::Probe(args) => cmd_probe(args).await,
    }
}

fn read_passphrase(args: &PassphraseArgs) -> Result<Option<Vec<u8>>, BoxError> {
    if let Some(var) = &args.passphrase_env {
        let val = std::env::var(var)
            .map_err(|err| format!("failed to read passphrase env `{var}`: {err}"))?;
        if val.is_empty() {
            return Err(format!("passphrase env `{var}` is empty").into());
        }
        return Ok(Some(val.into_bytes()));
    }
    if let Some(path) = &args.passphrase_file {
        let content = fs::read_to_string(path)?;
        let trimmed = content.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            return Err("passphrase file is empty".into());
        }
        return Ok(Some(trimmed.as_bytes().to_vec()));
    }
    Ok(None)
}

fn read_first_public_line(path: &Path) -> Result<String, BoxError> {
    let text = fs::read_to_string(path)?;
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .ok_or_else(|| format!("{} contains no public key line", path.display()))?;
    Ok(line.to_owned())
}

fn load_derived_identity(
    suite: &Suite,
    key_path: &Path,
    pass: &PassphraseArgs,
    kem_only: bool,
) -> Result<vallum_protocol::StaticIdentity, BoxError> {
    let mut pw = read_passphrase(pass)?;
    let seed_res = load_seed(key_path, pw.as_deref());
    if let Some(buf) = &mut pw {
        scrub_bytes(buf);
    }
    let mut seed = seed_res?;
    let id = derive_identity(suite, &seed, kem_only)?;
    scrub_bytes(&mut seed);
    Ok(id)
}

fn cmd_keygen(args: KeygenArgs) -> Result<(), BoxError> {
    let suite = parse_suite(&args.suite)?;
    let mut seed = generate_seed()?;
    if args.encrypt {
        let mut pw = read_passphrase(&args.pass)?
            .ok_or("--encrypt requires --passphrase-env or --passphrase-file")?;
        let res = save_encrypted_seed(&args.out, &seed, &pw);
        scrub_bytes(&mut pw);
        res?;
    } else {
        save_raw_seed(&args.out, &seed)?;
    }
    let id = derive_identity(&suite, &seed, args.kem_only)?;
    scrub_bytes(&mut seed);
    println!("{}", id.to_peer().to_public_line(suite.id()));
    Ok(())
}

fn cmd_pubkey(args: PubkeyArgs) -> Result<(), BoxError> {
    let suite = parse_suite(&args.suite)?;
    let id = load_derived_identity(&suite, &args.key, &args.pass, args.kem_only)?;
    println!("{}", id.to_peer().to_public_line(suite.id()));
    Ok(())
}

fn cmd_encrypt_key(args: EncryptKeyArgs) -> Result<(), BoxError> {
    let mut pw = read_passphrase(&args.pass)?
        .ok_or("encrypt-key requires --passphrase-env or --passphrase-file")?;
    let mut seed = load_seed(&args.input, None)?;
    let save_res = save_encrypted_seed(&args.out, &seed, &pw);
    if let Err(err) = save_res {
        scrub_bytes(&mut seed);
        scrub_bytes(&mut pw);
        return Err(err.into());
    }
    let verified = load_seed(&args.out, Some(&pw));
    scrub_bytes(&mut pw);
    let mut recovered = verified?;
    let matches = recovered == seed;
    scrub_bytes(&mut seed);
    scrub_bytes(&mut recovered);
    if !matches {
        return Err("encrypted orgb2 round-trip verification mismatch".into());
    }
    println!(
        "encrypted orgb2: seed written to {} (mode 0600)",
        args.out.display()
    );
    Ok(())
}

#[cfg(unix)]
async fn cmd_agent(args: AgentArgs) -> Result<(), BoxError> {
    let suite = parse_suite(&args.suite)?;
    let local = Arc::new(load_derived_identity(
        &suite,
        &args.key,
        &args.pass,
        args.kem_only,
    )?);
    let hint_hex = hex_encode(&peer_hint(&suite, local.public()));
    let listener = bind_agent_socket(&args.socket)?;
    eprintln!(
        "vallum-bastion agent listening on {} (suite=0x{:04x}, peer_hint={hint_hex}, ttl={}s)",
        args.socket.display(),
        suite.id(),
        args.ttl
    );

    let tls_connectors = Some(TlsConnectors::webpki_default()?);
    let cfg = AgentConfig {
        suite,
        local,
        max_connections: args.max_connections,
        tls_connectors,
    };
    let ttl_secs = args.ttl;
    let res = serve_agent_on_listener(listener, cfg, async move {
        if ttl_secs == 0 {
            let _ = tokio::signal::ctrl_c().await;
        } else {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                () = tokio::time::sleep(Duration::from_secs(ttl_secs)) => {
                    eprintln!("vallum-bastion agent TTL ({ttl_secs}s) expired; locking identity");
                }
            }
        }
    })
    .await;
    let _ = fs::remove_file(&args.socket);
    res?;
    Ok(())
}

fn cmd_ssh_config(args: &SshConfigArgs) -> Result<(), BoxError> {
    if args.key.is_none() && args.agent_socket.is_none() {
        return Err("ssh-config requires either --key or --agent-socket".into());
    }
    let mut proxy_parts = vec![
        args.binary.clone(),
        "proxy".to_owned(),
        "--remote".to_owned(),
        args.remote.clone(),
        "--server-pub".to_owned(),
        args.server_pub.display().to_string(),
    ];
    if let Some(sock) = &args.agent_socket {
        proxy_parts.push("--agent-socket".to_owned());
        proxy_parts.push(sock.display().to_string());
    } else if let Some(key) = &args.key {
        proxy_parts.push("--key".to_owned());
        proxy_parts.push(key.display().to_string());
    }
    if args.tls {
        proxy_parts.push("--tls".to_owned());
    }
    if let Some(sni) = &args.tls_sni {
        proxy_parts.push("--tls-sni".to_owned());
        proxy_parts.push(sni.clone());
    }
    if let Some(host) = &args.http_upgrade_host {
        proxy_parts.push("--http-upgrade-host".to_owned());
        proxy_parts.push(host.clone());
    }

    println!("Host {}", args.host);
    if let Some(user) = &args.user {
        println!("    User {user}");
    }
    if let Some(id_file) = &args.identity_file {
        println!("    IdentityFile {}", id_file.display());
        println!("    IdentitiesOnly yes");
    }
    println!("    ProxyCommand {}", proxy_parts.join(" "));
    println!("    ControlMaster auto");
    println!("    ControlPath ~/.ssh/cm-vallum-%r@%h:%p");
    println!("    ControlPersist {}", args.control_persist);
    println!("    ServerAliveInterval 30");
    println!("    ServerAliveCountMax 3");
    Ok(())
}

fn cmd_ca(action: CaCommand) -> Result<(), BoxError> {
    match action {
        CaCommand::Init {
            suite,
            out,
            encrypt,
            pass,
        } => cmd_keygen(KeygenArgs {
            suite,
            out,
            kem_only: false,
            encrypt,
            pass,
        }),
        CaCommand::Pubkey { suite, key, pass } => cmd_pubkey(PubkeyArgs {
            suite,
            key,
            kem_only: false,
            pass,
        }),
    }
}

fn cmd_grant(action: GrantCommand) -> Result<(), BoxError> {
    match action {
        GrantCommand::Issue {
            suite,
            ca_key,
            subject,
            label,
            ttl,
            pass,
        } => {
            let suite = parse_suite(&suite)?;
            let ca = load_derived_identity(&suite, &ca_key, &pass, false)?;
            let sub_line = read_first_public_line(&subject)?;
            let (sub_suite, sub_peer) = PeerIdentity::from_public_line(&sub_line)?;
            if sub_suite != suite.id() {
                return Err(format!(
                    "subject suite 0x{sub_suite:04x} != requested 0x{:04x}",
                    suite.id()
                )
                .into());
            }
            let now = current_unix_secs()?;
            let token = issue_grant(&suite, &ca, &sub_peer, &label, ttl, now)?;
            println!("{token}");
            Ok(())
        }
        GrantCommand::Verify {
            suite,
            ca_pub,
            grant,
        } => {
            let suite = parse_suite(&suite)?;
            let ca_line = read_first_public_line(&ca_pub)?;
            let ca_pk = parse_ca_public_line(&ca_line, suite.id())?;
            let token = read_first_public_line(&grant)?;
            let now = current_unix_secs()?;
            let (label, _peer, validity) = verify_grant_token(&token, &suite, &ca_pk, now)?;
            println!(
                "valid=true suite=0x{:04x} label={label} not_before={} not_after={}",
                suite.id(),
                validity.not_before,
                validity.not_after
            );
            Ok(())
        }
        GrantCommand::Revoke {
            target,
            revocations,
        } => {
            let hint_hex = if Path::new(&target).is_file() {
                let line = read_first_public_line(Path::new(&target))?;
                hint_hex_from_public_line(&line)?
            } else {
                target.trim().to_owned()
            };
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&revocations)?;
            writeln!(file, "{hint_hex}")?;
            file.sync_all()?;
            println!("revoked peer_hint={hint_hex}");
            Ok(())
        }
    }
}

async fn cmd_serve(args: ServeArgs) -> Result<(), BoxError> {
    if args.grants_dir.is_some() && args.ca_pub.is_none() {
        return Err("--grants-dir requires --ca-pub".into());
    }
    if args.peers.is_none() && args.grants_dir.is_none() {
        return Err(
            "no peers or grants configured; supply --peers and/or --ca-pub + --grants-dir".into(),
        );
    }

    let suite = parse_suite(&args.suite)?;
    let local = Arc::new(load_derived_identity(
        &suite,
        &args.key,
        &args.pass,
        args.kem_only,
    )?);

    let paths = PolicyPaths {
        suite,
        ca_pub: args.ca_pub,
        peers: args.peers,
        grants_dir: args.grants_dir,
        revocations: args.revocations,
    };
    let initial = paths.load()?;

    let listener = TcpListener::bind(&args.listen).await?;
    eprintln!(
        "vallum-bastion serving on {} -> {} (suite=0x{:04x}, mac1={}, timeout={}s, authorized={}, live_reload=true)",
        listener.local_addr()?,
        args.upstream,
        suite.id(),
        !args.no_mac1,
        args.handshake_timeout,
        initial.configured_count()
    );

    let cfg = ServeConfig {
        upstream_addr: args.upstream,
        suite,
        local,
        authorizer: LiveAuthorizer::dynamic(paths),
        clock: Clock::system(),
        handshake_timeout: Duration::from_secs(args.handshake_timeout),
        max_pending_handshakes: args.max_pending,
        max_connections: args.max_connections,
        require_mac1: !args.no_mac1,
    };

    serve_on_listener(listener, cfg, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;
    Ok(())
}

async fn connect_client_stream(
    args: &ConnectArgs,
) -> Result<(BastionStream<ClientSocket>, Suite), BoxError> {
    let key_path = args
        .key
        .as_ref()
        .ok_or("either --key or --agent-socket is required")?;
    let server_line = read_first_public_line(&args.server_pub)?;
    let (suite_id, server_peer) = PeerIdentity::from_public_line(&server_line)?;
    let suite = Suite::from_id(suite_id)?;
    let kem_only = server_peer.signing().is_none();
    let local = load_derived_identity(&suite, key_path, &args.pass, kem_only)?;

    let mut connect_opts = ConnectOptions::default().with_require_mac1(!args.no_mac1);
    if let Some(host) = args.http_upgrade_host.clone() {
        connect_opts = connect_opts.with_http_upgrade_host(host);
    }
    let tls_connectors = if args.tls {
        Some(TlsConnectors::webpki_default()?)
    } else {
        None
    };
    let dial = DialConfig {
        remote: args.remote.clone(),
        tls: args.tls,
        tls_sni: args.tls_sni.clone(),
        tls_connectors,
        connect_options: connect_opts,
    };

    let stream = dial_bastion(&dial, suite, &local, &server_peer).await?;
    Ok((stream, suite))
}

async fn bridge_stdio<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    suite_id: u16,
    tr_prefix: &str,
) -> Result<(), BoxError> {
    eprintln!("vallum-bastion connected suite=0x{suite_id:04x} transcript={tr_prefix}");

    let (v_read, mut v_write) = tokio::io::split(stream);
    let mut stdin = BufReader::with_capacity(64 * 1024, tokio::io::stdin());
    let mut v_read = BufReader::with_capacity(64 * 1024, v_read);
    let mut stdout = tokio::io::stdout();

    let to_remote = tokio::spawn(async move {
        let res = tokio::io::copy_buf(&mut stdin, &mut v_write).await;
        let _ = v_write.shutdown().await;
        res
    });

    let from_remote = tokio::io::copy_buf(&mut v_read, &mut stdout).await;
    let _ = stdout.flush().await;
    from_remote?;
    to_remote.abort();
    Ok(())
}

async fn probe_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    suite_id: u16,
    tr_prefix: &str,
    started: Instant,
) -> Result<(), BoxError> {
    let handshake_ms = started.elapsed().as_secs_f64() * 1000.0;
    let mut banner_buf = [0u8; 256];
    let n = stream.read(&mut banner_buf).await?;
    let banner = String::from_utf8_lossy(&banner_buf[..n]);
    println!(
        "suite=0x{suite_id:04x} handshake_ms={handshake_ms:.2} transcript={tr_prefix} banner={}",
        banner.trim()
    );
    stream.shutdown().await?;
    Ok(())
}

#[cfg(unix)]
fn build_agent_request(args: &ConnectArgs) -> Result<AgentRequest, BoxError> {
    Ok(AgentRequest {
        remote: args.remote.clone(),
        server_pub_line: read_first_public_line(&args.server_pub)?,
        tls: args.tls,
        tls_sni: args.tls_sni.clone(),
        http_upgrade_host: args.http_upgrade_host.clone(),
        require_mac1: !args.no_mac1,
    })
}

async fn cmd_proxy(args: ConnectArgs) -> Result<(), BoxError> {
    #[cfg(unix)]
    if let Some(sock) = &args.agent_socket {
        let req = build_agent_request(&args)?;
        let (unix, connected) = connect_via_agent(sock, &req).await?;
        return bridge_stdio(unix, connected.suite_id, &connected.transcript_prefix).await;
    }

    let (stream, suite) = connect_client_stream(&args).await?;
    let tr_prefix = hex_encode(&stream.channel().transcript()[..8]);
    bridge_stdio(stream, suite.id(), &tr_prefix).await
}

async fn cmd_probe(args: ConnectArgs) -> Result<(), BoxError> {
    let started = Instant::now();

    #[cfg(unix)]
    if let Some(sock) = &args.agent_socket {
        let req = build_agent_request(&args)?;
        let (mut unix, connected) = connect_via_agent(sock, &req).await?;
        return probe_stream(
            &mut unix,
            connected.suite_id,
            &connected.transcript_prefix,
            started,
        )
        .await;
    }

    let (mut stream, suite) = connect_client_stream(&args).await?;
    let tr_prefix = hex_encode(&stream.channel().transcript()[..8]);
    probe_stream(&mut stream, suite.id(), &tr_prefix, started).await
}
