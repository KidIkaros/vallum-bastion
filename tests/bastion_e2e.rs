// SPDX-License-Identifier: Apache-2.0

//! End-to-end integration tests for `vallum-bastion`.

#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
#[cfg(unix)]
use vallum_bastion::agent::{
    bind_agent_socket, connect_via_agent, serve_agent_on_listener, AgentConfig, AgentRequest,
};
use vallum_bastion::auth::{issue_grant, AuthError, LiveAuthorizer, PeerAuthorizer, PolicyPaths};
use vallum_bastion::server::{serve_on_listener, Clock, ServeConfig};
use vallum_bastion::transport::{
    attach_mac1, BastionStream, ConnectOptions, TransportError, MAX_STREAM_CHUNK,
};
use vallum_bastion::vault::{
    derive_identity, generate_seed, load_seed, save_encrypted_seed, save_raw_seed,
};
use vallum_bastion::{current_unix_secs, hex_encode, Suite};
use vallum_protocol::carrier::stream::frame;
use vallum_protocol::sans_io::core::cookie::Admission;
use vallum_protocol::sans_io::core::handshake::peer_hint;
use vallum_protocol::{HandshakeConfig, Initiator, StaticIdentity};

async fn spawn_echo_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn roundtrip_one_mode(suite: Suite, kem_only: bool) {
    let echo_addr = spawn_echo_upstream().await;
    let server_seed = [0x11u8; 32];
    let client_seed = [0x22u8; 32];
    let server_id = Arc::new(derive_identity(&suite, &server_seed, kem_only).expect("server id"));
    let client_id = derive_identity(&suite, &client_seed, kem_only).expect("client id");
    let server_peer = server_id.to_peer();
    let client_line = client_id.to_peer().to_public_line(suite.id());

    let mut authorizer = PeerAuthorizer::new(suite);
    authorizer
        .add_pinned_line("test-client", &client_line)
        .expect("pin client");

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind bastion");
    let bastion_addr = listener.local_addr().expect("bastion addr");
    let (tx_stop, rx_stop) = oneshot::channel::<()>();

    let cfg = ServeConfig {
        upstream_addr: echo_addr.to_string(),
        suite,
        local: Arc::clone(&server_id),
        authorizer: LiveAuthorizer::from(authorizer),
        clock: Clock::system(),
        handshake_timeout: Duration::from_secs(5),
        max_pending_handshakes: 8,
        max_connections: 16,
        require_mac1: true,
    };
    let srv_handle = tokio::spawn(async move {
        serve_on_listener(listener, cfg, async {
            let _ = rx_stop.await;
        })
        .await
    });

    let tcp = TcpStream::connect(bastion_addr).await.expect("connect");
    let mut stream = BastionStream::connect(
        tcp,
        suite,
        HandshakeConfig::new(suite, &client_id, &server_peer),
        &ConnectOptions::default(),
    )
    .await
    .expect("bastion handshake");

    let payload: Vec<u8> = (0..(MAX_STREAM_CHUNK + 777))
        .map(|i| (i % 251) as u8)
        .collect();
    stream.write_all(&payload).await.expect("write payload");
    stream.flush().await.expect("flush");

    let mut echoed = vec![0u8; payload.len()];
    stream.read_exact(&mut echoed).await.expect("read echoed");
    assert_eq!(echoed, payload);
    stream.shutdown().await.expect("shutdown stream");

    let _ = tx_stop.send(());
    srv_handle
        .await
        .expect("join server")
        .expect("server clean");
}

#[tokio::test]
async fn roundtrip_suite_0006_and_0007_p3_and_kem_only() {
    let s6 = Suite::from_id(0x0006).expect("0x0006");
    let s7 = Suite::from_id(0x0007).expect("0x0007");

    roundtrip_one_mode(s6, false).await;
    roundtrip_one_mode(s6, true).await;
    roundtrip_one_mode(s7, false).await;
    roundtrip_one_mode(s7, true).await;
}

#[tokio::test]
async fn pre_kem_mac1_rejects_forged_or_missing_mac1() {
    let suite = Suite::from_id(0x0006).expect("0x0006");
    let server_id = StaticIdentity::generate_with_signing(&suite, &[0x31; 32]).expect("server");
    let client_id = StaticIdentity::generate_with_signing(&suite, &[0x32; 32]).expect("client");
    let mut authorizer = PeerAuthorizer::new(suite);
    authorizer
        .add_pinned_line("client", &client_id.to_peer().to_public_line(suite.id()))
        .expect("pin");

    // 1) Missing MAC1 rejected before KEM
    let (_init, raw_hello) = Initiator::start(HandshakeConfig::new(
        suite,
        &client_id,
        &server_id.to_peer(),
    ))
    .expect("init hello");
    let (mut c_io, s_io) = duplex(16 * 1024);
    let framed_raw = frame(&raw_hello).expect("frame raw");
    tokio::spawn(async move {
        let _ = c_io.write_all(&framed_raw).await;
        let _ = c_io.shutdown().await;
    });
    let err = BastionStream::accept_with_authorizer(
        s_io,
        suite,
        &server_id,
        &authorizer,
        b"127.0.0.1",
        true,
        current_unix_secs().expect("now"),
    )
    .await
    .expect_err("missing MAC1 must be rejected");
    assert!(
        matches!(err, TransportError::AdmissionRejected(Admission::NoMac1)),
        "expected NoMac1, got {err:?}"
    );

    // 2) Tampered MAC1 rejected before KEM
    let mut bad_hello =
        attach_mac1(&suite, &raw_hello, server_id.public().as_bytes()).expect("attach mac1");
    let last = bad_hello.len() - 1;
    bad_hello[last] ^= 0xff;
    let framed_bad = frame(&bad_hello).expect("frame bad");
    let (mut c_io2, s_io2) = duplex(16 * 1024);
    tokio::spawn(async move {
        let _ = c_io2.write_all(&framed_bad).await;
        let _ = c_io2.shutdown().await;
    });
    let err = BastionStream::accept_with_authorizer(
        s_io2,
        suite,
        &server_id,
        &authorizer,
        b"127.0.0.1",
        true,
        current_unix_secs().expect("now"),
    )
    .await
    .expect_err("bad MAC1 must be rejected");
    assert!(
        matches!(err, TransportError::AdmissionRejected(Admission::BadMac1)),
        "expected BadMac1, got {err:?}"
    );
}

#[tokio::test]
async fn slowloris_handshake_times_out() {
    let echo_addr = spawn_echo_upstream().await;
    let suite = Suite::from_id(0x0006).expect("0x0006");
    let server_id =
        Arc::new(StaticIdentity::generate_with_signing(&suite, &[0x41; 32]).expect("srv"));
    let client_id = StaticIdentity::generate_with_signing(&suite, &[0x42; 32]).expect("cli");
    let mut authorizer = PeerAuthorizer::new(suite);
    authorizer
        .add_pinned_line("client", &client_id.to_peer().to_public_line(suite.id()))
        .expect("pin");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx_stop, rx_stop) = oneshot::channel::<()>();

    let cfg = ServeConfig {
        upstream_addr: echo_addr.to_string(),
        suite,
        local: Arc::clone(&server_id),
        authorizer: LiveAuthorizer::from(authorizer),
        clock: Clock::system(),
        handshake_timeout: Duration::from_millis(250),
        max_pending_handshakes: 1,
        max_connections: 8,
        require_mac1: true,
    };
    tokio::spawn(async move {
        let _ = serve_on_listener(listener, cfg, async {
            let _ = rx_stop.await;
        })
        .await;
    });

    // Connect and send partial bytes, then stall.
    let started = Instant::now();
    let mut stall_sock = TcpStream::connect(addr).await.expect("connect stall");
    stall_sock
        .write_all(&[0x00, 0x20])
        .await
        .expect("partial len");
    let mut probe = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(2), stall_sock.read(&mut probe))
        .await
        .expect("timeout awaiting server close")
        .expect("read");
    assert_eq!(n, 0, "server must close stalled handshake socket");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "slowloris cleanup took too long: {:?}",
        started.elapsed()
    );

    // Ensure the single handshake semaphore permit was released cleanly for the next legitimate client.
    let leg_tcp = TcpStream::connect(addr).await.expect("connect legit");
    let mut stream = BastionStream::connect(
        leg_tcp,
        suite,
        HandshakeConfig::new(suite, &client_id, &server_id.to_peer()),
        &ConnectOptions::default(),
    )
    .await
    .expect("legit handshake succeeds after slowloris");
    stream.write_all(b"ping").await.expect("write");
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.expect("read");
    assert_eq!(&buf, b"ping");

    let _ = tx_stop.send(());
}

#[tokio::test]
async fn ephemeral_grant_valid_expired_and_revoked() {
    let suite = Suite::from_id(0x0007).expect("0x0007");
    let ca_id = StaticIdentity::generate_with_signing(&suite, &[0x51; 32]).expect("ca");
    let server_id = StaticIdentity::generate_with_signing(&suite, &[0x52; 32]).expect("server");
    let client_id = StaticIdentity::generate_with_signing(&suite, &[0x53; 32]).expect("client");

    let issued_at = 1_796_650_000u64;
    let grant_token = issue_grant(
        &suite,
        &ca_id,
        &client_id.to_peer(),
        "dogfood-laptop",
        60,
        issued_at,
    )
    .expect("issue grant");

    let ca_pub_line = ca_id.to_peer().to_public_line(suite.id());
    let mut authorizer = PeerAuthorizer::new(suite)
        .with_ca_public_line(&ca_pub_line)
        .expect("ca pub");
    let hint = authorizer
        .add_grant_token(&grant_token, issued_at + 10)
        .expect("load valid grant");
    assert_eq!(hint, peer_hint(&suite, client_id.public()));

    // 1) Valid at issued_at + 30
    let (c_io, s_io) = duplex(64 * 1024);
    let server_peer = server_id.to_peer();
    let client_cfg = HandshakeConfig::new(suite, &client_id, &server_peer);
    let connect_opts = ConnectOptions::default();
    let (c_res, s_res) = tokio::join!(
        BastionStream::connect(c_io, suite, client_cfg, &connect_opts),
        BastionStream::accept_with_authorizer(
            s_io,
            suite,
            &server_id,
            &authorizer,
            b"client-1",
            true,
            issued_at + 30,
        )
    );
    let mut client = c_res.expect("valid grant connects");
    let (mut server, session) = s_res.expect("valid grant accepts");
    assert_eq!(session.label, "dogfood-laptop");
    client.write_all(b"grant-ok").await.expect("write");
    client.flush().await.expect("flush");
    let mut got = [0u8; 8];
    server.read_exact(&mut got).await.expect("read");
    assert_eq!(&got, b"grant-ok");

    // 2) Expired at issued_at + 60
    let (c_io2, s_io2) = duplex(64 * 1024);
    let (_init2, raw_h2) =
        Initiator::start(HandshakeConfig::new(suite, &client_id, &server_peer)).expect("init2");
    let h2 = attach_mac1(&suite, &raw_h2, server_id.public().as_bytes()).expect("mac1");
    let framed2 = frame(&h2).expect("frame2");
    let framed2_clone = framed2.clone();
    tokio::spawn(async move {
        let mut c_io2 = c_io2;
        let _ = c_io2.write_all(&framed2_clone).await;
    });
    let err = BastionStream::accept_with_authorizer(
        s_io2,
        suite,
        &server_id,
        &authorizer,
        b"client-1",
        true,
        issued_at + 60,
    )
    .await
    .expect_err("expired grant must be rejected");
    assert!(
        matches!(err, TransportError::Auth(AuthError::Expired)),
        "expected Auth(Expired), got {err:?}"
    );

    // 3) Revoked even while window is still valid (issued_at + 35)
    authorizer.revoke_hint(hint);
    let (c_io3, s_io3) = duplex(64 * 1024);
    tokio::spawn(async move {
        let mut c_io3 = c_io3;
        let _ = c_io3.write_all(&framed2).await;
    });
    let err = BastionStream::accept_with_authorizer(
        s_io3,
        suite,
        &server_id,
        &authorizer,
        b"client-1",
        true,
        issued_at + 35,
    )
    .await
    .expect_err("revoked grant must be rejected");
    assert!(
        matches!(err, TransportError::Auth(AuthError::Revoked)),
        "expected Auth(Revoked), got {err:?}"
    );
}

#[test]
fn encrypted_orgb_v2_seed_custody_roundtrip() {
    let dir = std::env::temp_dir().join(format!("vallum-bastion-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");

    let suite = Suite::from_id(0x0006).expect("0x0006");
    let seed = generate_seed().expect("os seed");
    let enc_path = dir.join("client.orgb");
    let raw_path = dir.join("server.seed");

    save_encrypted_seed(&enc_path, &seed, b"correct-horse-post-rsa").expect("save encrypted");
    save_raw_seed(&raw_path, &seed).expect("save raw");

    assert!(
        load_seed(&enc_path, None).is_err(),
        "missing passphrase must fail"
    );
    assert!(
        load_seed(&enc_path, Some(b"wrong-passphrase")).is_err(),
        "wrong passphrase must fail"
    );

    let recovered = load_seed(&enc_path, Some(b"correct-horse-post-rsa")).expect("unlock");
    assert_eq!(recovered, seed);
    let recovered_raw = load_seed(&raw_path, None).expect("load raw");
    assert_eq!(recovered_raw, seed);

    let id_a = derive_identity(&suite, &seed, false).expect("id a");
    let id_b = derive_identity(&suite, &recovered, false).expect("id b");
    assert_eq!(
        id_a.to_peer().to_public_line(suite.id()),
        id_b.to_peer().to_public_line(suite.id())
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn http_upgrade_prelude_traversal() {
    let suite = Suite::from_id(0x0007).expect("0x0007");
    let server_id = StaticIdentity::generate_with_signing(&suite, &[0x61; 32]).expect("server");
    let client_id = StaticIdentity::generate_with_signing(&suite, &[0x62; 32]).expect("client");
    let mut authorizer = PeerAuthorizer::new(suite);
    authorizer
        .add_pinned_line(
            "upgrade-client",
            &client_id.to_peer().to_public_line(suite.id()),
        )
        .expect("pin");

    let (c_io, s_io) = duplex(64 * 1024);
    let opts = ConnectOptions::default().with_http_upgrade_host("wingman.gold");
    let server_peer = server_id.to_peer();
    let cfg = HandshakeConfig::new(suite, &client_id, &server_peer);

    let (c_res, s_res) = tokio::join!(
        BastionStream::connect(c_io, suite, cfg, &opts),
        BastionStream::accept_with_authorizer(
            s_io,
            suite,
            &server_id,
            &authorizer,
            b"upgrade-peer",
            true,
            current_unix_secs().expect("now"),
        )
    );
    let mut client = c_res.expect("upgrade connect");
    let (mut server, _session) = s_res.expect("upgrade accept");
    assert_eq!(client.channel().transcript(), server.channel().transcript());

    client
        .write_all(b"through-http-upgrade")
        .await
        .expect("write");
    client.flush().await.expect("flush");
    let mut out = [0u8; 20];
    server.read_exact(&mut out).await.expect("read");
    assert_eq!(&out, b"through-http-upgrade");
}

#[tokio::test]
async fn live_policy_reload_grant_and_revocation_without_restart() {
    let dir =
        std::env::temp_dir().join(format!("vallum-bastion-live-policy-{}", std::process::id()));
    let grants_dir = dir.join("grants");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&grants_dir).expect("mkdir grants");

    let suite = Suite::from_id(0x0007).expect("0x0007");
    let ca_id = StaticIdentity::generate_with_signing(&suite, &[0x71; 32]).expect("ca");
    let server_id =
        Arc::new(StaticIdentity::generate_with_signing(&suite, &[0x72; 32]).expect("server"));
    let client_id = StaticIdentity::generate_with_signing(&suite, &[0x73; 32]).expect("client");

    let ca_pub_path = dir.join("ca.pub");
    let revocations_path = dir.join("revocations.txt");
    std::fs::write(&ca_pub_path, ca_id.to_peer().to_public_line(suite.id())).expect("write ca.pub");
    std::fs::write(&revocations_path, "").expect("write empty revocations");

    let echo_addr = spawn_echo_upstream().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let bastion_addr = listener.local_addr().expect("addr");
    let (tx_stop, rx_stop) = oneshot::channel::<()>();

    let paths = PolicyPaths {
        suite,
        ca_pub: Some(ca_pub_path),
        peers: None,
        grants_dir: Some(grants_dir.clone()),
        revocations: Some(revocations_path.clone()),
    };
    let cfg = ServeConfig {
        upstream_addr: echo_addr.to_string(),
        suite,
        local: Arc::clone(&server_id),
        authorizer: LiveAuthorizer::dynamic(paths),
        clock: Clock::system(),
        handshake_timeout: Duration::from_secs(5),
        max_pending_handshakes: 8,
        max_connections: 16,
        require_mac1: true,
    };
    let srv_handle = tokio::spawn(async move {
        serve_on_listener(listener, cfg, async {
            let _ = rx_stop.await;
        })
        .await
    });

    // 1) Before any grant exists, connect must fail.
    let tcp1 = TcpStream::connect(bastion_addr).await.expect("connect 1");
    let res1 = BastionStream::connect(
        tcp1,
        suite,
        HandshakeConfig::new(suite, &client_id, &server_id.to_peer()),
        &ConnectOptions::default(),
    )
    .await;
    assert!(res1.is_err(), "client without grant must fail");

    // 2) Drop a valid grant into grants/ WITHOUT restarting the server.
    let now = current_unix_secs().expect("now");
    let grant = issue_grant(
        &suite,
        &ca_id,
        &client_id.to_peer(),
        "live-laptop",
        300,
        now,
    )
    .expect("issue grant");
    std::fs::write(grants_dir.join("laptop.grant"), format!("{grant}\n")).expect("write grant");

    let tcp2 = TcpStream::connect(bastion_addr).await.expect("connect 2");
    let mut active_stream = BastionStream::connect(
        tcp2,
        suite,
        HandshakeConfig::new(suite, &client_id, &server_id.to_peer()),
        &ConnectOptions::default(),
    )
    .await
    .expect("live-reloaded grant must allow client immediately");
    active_stream.write_all(b"hello-live").await.expect("write");
    active_stream.flush().await.expect("flush");
    let mut reply = [0u8; 10];
    active_stream.read_exact(&mut reply).await.expect("read");
    assert_eq!(&reply, b"hello-live");

    // 3) Append client's peer_hint to revocations.txt WITHOUT restarting the server.
    let hint_hex = hex_encode(&peer_hint(&suite, client_id.public()));
    std::fs::write(&revocations_path, format!("{hint_hex}\n")).expect("write revocation");

    let tcp3 = TcpStream::connect(bastion_addr).await.expect("connect 3");
    let res3 = BastionStream::connect(
        tcp3,
        suite,
        HandshakeConfig::new(suite, &client_id, &server_id.to_peer()),
        &ConnectOptions::default(),
    )
    .await;
    assert!(
        res3.is_err(),
        "revoked peer must be rejected on next handshake without restart"
    );

    // Active established session must continue operating cleanly.
    active_stream
        .write_all(b"still-up")
        .await
        .expect("write active");
    active_stream.flush().await.expect("flush active");
    let mut reply2 = [0u8; 8];
    active_stream
        .read_exact(&mut reply2)
        .await
        .expect("read active");
    assert_eq!(&reply2, b"still-up");
    active_stream.shutdown().await.expect("shutdown active");

    let _ = tx_stop.send(());
    srv_handle
        .await
        .expect("join server")
        .expect("server clean");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn simulated_connection_flood_preserves_legitimate_access() {
    let echo_addr = spawn_echo_upstream().await;
    let suite = Suite::from_id(0x0006).expect("0x0006");
    let server_id =
        Arc::new(StaticIdentity::generate_with_signing(&suite, &[0x81; 32]).expect("srv"));
    let client_id = StaticIdentity::generate_with_signing(&suite, &[0x82; 32]).expect("cli");
    let mut authorizer = PeerAuthorizer::new(suite);
    authorizer
        .add_pinned_line("legit", &client_id.to_peer().to_public_line(suite.id()))
        .expect("pin");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx_stop, rx_stop) = oneshot::channel::<()>();

    let cfg = ServeConfig {
        upstream_addr: echo_addr.to_string(),
        suite,
        local: Arc::clone(&server_id),
        authorizer: LiveAuthorizer::from(authorizer),
        clock: Clock::system(),
        handshake_timeout: Duration::from_millis(200),
        max_pending_handshakes: 4,
        max_connections: 32,
        require_mac1: true,
    };
    let srv_handle = tokio::spawn(async move {
        serve_on_listener(listener, cfg, async {
            let _ = rx_stop.await;
        })
        .await
    });

    // Launch 24 flood tasks: 12 missing-MAC1, 6 forged-MAC1, and 6 slowloris stallers.
    let (_init, raw_hello) = Initiator::start(HandshakeConfig::new(
        suite,
        &client_id,
        &server_id.to_peer(),
    ))
    .expect("raw hello");
    let framed_raw = Arc::new(frame(&raw_hello).expect("frame raw"));
    let mut bad_mac =
        attach_mac1(&suite, &raw_hello, server_id.public().as_bytes()).expect("attach");
    let last = bad_mac.len() - 1;
    bad_mac[last] ^= 0xff;
    let framed_bad = Arc::new(frame(&bad_mac).expect("frame bad"));

    let mut flood_tasks = Vec::new();
    for i in 0..24 {
        let raw = Arc::clone(&framed_raw);
        let bad = Arc::clone(&framed_bad);
        flood_tasks.push(tokio::spawn(async move {
            let Ok(mut sock) = TcpStream::connect(addr).await else {
                return;
            };
            if i < 12 {
                let _ = sock.write_all(&raw).await;
                let _ = sock.flush().await;
            } else if i < 18 {
                let _ = sock.write_all(&bad).await;
                let _ = sock.flush().await;
            } else {
                // Slowloris staller: hold open with partial length prefix until timeout closes it.
                let _ = sock.write_all(&[0x00, 0x40]).await;
                let _ = sock.flush().await;
                let mut sink = [0u8; 8];
                let _ = sock.read(&mut sink).await;
            }
        }));
    }

    for task in flood_tasks {
        let _ = task.await;
    }

    // Verify 3 legitimate sequential sessions connect and echo cleanly after the flood.
    for round in 0..3 {
        let tcp = TcpStream::connect(addr).await.expect("connect legit");
        let mut stream = BastionStream::connect(
            tcp,
            suite,
            HandshakeConfig::new(suite, &client_id, &server_id.to_peer()),
            &ConnectOptions::default(),
        )
        .await
        .expect("legit client connects after flood");
        let msg = format!("post-flood-round-{round}");
        stream.write_all(msg.as_bytes()).await.expect("write");
        stream.flush().await.expect("flush");
        let mut got = vec![0u8; msg.len()];
        stream.read_exact(&mut got).await.expect("read");
        assert_eq!(got, msg.as_bytes());
        stream.shutdown().await.expect("shutdown");
    }

    let _ = tx_stop.send(());
    srv_handle
        .await
        .expect("join server")
        .expect("server clean");
}

#[cfg(unix)]
#[tokio::test]
async fn local_agent_orgb2_custody_and_proxy_roundtrip() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = std::env::temp_dir().join(format!("vallum-bastion-agent-{}", std::process::id()));
    let grants_dir = dir.join("grants");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&grants_dir).expect("mkdir grants");

    let suite = Suite::from_id(0x0007).expect("0x0007");
    let ca_id = StaticIdentity::generate_with_signing(&suite, &[0x91; 32]).expect("ca");
    let server_id =
        Arc::new(StaticIdentity::generate_with_signing(&suite, &[0x92; 32]).expect("server"));

    let client_seed = generate_seed().expect("os seed");
    let enc_path = dir.join("client.orgb");
    let pass = b"agent-test-passphrase";
    save_encrypted_seed(&enc_path, &client_seed, pass).expect("save orgb2");
    let unlocked_seed = load_seed(&enc_path, Some(pass)).expect("unlock orgb2");
    assert_eq!(unlocked_seed, client_seed);
    let client_id = Arc::new(derive_identity(&suite, &unlocked_seed, false).expect("derive"));

    let now = current_unix_secs().expect("now");
    let grant = issue_grant(
        &suite,
        &ca_id,
        &client_id.to_peer(),
        "agent-client",
        300,
        now,
    )
    .expect("issue grant");
    let ca_pub_path = dir.join("ca.pub");
    std::fs::write(&ca_pub_path, ca_id.to_peer().to_public_line(suite.id())).expect("ca.pub");
    std::fs::write(grants_dir.join("client.grant"), format!("{grant}\n")).expect("grant file");

    let echo_addr = spawn_echo_upstream().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let bastion_addr = listener.local_addr().expect("addr");
    let (tx_srv_stop, rx_srv_stop) = oneshot::channel::<()>();

    let paths = PolicyPaths {
        suite,
        ca_pub: Some(ca_pub_path),
        peers: None,
        grants_dir: Some(grants_dir),
        revocations: None,
    };
    let srv_cfg = ServeConfig {
        upstream_addr: echo_addr.to_string(),
        suite,
        local: Arc::clone(&server_id),
        authorizer: LiveAuthorizer::dynamic(paths),
        clock: Clock::system(),
        handshake_timeout: Duration::from_secs(5),
        max_pending_handshakes: 8,
        max_connections: 16,
        require_mac1: true,
    };
    let srv_handle = tokio::spawn(async move {
        serve_on_listener(listener, srv_cfg, async {
            let _ = rx_srv_stop.await;
        })
        .await
    });

    let sock_path = dir.join("agent.sock");
    let unix_listener = bind_agent_socket(&sock_path).expect("bind agent");
    let mode = std::fs::metadata(&sock_path)
        .expect("sock meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "agent socket must be mode 0600");

    let (tx_ag_stop, rx_ag_stop) = oneshot::channel::<()>();
    let ag_handle = tokio::spawn(async move {
        serve_agent_on_listener(
            unix_listener,
            AgentConfig {
                suite,
                local: client_id,
                max_connections: 16,
                tls_connectors: None,
            },
            async {
                let _ = rx_ag_stop.await;
            },
        )
        .await
    });

    let server_pub_line = server_id.to_peer().to_public_line(suite.id());
    let req = AgentRequest {
        remote: bastion_addr.to_string(),
        server_pub_line,
        tls: false,
        tls_sni: None,
        http_upgrade_host: None,
        require_mac1: true,
    };

    let (mut s1, c1) = connect_via_agent(&sock_path, &req)
        .await
        .expect("agent dial 1");
    let (mut s2, c2) = connect_via_agent(&sock_path, &req)
        .await
        .expect("agent dial 2");
    assert_eq!(c1.suite_id, 0x0007);
    assert_eq!(c2.suite_id, 0x0007);
    assert_ne!(
        c1.transcript_prefix, c2.transcript_prefix,
        "each session must derive an independent transcript"
    );

    s1.write_all(b"via-agent-one").await.expect("w1");
    s1.flush().await.expect("f1");
    let mut b1 = [0u8; 13];
    s1.read_exact(&mut b1).await.expect("r1");
    assert_eq!(&b1, b"via-agent-one");

    s2.write_all(b"via-agent-two").await.expect("w2");
    s2.flush().await.expect("f2");
    let mut b2 = [0u8; 13];
    s2.read_exact(&mut b2).await.expect("r2");
    assert_eq!(&b2, b"via-agent-two");

    s1.shutdown().await.expect("sd1");
    s2.shutdown().await.expect("sd2");

    let _ = tx_ag_stop.send(());
    let _ = tx_srv_stop.send(());
    ag_handle.await.expect("join agent").expect("agent clean");
    srv_handle.await.expect("join srv").expect("srv clean");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn server_injected_clock_enforces_grant_expiry_deterministically() {
    let dir = std::env::temp_dir().join(format!("vallum-bastion-clock-{}", std::process::id()));
    let grants_dir = dir.join("grants");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&grants_dir).expect("mkdir grants");

    let suite = Suite::from_id(0x0006).expect("0x0006");
    let ca_id = StaticIdentity::generate_with_signing(&suite, &[0xa1; 32]).expect("ca");
    let server_id =
        Arc::new(StaticIdentity::generate_with_signing(&suite, &[0xa2; 32]).expect("server"));
    let client_id = StaticIdentity::generate_with_signing(&suite, &[0xa3; 32]).expect("client");

    let issued_at = 1_796_650_000u64;
    let grant = issue_grant(
        &suite,
        &ca_id,
        &client_id.to_peer(),
        "clock-test",
        60,
        issued_at,
    )
    .expect("issue grant");
    let ca_pub_path = dir.join("ca.pub");
    std::fs::write(&ca_pub_path, ca_id.to_peer().to_public_line(suite.id())).expect("ca.pub");
    std::fs::write(grants_dir.join("client.grant"), format!("{grant}\n")).expect("grant");

    let echo_addr = spawn_echo_upstream().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx_stop, rx_stop) = oneshot::channel::<()>();

    // Advance simulated clock past not_after (issued_at + 60) via atomic.
    let now_clock = Arc::new(std::sync::atomic::AtomicU64::new(issued_at + 10));
    let clock_ref = Arc::clone(&now_clock);
    let cfg = ServeConfig {
        upstream_addr: echo_addr.to_string(),
        suite,
        local: Arc::clone(&server_id),
        authorizer: LiveAuthorizer::dynamic(PolicyPaths {
            suite,
            ca_pub: Some(ca_pub_path),
            peers: None,
            grants_dir: Some(grants_dir),
            revocations: None,
        }),
        clock: Clock::custom(move || Ok(clock_ref.load(std::sync::atomic::Ordering::Relaxed))),
        handshake_timeout: Duration::from_secs(5),
        max_pending_handshakes: 8,
        max_connections: 16,
        require_mac1: true,
    };
    let srv = tokio::spawn(async move {
        serve_on_listener(listener, cfg, async {
            let _ = rx_stop.await;
        })
        .await
    });

    // Inside validity window -> succeeds
    let tcp_ok = TcpStream::connect(addr).await.expect("connect valid");
    let mut s = BastionStream::connect(
        tcp_ok,
        suite,
        HandshakeConfig::new(suite, &client_id, &server_id.to_peer()),
        &ConnectOptions::default(),
    )
    .await
    .expect("grant valid under injected clock");
    s.shutdown().await.expect("shutdown");

    // Advance clock past expiry -> fails deterministically without sleeping
    now_clock.store(issued_at + 61, std::sync::atomic::Ordering::Relaxed);
    let tcp_exp = TcpStream::connect(addr).await.expect("connect expired");
    let res = BastionStream::connect(
        tcp_exp,
        suite,
        HandshakeConfig::new(suite, &client_id, &server_id.to_peer()),
        &ConnectOptions::default(),
    )
    .await;
    assert!(
        res.is_err(),
        "expired grant must fail when injected clock advances"
    );

    let _ = tx_stop.send(());
    srv.await.expect("join").expect("clean");
    let _ = std::fs::remove_dir_all(&dir);
}
