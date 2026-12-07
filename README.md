# Vallum Bastion

Post-RSA Ephemeral Access Bastion built on standalone [`vallum-protocol`](https://github.com/KidIkaros/vallum-protocol) (`v0.1.0`) and [`origin-crypto-sdk`](https://github.com/KidIkaros/OriginSDK) (`v0.14.0`).

## Cryptographic & Security Controls

- **Hybrid Post-Quantum Suites:** Preferred `0x0006` (`X25519 + sntrup761 + HQC-128` dual-KDF) and opt-in `0x0007` (`decaf448 + sntrup761 + HQC-128` dual-KDF + `Ed448 + Falcon-1024`), with committing `ChaCha20-BLAKE3` transport.
- **Pre-KEM Flood Gate:** Attaches and verifies WireGuard-style `MAC1` admission tags (`vallum_core::cookie`) before any KEM decapsulation, `Falcon-1024` verification, or policy lookup executes.
- **Encrypted Key Custody & Local Agent:** Supports passphrase-encrypted `"ORGB"` v2 (`orgb2:<hex>`, Argon2id + XChaCha20-Poly1305) seed blobs alongside `0600` headless server keys, `encrypt-key` conversion, and a `0600` Unix-socket key agent (`vallum-bastion agent`).
- **Ephemeral CA Grants & Live Revocations:** `vgrant1:` tokens wrapping signed, time-bounded `IdentityDocument` certificates, reloaded live per handshake from `--grants-dir` and `--revocations` without restarting `serve` or dropping active SSH sessions.
- **Resource & Slowloris Hardening:** Bounded concurrent connections, separate pending-handshake semaphore, and strict per-handshake timeout.
- **Stealth Port-443 TLS Traversal:** Client `--tls` (`rustls`) + `--http-upgrade-host` (`HTTP/1.1 Upgrade: vallum` on `/_vallum`) with `http/1.1` ALPN for riding cleanly behind Caddy/Nginx on TCP `443`.

## Quick Start

### 1. Server Setup (Headless Bastion + CA + Systemd + Caddy)

```bash
# Generate headless 0600 server identity & CA signing key (use --suite 0006 or 0007)
mkdir -p ~/.config/vallum-bastion/grants
touch ~/.config/vallum-bastion/revocations.txt
vallum-bastion keygen --suite 0006 --out ~/.config/vallum-bastion/server.seed > ~/.config/vallum-bastion/server.pub
vallum-bastion ca init --suite 0006 --out ~/.config/vallum-bastion/ca.seed > ~/.config/vallum-bastion/ca.pub

# Run hardened bastion listener (reloads grants/ and revocations.txt live per handshake)
vallum-bastion serve \
  --listen 0.0.0.0:4433 \
  --upstream 127.0.0.1:2222 \
  --suite 0006 \
  --key ~/.config/vallum-bastion/server.seed \
  --ca-pub ~/.config/vallum-bastion/ca.pub \
  --grants-dir ~/.config/vallum-bastion/grants \
  --revocations ~/.config/vallum-bastion/revocations.txt
```

See [deploy/vallum-bastion.service](deploy/vallum-bastion.service) and [deploy/Caddyfile.snippet](deploy/Caddyfile.snippet) for systemd packaging and Caddy `/_vallum` setup.

### 2. Client Key Custody (`orgb2:`) & Ephemeral Grant

```bash
# Generate a passphrase-encrypted ORGB v2 client identity (or migrate raw seed via encrypt-key)
vallum-bastion keygen --suite 0006 --encrypt --passphrase-env VALLUM_PASS --out ~/.config/vallum-bastion/client.orgb > client.pub
# Or encrypt an existing raw 0600 seed file:
vallum-bastion encrypt-key --in client.seed --out client.orgb --passphrase-env VALLUM_PASS

# Issue a 1-hour ephemeral grant on the CA host (live-reloaded without restarting serve)
vallum-bastion grant issue --suite 0006 --ca-key ca.seed --subject client.pub --label laptop --ttl 3600 > ~/.config/vallum-bastion/grants/laptop.grant

# Instant revocation without restarting serve or terminating existing active sessions
vallum-bastion grant revoke --target client.pub --revocations ~/.config/vallum-bastion/revocations.txt
```

### 3. Local Key Agent + OpenSSH `ControlMaster`

```bash
# Unlock orgb2: once in memory on a 0600 Unix socket (auto-locks after 8h TTL by default)
vallum-bastion agent \
  --socket /tmp/vallum-agent.sock \
  --suite 0006 \
  --key ~/.config/vallum-bastion/client.orgb \
  --passphrase-env VALLUM_PASS

# Generate an OpenSSH Host stanza with ControlMaster + ProxyCommand (direct or Caddy :443)
vallum-bastion ssh-config \
  --host my-bastion \
  --remote example.com:443 \
  --tls \
  --http-upgrade-host example.com \
  --agent-socket /tmp/vallum-agent.sock \
  --server-pub ~/.config/vallum-bastion/server.pub \
  --user ops
```
