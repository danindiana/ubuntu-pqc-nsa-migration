<p align="center">
  <img src="assets/logo.jpg" alt="Ubuntu PQC — ML-KEM • TLS 1.3 • CNSA 2.0" width="880" />
</p>

<h1 align="center">Ubuntu Post-Quantum Cryptography (PQC) Migration Toolkit &amp; NSA CNSA 2.0 Playbook</h1>

<p align="center">
  <a href="https://github.com/danindiana/ubuntu-pqc-nsa-migration/releases"><img src="https://img.shields.io/github/v/release/danindiana/ubuntu-pqc-nsa-migration?style=flat-square&color=blue" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-green.svg?style=flat-square" alt="License: MIT" /></a>
  <a href="https://csrc.nist.gov/projects/post-quantum-cryptography"><img src="https://img.shields.io/badge/NIST-FIPS%20203%20%7C%20204%20%7C%20205-0b5394?style=flat-square" alt="NIST FIPS 203/204/205" /></a>
  <a href="https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/"><img src="https://img.shields.io/badge/NSA-CNSA%202.0%20Aligned-1f4e79?style=flat-square" alt="NSA CNSA 2.0 Aligned" /></a>
  <a href="#architecture-overview"><img src="https://img.shields.io/badge/TLS%201.3-X25519MLKEM768-2e7d32?style=flat-square" alt="TLS 1.3 X25519MLKEM768" /></a>
  <a href="#p0-immediate-openssh--nginx-hardening"><img src="https://img.shields.io/badge/SSH%20KEX-sntrup761x25519%20%E2%86%92%20ML--KEM-2e7d32?style=flat-square" alt="SSH KEX" /></a>
  <a href="cmd/"><img src="https://img.shields.io/badge/Go-1.25%2B%20Stdlib%20Only-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.25+ Stdlib Only" /></a>
  <a href="docs/MIGRATION_PLAN.md"><img src="https://img.shields.io/badge/Ubuntu-22.04%20LTS%20%E2%86%92%2026.04%20LTS-E95420?style=flat-square&logo=ubuntu&logoColor=white" alt="Ubuntu 22.04 to 26.04 LTS" /></a>
</p>

A practical, production-tested **Post-Quantum Cryptography (PQC)** audit, migration playbook, and zero-dependency Go 1.25+ daemon toolkit built in response to the **December 2, 2026 NSA Advisory** (*"NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems"*, [Article 4662430](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/), and companion guidance *"Immediate Actions to Push Toward Post-Quantum"*).

> **Sanitization Notice:** All session documentation, configs, and logs in this repository have been thoroughly scrubbed of personally identifying data (PII), process IDs (PIDs), hostnames, usernames, email addresses, private LAN IPs, custom SSH ports, cryptographic key fingerprints, and hardware identifiers.

---

## Why This Repo Exists

**Ubuntu 22.04 LTS** (Standard Support ending April 2027) ships **OpenSSL 3.0.2**, **OpenSSH 8.9p1**, **GnuTLS 3.7.3**, and **Nginx 1.18.0** — none of which natively support NIST FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), or FIPS 205 (`SLH-DSA`).

Instead of destabilizing system packages (`apt`, `python3`, `curl`, root daemons) by globally injecting experimental third-party `oqsprovider.so` builds into `/etc/ssl/openssl.cnf`, this repository demonstrates how to achieve **immediate hybrid Post-Quantum protection against "Harvest Now, Decrypt Later" (HNDL) attacks today on Ubuntu 22.04 LTS**, while charting a clean, reversible path to **UEFI/TPM2/LUKS2** (P2) and **Ubuntu 26.04 LTS** native PQC (P3):

1. **Immediate Hybrid PQ SSH (P0):** Promote OpenSSH 8.9p1's built-in `sntrup761x25519-sha512@openssh.com` KEX to priority #1 (preventing classical `curve25519` downgrades even against OpenSSH 10.x peers), purge `<3072`-bit `/etc/ssh/moduli`, enforce 256-bit AEAD ciphers and SHA-512/256 ETM MACs, and lock down auth.
2. **Immediate Hybrid `X25519MLKEM768` Inbound HTTPS (P1):** Place [`pq-tls-proxy`](cmd/pq-tls-proxy/main.go) — a ~200-line, **zero-dependency Go 1.25+ stdlib** TLS 1.3 terminator — in front of Nginx with ALPN dispatch (`h2` + `http/1.1` + optional `http/1.1`-only streaming port), `SIGHUP` cert hot-reload, and **PROXY protocol v1** real-IP preservation.
3. **Immediate Hybrid `X25519MLKEM768` Outbound DNS-over-TLS (P1):** Place [`pq-dot-proxy`](cmd/pq-dot-proxy/main.go) — a zero-dependency Go 1.25+ pooled DoT forwarder — behind `systemd-resolved` (`127.0.0.54:53`), upgrading outbound DNS to `X25519MLKEM768` DoT against Cloudflare (`1.1.1.1:853`) and Google (`8.8.8.8:853`) while disabling `LLMNR` and `mDNS`.
4. **Hardware Root of Trust & Native OS Migration (P2 → P3):** Documented playbook for UEFI/BIOS firmware updates, AMD fTPM 2.0, UEFI Secure Boot (with MOK for DKMS modules), LUKS2 (`AES-256-XTS`), and migrating to **Ubuntu 26.04 LTS** (`OpenSSL 3.5+`, `OpenSSH 10.2+`).

---

## Architecture Overview

### 1. Before vs. After Cryptographic Transport Posture (Ubuntu 22.04 LTS)

```mermaid
flowchart LR
    subgraph BEFORE["Baseline Ubuntu 22.04 LTS (Classical Only)"]
        direction TB
        B_HTTPS["Inbound HTTPS :443/:8444<br/>Nginx 1.18 + OpenSSL 3.0.2<br/>TLS 1.2/1.3, X25519, RSA-2048 10y cert"]
        B_SSH["SSH Server & Client<br/>OpenSSH 8.9p1<br/>curve25519 wins, 122 weak moduli, SHA-1 MACs"]
        B_DNS["Outbound DNS<br/>systemd-resolved + GnuTLS 3.7.3<br/>Classical DoT + LLMNR enabled"]
    end

    subgraph AFTER["After P0 + P1 Hardening (Hybrid Post-Quantum)"]
        direction TB
        A_HTTPS["Inbound HTTPS :443/:8444<br/>Go 1.25 pq-tls-proxy → Nginx loopback<br/>TLS 1.3 ONLY, X25519MLKEM768, ECDSA P-384 365d"]
        A_SSH["SSH Server & Client<br/>OpenSSH 8.9p1 Hardened<br/>sntrup761x25519 #1, AES-256-GCM, 0 weak moduli"]
        A_DNS["Outbound DNS<br/>systemd-resolved → Go 1.25 pq-dot-proxy<br/>Pooled TLS 1.3 X25519MLKEM768 DoT, LLMNR=no"]
    end

    B_HTTPS -->|"P0 + P1"| A_HTTPS
    B_SSH -->|"P0"| A_SSH
    B_DNS -->|"P1"| A_DNS
```

### 2. Inbound Hybrid PQ-TLS (`pq-tls-proxy`) ALPN & PROXY Protocol v1 Flow

```mermaid
sequenceDiagram
    participant C as Client (Chrome / Firefox / Node / Go)
    participant P as pq-tls-proxy (:443 / :8444)<br/>Go 1.25 stdlib (www-data:ssl-cert)
    participant N as Nginx Loopback<br/>(:8442 h2 | :8443 h1 | :8445 stream)
    participant B as Local Backend Apps (127.0.0.1)

    C->>P: TLS 1.3 ClientHello (X25519MLKEM768, ALPN: h2, http/1.1)
    Note over P: Rejects TLS <= 1.2 (Alert 70)<br/>Uses ECDSA P-384 / SHA-384 cert
    P-->>C: TLS 1.3 ServerHello (X25519MLKEM768, Negotiated ALPN)
    alt ALPN == "h2" (:443)
        P->>N: Connect 127.0.0.1:8442 + "PROXY TCP4 <client_ip> ..."
    else ALPN == "http/1.1" (:443, WebSockets)
        P->>N: Connect 127.0.0.1:8443 + "PROXY TCP4 <client_ip> ..."
    else Dedicated HTTP/1.1 Stream (:8444)
        P->>N: Connect 127.0.0.1:8445 + "PROXY TCP4 <client_ip> ..."
    end
    Note over N: real_ip_header proxy_protocol<br/>Preserves $remote_addr + X-Forwarded-Proto: https
    N->>B: Reverse-proxied request
    B-->>N: Response
    N-->>P: Decrypted stream
    P-->>C: TLS 1.3 (X25519MLKEM768) encrypted response
```

### 3. Outbound Hybrid PQ-DoT (`pq-dot-proxy`) DNS Resolution Architecture

```mermaid
flowchart LR
    Apps["Local Applications & CLI Tools"] -->|"UDP/TCP :53"| Stub["systemd-resolved Stub<br/>127.0.0.53:53<br/>LLMNR=no, mDNS=no, Domains=~."]
    Stub -->|"127.0.0.54:53<br/>(UDP + TCP)"| Proxy["pq-dot-proxy.service<br/>Go 1.25 stdlib (DynamicUser=yes)<br/>Pooled TLS 1.3 Connections"]
    Proxy -->|"Primary: TLS 1.3<br/>X25519MLKEM768"| CF["1.1.1.1:853<br/>cloudflare-dns.com"]
    Proxy -->|"Secondary: TLS 1.3<br/>X25519MLKEM768"| GG["8.8.8.8:853<br/>dns.google"]
    Proxy -.->|"Tertiary Fallback:<br/>TLS 1.3"| Q9["9.9.9.9:853<br/>dns.quad9.net"]
```

### 4. Phased Migration Roadmap (P0 → P3)

```mermaid
flowchart TD
    P0["P0: Immediate Ubuntu 22.04 Hardening (Done)<br/>• OpenSSH sntrup761x25519 #1 + AES-256-GCM + SHA-512 ETM<br/>• Purge <3072-bit /etc/ssh/moduli<br/>• ECDSA P-384 / SHA-384 365-day cert + TLS 1.3 only"]
    P1["P1: Zero-Dep Go 1.25 Hybrid PQC Bridges (Done)<br/>• pq-tls-proxy (:443/:8444) → X25519MLKEM768<br/>• pq-dot-proxy (127.0.0.54:53) → X25519MLKEM768 DoT<br/>• LLMNR=no, mDNS=no; system OpenSSL 3.0.2 stays clean"]
    P2["P2: Hardware Root of Trust & At-Rest Crypto (Maintenance Window)<br/>• Flash latest UEFI/BIOS + enable AMD fTPM 2.0 + IOMMU<br/>• Enroll MOK & enable UEFI Secure Boot; remove mitigations=off<br/>• Provision LUKS2 (AES-256-XTS + Argon2id) + encrypted swap"]
    P3["P3: Native OS-Wide PQC — Ubuntu 26.04 LTS (Before Apr 2027 EOL)<br/>• Native OpenSSL 3.5+ (ML-KEM, ML-DSA, SLH-DSA, AES-256-GCM)<br/>• Native OpenSSH 10.2+ (mlkem768x25519-sha256, DSA removed)<br/>• Retire P1 bridges once Nginx/OS stack handles ML-KEM natively"]

    P0 --> P1 --> P2 --> P3
```

---

## Repository Contents

| Path | Description |
|---|---|
| [`docs/SESSION.md`](docs/SESSION.md) | Consolidated executive summary, NSA Dec 2026 context, and Before/After PQC readiness scorecard |
| [`docs/CRYPTO_INVENTORY_CBOM.md`](docs/CRYPTO_INVENTORY_CBOM.md) | Scrubbed Cryptographic Bill of Materials (CBOM) fulfilling NSA Immediate Action #1 |
| [`docs/NSA_ADVISORY_AND_CNSA2_GAP_ANALYSIS.md`](docs/NSA_ADVISORY_AND_CNSA2_GAP_ANALYSIS.md) | CNSA 2.0 vs. practical hybrid 2026 standards and 6-point NSA action mapping |
| [`docs/MIGRATION_PLAN.md`](docs/MIGRATION_PLAN.md) | Complete P0–P3 phased migration playbook |
| [`docs/MIGRATION_EXECUTION_LOG.md`](docs/MIGRATION_EXECUTION_LOG.md) | Scrubbed P0 & P1 live execution outputs, verification results, and rollback commands |
| [`cmd/pq-tls-proxy/`](cmd/pq-tls-proxy/) | Zero-dependency Go 1.25+ TLS 1.3 (`X25519MLKEM768`) terminator with ALPN routing, PROXY v1, and `SIGHUP` cert reload |
| [`cmd/pq-dot-proxy/`](cmd/pq-dot-proxy/) | Zero-dependency Go 1.25+ pooled DNS-over-TLS (`X25519MLKEM768`) UDP/TCP local forwarder with upstream failover |
| [`configs/ssh/`](configs/ssh/) | Hardened `sshd_config.d` and `ssh_config.d` drop-ins (`sntrup761x25519` + 256-bit AEAD + SHA-512 ETM) |
| [`configs/nginx/`](configs/nginx/) | Nginx TLS 1.3 snippet (P0) and loopback `proxy_protocol` vhost template (P1) |
| [`configs/systemd/`](configs/systemd/) | Hardened systemd units for `pq-tls-proxy`, `pq-dot-proxy`, and `resolved.conf.d/20-pqc-dns.conf` |
| [`scripts/verify-pqc.sh`](scripts/verify-pqc.sh) | Non-destructive verification script for SSH moduli/KEX, TLS 1.2 rejection, `X25519MLKEM768`, and PQ-DoT DNS |

---

## Quick Start

### Prerequisites
- Ubuntu 22.04 LTS (or similar Debian/Ubuntu Linux host)
- **Go 1.24+** (tested with **Go 1.25.6** — required for native `tls.X25519MLKEM768` in stdlib `crypto/tls`)
- `nginx` compiled with `http_realip_module` and `http_v2_module` (default on Ubuntu)
- `openssh-server` / `openssh-client` (`8.9p1+`)

### P0: Immediate OpenSSH & Nginx Hardening

1. **Install OpenSSH drop-ins and purge `<3072`-bit DH moduli:**
   ```bash
   sudo install -m 0644 configs/ssh/20-pqc-hardening-sshd.conf /etc/ssh/sshd_config.d/20-pqc-hardening.conf
   sudo install -m 0644 configs/ssh/20-pqc-hardening-ssh.conf /etc/ssh/ssh_config.d/20-pqc-hardening.conf
   # IMPORTANT: Verify key-based SSH login works and set AllowUsers before reloading!

   TS=$(date +%s)
   sudo cp -a /etc/ssh/moduli "/etc/ssh/moduli.bak.${TS}"
   sudo awk '$5 >= 3072' "/etc/ssh/moduli.bak.${TS}" | sudo tee /etc/ssh/moduli > /dev/null
   sudo sshd -t && sudo systemctl reload ssh
   ```

2. **Generate an ECDSA P-384 / SHA-384 certificate (365-day validity with SANs):**
   ```bash
   sudo openssl ecparam -name secp384r1 -genkey -noout -out /etc/ssl/private/server.key
   sudo chmod 640 /etc/ssl/private/server.key
   sudo chown root:ssl-cert /etc/ssl/private/server.key

   sudo openssl req -new -x509 -sha384 -days 365 \
     -key /etc/ssl/private/server.key \
     -out /etc/ssl/certs/server.crt \
     -subj "/CN=workstation" \
     -addext "subjectAltName=DNS:workstation,DNS:localhost,IP:127.0.0.1,IP:192.0.2.10" \
     -addext "keyUsage=critical,digitalSignature" \
     -addext "extendedKeyUsage=serverAuth"
   ```

### P1: Deploy Hybrid `X25519MLKEM768` TLS & DoT Daemons

1. **Build and enable `pq-tls-proxy`:**
   ```bash
   (cd cmd/pq-tls-proxy && go build -trimpath -ldflags="-s -w" -o /tmp/pq-tls-proxy .)
   sudo install -m 0755 -o root -g root /tmp/pq-tls-proxy /usr/local/sbin/pq-tls-proxy
   rm -f /tmp/pq-tls-proxy

   # Adapt configs/nginx/services-proxy-protocol.conf.example to your Nginx site, then:
   sudo nginx -t && sudo systemctl reload nginx

   sudo install -m 0644 configs/systemd/pq-tls-proxy.service /etc/systemd/system/pq-tls-proxy.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now pq-tls-proxy.service
   ```

2. **Build and enable `pq-dot-proxy` + `systemd-resolved` drop-in:**
   ```bash
   (cd cmd/pq-dot-proxy && go build -trimpath -ldflags="-s -w" -o /tmp/pq-dot-proxy .)
   sudo install -m 0755 -o root -g root /tmp/pq-dot-proxy /usr/local/sbin/pq-dot-proxy
   rm -f /tmp/pq-dot-proxy

   sudo install -m 0644 configs/systemd/pq-dot-proxy.service /etc/systemd/system/pq-dot-proxy.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now pq-dot-proxy.service

   # Verify local PQ-DoT proxy BEFORE switching systemd-resolved:
   dig +short @127.0.0.54 cloudflare.com A

   sudo mkdir -p /etc/systemd/resolved.conf.d
   sudo install -m 0644 configs/systemd/20-pqc-dns.conf /etc/systemd/resolved.conf.d/20-pqc-dns.conf
   sudo systemctl restart systemd-resolved.service
   ```
   > **Tip:** If your `/etc/systemd/network/*.network` file defines static per-link `DNS=` servers, remove them and reload `systemd-networkd` so `systemd-resolved` routes 100% of queries through Global `127.0.0.54`.

3. **Run live verification:**
   ```bash
   chmod +x scripts/verify-pqc.sh
   ./scripts/verify-pqc.sh 127.0.0.1 443
   ```

---

## Verified Live Results (Scrubbed Reference Host)

| Check | Live Observed Result |
|---|---|
| **SSH Loopback & LAN Peer (`OpenSSH_10.3`)** | `sntrup761x25519-sha512@openssh.com` + `ssh-ed25519` + `aes256-gcm@openssh.com`, `publickey`-only auth |
| **SSH Moduli Audit** | `moduli <3072: 0` \| `moduli >=3072: 260` |
| **Inbound `:443` (`pq-tls-proxy` → Nginx)** | `TLSv1.3` \| `X25519MLKEM768` \| ALPN `h2` (`HTTP/2 200`) & `http/1.1` (`HTTP/1.1 200 OK`) \| TLS 1.2 rejected (`Alert 70`) |
| **Inbound `:8444` (`pq-tls-proxy` → Nginx)** | `TLSv1.3` \| `X25519MLKEM768` \| ALPN `http/1.1` enforced \| TLS 1.2 rejected (`Alert 70`) |
| **Real Client IP Preservation** | Confirmed via PROXY protocol v1 (`real_ip_header proxy_protocol`) in Nginx access logs |
| **Outbound DoT (`pq-dot-proxy`)** | `1.1.1.1:853` & `8.8.8.8:853` both verified `TLSv1.3` + `X25519MLKEM768`; `LLMNR=no`, `MulticastDNS=no` |

---

## Known Nuances & Next Steps

- **Go `crypto/tls` TLS 1.3 Cipher Order:** Go's standard library intentionally selects `TLS_AES_128_GCM_SHA256` on AES-NI hardware for TLS 1.3 and does not expose a TLS 1.3 cipher-order override. Key exchange is protected by **`X25519MLKEM768`** today; upgrading to **Ubuntu 26.04 LTS** (`OpenSSL 3.5+`) natively combines `X25519MLKEM768` with `TLS_AES_256_GCM_SHA384` directly inside Nginx.
- **Hardware Root of Trust (P2):** See [docs/MIGRATION_PLAN.md](docs/MIGRATION_PLAN.md#p2--hardware-root-of-trust-firmware--storage-encryption-maintenance-window) for UEFI/BIOS updates, fTPM 2.0, UEFI Secure Boot (with MOK for DKMS modules), and LUKS2 (`AES-256-XTS`).
- **OS Lifecycle (P3):** Plan migration off Ubuntu 22.04 LTS before April 2027 Standard Support EOL to **Ubuntu 26.04 LTS** for native OS-wide FIPS 203/204/205 support.

---

## License

MIT License — see [LICENSE](LICENSE).
