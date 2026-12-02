# P0 & P1 Migration Execution & Verification Log (Scrubbed)

- **Date:** 2026-12-02
- **Scope Executed:** **P0** (OpenSSH hybrid PQ KEX + moduli/cipher/MAC hardening, Nginx TLS 1.3 + ECDSA P-384/SHA-384 cert, browser update) and **P1** (Go 1.25.6 `pq-tls-proxy` `X25519MLKEM768` TLS terminator + Go 1.25.6 `pq-dot-proxy` `X25519MLKEM768` DoT forwarder + `systemd-resolved` `LLMNR=no`).
- **Sanitization:** All hostnames, usernames, private IPs, SSH ports, key fingerprints, and process IDs (PIDs) have been scrubbed.

---

## 1. P0 Execution Results

### A. OpenSSH Server (`sshd`) & `/etc/ssh/moduli` — VERIFIED
- Deployed `/etc/ssh/sshd_config.d/20-pqc-hardening.conf` and `/etc/ssh/ssh_config.d/20-pqc-hardening.conf`.
- Backed up `/etc/ssh/moduli` and purged all **122** entries `<3072` bits (`260` entries `>=3072` retained).
- Validated (`sshd -t`) and reloaded `ssh.service`.
- **Loopback Verification (`127.0.0.1:<SSH_PORT>`):**
  ```text
  debug1: kex: algorithm: sntrup761x25519-sha512@openssh.com
  debug1: kex: host key algorithm: ssh-ed25519
  debug1: kex: server->client cipher: aes256-gcm@openssh.com MAC: <implicit> compression: none
  debug1: kex: client->server cipher: aes256-gcm@openssh.com MAC: <implicit> compression: none
  debug1: Authentications that can continue: publickey
  ```
- **Outbound Verification vs. LAN Peer (`OpenSSH_10.3`):**
  ```text
  debug1: Remote protocol version 2.0, remote software version OpenSSH_10.3
  debug1: kex: algorithm: sntrup761x25519-sha512@openssh.com
  debug1: kex: host key algorithm: ssh-ed25519
  debug1: kex: server->client cipher: aes256-gcm@openssh.com MAC: <implicit> compression: none
  debug1: kex: client->server cipher: aes256-gcm@openssh.com MAC: <implicit> compression: none
  ```

### B. Certificate Modernization & Nginx TLS 1.3-Only — VERIFIED
- Replaced 10-year RSA-2048 / SHA-256 certificate (no SANs) with a **365-day ECDSA `secp384r1` / `ecdsa-with-SHA384`** certificate (`0640 root:ssl-cert`) with explicit DNS & IP SANs (`DNS:workstation, DNS:localhost, IP:127.0.0.1, IP:192.0.2.10`).
- Updated `/etc/nginx/nginx.conf` to `ssl_protocols TLSv1.3;` and `ssl_ecdh_curve X25519:secp384r1;`.
- Verified TLS 1.2 rejection (`tlsv1 alert protocol version`, alert 70) and TLS 1.3 `TLS_AES_256_GCM_SHA384` + `ECDSA` / `SHA384` prior to P1 cutover.

### C. Safe Browser Update & Deferrals
- Upgraded Brave Browser (`158.1.100.59` → `158.1.100.62`).
- Deferred GPU kernel driver updates (`nvidia-580`) to a scheduled reboot window to avoid kernel/userspace CUDA mismatch on a running host.

---

## 2. P1 Execution Results

### D. Hybrid `X25519MLKEM768` TLS 1.3 Terminator (`pq-tls-proxy.service`) — VERIFIED
- Built zero-dependency Go `1.25.6` binary (`/usr/local/sbin/pq-tls-proxy`, `4.8M`) from [cmd/pq-tls-proxy/main.go](../cmd/pq-tls-proxy/main.go).
- Deployed hardened systemd unit (`www-data:ssl-cert`, `CAP_NET_BIND_SERVICE`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `SIGHUP` live cert reload).
- Reconfigured Nginx to listen on loopback (`127.0.0.1:8442` h2, `127.0.0.1:8443` h1, `127.0.0.1:8445` h1-only stream) with `proxy_protocol` and `set_real_ip_from 127.0.0.1; real_ip_header proxy_protocol;`.
- **Live Probes via Node.js (OpenSSL 3.5.8):**
  ```text
  Port 443  -> proto: TLSv1.3 | cipher: TLS_AES_128_GCM_SHA256 | curve: X25519MLKEM768 | ALPN: h2
  Port 443  -> proto: TLSv1.3 | cipher: TLS_AES_128_GCM_SHA256 | curve: X25519MLKEM768 | ALPN: http/1.1
  Port 8444 -> proto: TLSv1.3 | cipher: TLS_AES_128_GCM_SHA256 | curve: X25519MLKEM768 | ALPN: http/1.1
  ```
  *(Note: Go stdlib `crypto/tls` selects `TLS_AES_128_GCM_SHA256` on AES-NI CPUs for TLS 1.3; Ubuntu 26.04 LTS / OpenSSL 3.5 natively combines `X25519MLKEM768` + `TLS_AES_256_GCM_SHA384`.)*
- **TLS 1.2 Rejection Verified:** Both `:443` and `:8444` reject TLS 1.2 (`SSL alert number 70`).
- **HTTP/2, HTTP/1.1, Redirect & Real-IP Verified:**
  - `http://127.0.0.1:80/` → `301 Moved Permanently`
  - `https://127.0.0.1:443/` (`--http2`) → `HTTP/2 200`
  - `https://127.0.0.1:443/` (`--http1.1`) → `HTTP/1.1 200 OK`
  - Nginx access log confirmed real LAN client IP preservation via PROXY protocol v1 (`192.0.2.10 - - ... "HEAD / HTTP/2.0" 200`).

### E. Hybrid `X25519MLKEM768` DoT Forwarder (`pq-dot-proxy.service`) & `systemd-resolved` — VERIFIED
- Built zero-dependency Go `1.25.6` pooled DoT forwarder (`/usr/local/sbin/pq-dot-proxy`) from [cmd/pq-dot-proxy/main.go](../cmd/pq-dot-proxy/main.go).
- Deployed hardened systemd unit (`DynamicUser=yes`, `CAP_NET_BIND_SERVICE`, `ProtectSystem=strict`, `StartLimitIntervalSec=0`).
- Installed `/etc/systemd/resolved.conf.d/20-pqc-dns.conf` with empty `DNS=` / `FallbackDNS=` reset lines so `systemd-resolved` routes exclusively through `127.0.0.54` with `Domains=~.`, `LLMNR=no`, and `MulticastDNS=no`, and removed classical per-link `DNS=` overrides from `/etc/systemd/network/10-eth0.network`.
- **Live Upstream & Resolver Verification:**
  ```text
  [startup-probe] 1.1.1.1:853 (cloudflare-dns.com) TLS=0x304 cipher=TLS_AES_128_GCM_SHA256 curve=X25519MLKEM768
  [startup-probe] 8.8.8.8:853 (dns.google) TLS=0x304 cipher=TLS_AES_128_GCM_SHA256 curve=X25519MLKEM768
  [tcp] listening PQ-DoT forwarder on 127.0.0.54:53
  [udp] listening PQ-DoT forwarder on 127.0.0.54:53
  ```
  - `resolvectl status`: `Protocols: -LLMNR -mDNS -DNSOverTLS`, `DNS Servers: 127.0.0.54`, `DNS Domain: ~.`.
  - Live queries (`cloudflare.com`, `nsa.gov` in `50.2ms`, `github.com`) resolved cleanly.

---

## 3. Rollback Summary

All modified files were backed up with Unix timestamps prior to editing:
- **OpenSSH:** remove `/etc/ssh/sshd_config.d/20-pqc-hardening.conf` and `/etc/ssh/ssh_config.d/20-pqc-hardening.conf`, restore `/etc/ssh/moduli.bak.*`, reload `ssh`.
- **PQ-TLS Proxy / Nginx:** `systemctl disable --now pq-tls-proxy`, restore Nginx vhost + `nginx.conf` + cert/key backups, reload `nginx`.
- **PQ-DoT Proxy / DNS:** remove `/etc/systemd/resolved.conf.d/20-pqc-dns.conf`, restore `10-*.network` backup, reload `systemd-networkd` & `systemd-resolved`, `systemctl disable --now pq-dot-proxy`.
