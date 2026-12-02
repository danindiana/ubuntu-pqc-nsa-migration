# Cryptographic Bill of Materials (CBOM) — Ubuntu 22.04 LTS Baseline (Scrubbed)

**Purpose:** Directly fulfills **NSA Immediate Action #1 (*Inventory Cryptographic Dependencies*)** from *"Immediate Actions to Push Toward Post-Quantum"* (Dec 2, 2026). All host-specific identifiers, IPs, ports, key fingerprints, and PIDs have been redacted.

---

## 1. Core System Cryptographic Libraries

| Component | Package / Library | Baseline Version | Native PQC Capability | Dependent Binaries / Services |
|---|---|---|---|---|
| **System OpenSSL** | `openssl` / `libssl.so.3` | `3.0.2` (Ubuntu Jammy) | **None natively** (classical ECC/RSA/DH only) | `nginx`, `curl`, `sshd`, `python3`, `apt`, `git`, `openvpn` |
| **GnuTLS** | `libgnutls30` | `3.7.3` | **None** | `systemd-resolved` (classical DoT), system utilities |
| **NSS** | `libnss3` | `3.98` | Limited in distro build (Firefox bundles newer NSS) | System tools |
| **GnuPG / Libgcrypt** | `gnupg` / `libgcrypt` | `2.2.27` / `1.9.4` | **None** | Package verification, signing |
| **CA Trust Bundle** | `ca-certificates` | `20261130` | Current classical WebPKI roots | System-wide TLS trust |
| **Linux Kernel Crypto API** | Linux `6.8.x` | `6.8.0` | PQ-safe symmetric/hash primitives: `aes` (`gcm`/`xts`/`ctr`), `chacha20`, `poly1305`, `sha384`, `sha512`, `sha3-*` | Disk/network crypto |

---

## 2. Independent Application Runtimes & Browsers

| Runtime / Application | Baseline Version | Crypto Engine | PQC Status |
|---|---|---|---|
| **Google Chrome** | `158.x` | BoringSSL | **PQC Active** (`X25519MLKEM768` enabled by default) |
| **Brave Browser** | `158.x` | BoringSSL | **PQC Active** (`X25519MLKEM768` enabled by default) |
| **Mozilla Firefox** | `161.x` | Bundled NSS | **PQC Active** (`X25519MLKEM768` enabled by default) |
| **Node.js** | `v26.x` | **OpenSSL `3.5.8`** | **PQC Active** (negotiates `TLSv1.3` + `TLS_AES_256_GCM_SHA384` + `X25519MLKEM768`) |
| **Go** | `1.25.6` | Go stdlib `crypto/tls`, `crypto/mlkem` | **PQC Active** (`X25519MLKEM768` enabled by default since Go 1.24) |
| **Rust** | `1.98.x` | Crate-dependent (`rustls` / `aws-lc-rs`) | Capable via `rustls` + `aws-lc-rs` |
| **Python 3** | `3.10` / `3.11` / `3.12` | Links system OpenSSL `3.0.2` | **Legacy** until OS upgrade (or wheel bundled OpenSSL 3.5+) |

---

## 3. SSH Cryptographic Baseline (Before P0 Hardening)

- **Software:** `OpenSSH_8.9p1` (Ubuntu 22.04 LTS)
- **Key Findings Identified in Audit:**
  - `sntrup761x25519-sha512@openssh.com` was supported by OpenSSH 8.9p1, **but listed 6th** behind `curve25519-sha256` — causing classical downgrade even when connecting to modern peers running `OpenSSH_10.3`.
  - Default ciphers included `aes128-ctr`, `aes192-ctr`, `aes128-gcm@openssh.com` (CNSA 2.0 requires 256-bit symmetric ciphers).
  - Default MACs included weak/deprecated `hmac-sha1`, `hmac-sha1-etm@openssh.com`, `umac-64`, `umac-64-etm@openssh.com`.
  - `/etc/ssh/moduli` contained **122 entries `< 3072` bits** (out of 382 total).
  - Host keys included Ed25519, RSA-3072, and ECDSA P-256 (`<REDACTED_FINGERPRINTS>`).
  - `PasswordAuthentication yes` and `X11Forwarding yes` were left enabled by default.

---

## 4. TLS / Reverse Proxy Baseline (Before P0 + P1)

- **Reverse Proxy:** `nginx/1.18.0` linked against `OpenSSL 3.0.2`
- **Baseline Issues Identified:**
  - Allowed `TLSv1.2` alongside `TLSv1.3` with AES-128 ciphers listed before AES-256.
  - Used a 2048-bit DH parameter file (`/etc/nginx/dhparam.pem`).
  - Served a self-signed **RSA 2048-bit / SHA-256** certificate valid for **10 years** with no `subjectAltName` extension.
  - Negotiated classical `X25519` key exchange only (no ML-KEM).

---

## 5. DNS, VPN, Storage & Hardware Root of Trust Baseline

| Domain | Baseline State | Risk / Gap |
|---|---|---|
| **DNS (`systemd-resolved`)** | Classical TLS 1.3 DoT (`libgnutls30 3.7.3`) + link-local `LLMNR` active | Vulnerable to HNDL on DNS queries; unnecessary LLMNR surface |
| **VPN** | WireGuard client (classical Curve25519 unless PQ-PSK enabled) | Classical KEX (symmetric ChaCha20-Poly1305 layer is PQ-safe) |
| **Storage & Swap** | Raw unencrypted `ext4` partitions + unencrypted swap | No at-rest AES-256-XTS encryption |
| **UEFI / Firmware** | 2+ year old BIOS, AMD fTPM 2.0 disabled, Secure Boot disabled, `fwupdmgr security` = **`HSI:0!`**, kernel `mitigations=off` | Weak hardware root of trust (NSA Priority #4) |
