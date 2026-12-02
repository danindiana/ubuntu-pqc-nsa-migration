# Post-Quantum Cryptography Migration Session Log (Scrubbed Reference)

- **Date:** 2026-12-02
- **Target Profile:** Ubuntu 22.04.5 LTS (`jammy`) / Linux `6.8.0` x86_64 Workstation / Reverse-Proxy Host
- **Reference Advisory:** [NSA Press Release (Dec 2, 2026, Article 4662430)](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) — *"NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems"* & companion advisory *"Immediate Actions to Push Toward Post-Quantum"*
- **Sanitization:** All hostnames, usernames, email addresses, private LAN IPs, SSH ports, key fingerprints, process IDs (PIDs), hardware UUIDs, and personal backend details have been scrubbed for public release.

---

## 1. Context: Why the December 2, 2026 NSA Advisory Matters

On **December 2, 2026**, the NSA urged owners, operators, and vendors of National Security Systems (NSS) and critical infrastructure to **immediately accelerate** their transition to **Post-Quantum Cryptography (PQC)** and the **Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)**.

Key drivers highlighted by the NSA:
1. **Frontier AI / Superintelligence (SI) Disclosures:** Responsible disclosures from frontier AI companies identified technical discoveries impacting certain currently deployed cryptographic primitives, compounding traditional quantum-computing timelines.
2. **"Harvest Now, Decrypt Later" (HNDL):** Adversaries are actively capturing encrypted traffic today to decrypt retroactively once quantum or analytical breakthroughs mature.
3. **Long-Lifetime Hardware & Firmware Roots of Trust:** UEFI/BIOS validation, TPM roots of trust, and embedded PKI cannot easily be retrofitted late in a hardware lifecycle.
4. **Imminent CNSA 2.0 Inflection Point:** January 1, 2027 marks the CNSSP 15 milestone for new commercial NSS acquisitions to support CNSA 2.0.

---

## 2. PQC Readiness Scorecard (Before vs. After P0 + P1 on Ubuntu 22.04 LTS)

| Layer | Initial Baseline (Ubuntu 22.04 LTS) | After P0 + P1 Execution | Target End-State (P2 + P3 / Ubuntu 26.04 LTS) |
|---|---|---|---|
| **Web Browsers** | Chrome 158, Brave 158, Firefox 161 (`X25519MLKEM768` default) | **PQC Active** (Brave updated) | Default hybrid ML-KEM TLS 1.3 |
| **Modern Runtimes** | Node.js v26 (OpenSSL 3.5.8), Go 1.25.6, Rust 1.98 | **PQC Active** (verified live `X25519MLKEM768`) | Native FIPS 203/204/205 |
| **OpenSSH Server & Client** | OpenSSH `8.9p1` — classical `curve25519` won over `sntrup761x25519`, 122 weak `<3072`-bit moduli, SHA-1/UMAC-64 MACs, `PasswordAuthentication yes` | **Hybrid PQ Active** (`sntrup761x25519-sha512@openssh.com` + `aes256-gcm` + `hmac-sha2-512-etm`, 0 weak moduli, key-only auth) | **Ubuntu 26.04 LTS** (`OpenSSH 10.2` -> `mlkem768x25519-sha256`, DSA removed) |
| **Inbound HTTPS Reverse Proxy (`:443`, `:8444`)** | Nginx 1.18 (OpenSSL 3.0.2), TLS 1.2 + 1.3, AES-128 first, 10-year RSA-2048/SHA-256 cert, 2048-bit DH | **Hybrid PQ Active** — Go 1.25.6 `pq-tls-proxy` terminates **TLS 1.3 + `X25519MLKEM768`** (TLS 1.2 rejected, ECDSA P-384/SHA-384 365-day cert, PROXY protocol v1 -> Nginx) | **Ubuntu 26.04 LTS** (`OpenSSL 3.5` natively pairs `X25519MLKEM768` + `TLS_AES_256_GCM_SHA384` in Nginx directly) |
| **Outbound DNS Transport** | `systemd-resolved` classical DoT via GnuTLS 3.7.3; `LLMNR` enabled | **Hybrid PQ Active** — Go 1.25.6 `pq-dot-proxy` (`127.0.0.54:53`) -> pooled **TLS 1.3 + `X25519MLKEM768`** to `1.1.1.1:853` & `8.8.8.8:853`; `LLMNR=no`, `MulticastDNS=no` | Native PQ-DoT/DoH in OS resolver |
| **System OpenSSL / CLI Tools** | OpenSSL `3.0.2` (`curl`, `python3`, `apt`, `git`) | Kept clean/stable (no fragile dev `oqsprovider.so` global injection) | **Ubuntu 26.04 LTS** (`OpenSSL 3.5` native FIPS 203/204/205) |
| **VPN** | WireGuard client (classical Curve25519 unless PQ-PSK enabled) | Assessed; Rosenpass documented for self-hosted WireGuard tunnels | Hybrid PQ-PSK WireGuard (Rosenpass) or ML-KEM IKEv2 |
| **Firmware / Hardware Root of Trust** | 2-year-old UEFI BIOS, fTPM 2.0 disabled, Secure Boot disabled, `HSI:0!`, `mitigations=off` | Planned (P2 maintenance reboot) | Latest UEFI + fTPM 2.0 + Secure Boot + MOK + CPU mitigations enabled |
| **Disk & Swap Encryption** | Unencrypted raw `ext4` + unencrypted swap | Planned (P2/P3) | **LUKS2 (`AES-256-XTS` + Argon2id)** + TPM 2.0 unlock + encrypted swap |

---

## 3. Architectural Takeaway for Ubuntu 22.04 LTS Administrators

Ubuntu 22.04 LTS Standard Support ends in **April 2027**, and its system cryptographic libraries (`OpenSSL 3.0.2`, `OpenSSH 8.9p1`, `GnuTLS 3.7.3`) predate NIST FIPS 203/204/205. Rather than destabilizing `apt`, `python3`, or root daemons by globally injecting experimental third-party OpenSSL providers:

1. **Harden OpenSSH 8.9p1 immediately** by promoting its built-in hybrid PQ KEX (`sntrup761x25519-sha512@openssh.com`) to priority #1, enforcing 256-bit AEAD ciphers and SHA-512 ETM MACs, and purging `<3072`-bit DH moduli.
2. **Bridge TLS 1.3 and DNS-over-TLS to NIST FIPS 203 (`X25519MLKEM768`) cleanly** using small, unprivileged, zero-dependency **Go 1.25+ stdlib daemons** (`pq-tls-proxy` and `pq-dot-proxy`), leaving system OpenSSL 3.0.2 untouched.
3. **Schedule P2 (UEFI/fTPM/Secure Boot/LUKS2) and P3 (Ubuntu 26.04 LTS)** so the entire OS stack natively adopts OpenSSL 3.5+ and OpenSSH 10.2+.
