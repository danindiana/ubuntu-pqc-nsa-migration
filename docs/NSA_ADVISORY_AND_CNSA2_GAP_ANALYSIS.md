# NSA Advisory (Dec 2, 2026) & CNSA 2.0 Gap Analysis

**Primary References:**
- NSA Press Release (Dec 2, 2026, Article 4662430): *NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems*
- NSA Companion Advisory: *Immediate Actions to Push Toward Post-Quantum*
- NSA CNSA 2.0 (Commercial National Security Algorithm Suite 2.0) & NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)

---

## 1. CNSA 2.0 vs. Practical 2026 Hybrid Internet Standards

| Cryptographic Function | Strict CNSA 2.0 (NSS Target) | Practical 2026 Hybrid Internet Best Practice | Ubuntu 22.04 Baseline | After P0 + P1 |
|---|---|---|---|---|
| **Symmetric Encryption** | **AES-256** (GCM / XTS / CBC) | **AES-256-GCM**, **AES-256-XTS**, **ChaCha20-Poly1305** | Mixed (AES-128 advertised in SSH/Nginx) | SSH & direct Nginx enforce 256-bit AEAD; disk LUKS2 planned in P2/P3 |
| **Hashing / MAC** | **SHA-384** or **SHA-512** | **SHA-384** / **SHA-512** (eliminate SHA-1, MD5, 64-bit MACs) | SSH offered `hmac-sha1` & `umac-64`; cert used SHA-256 | SSH uses SHA-512/256 ETM only; cert uses **SHA-384** |
| **Key Establishment (TLS / SSH)** | **ML-KEM-1024** (FIPS 203, Level 5) | Hybrid **`X25519MLKEM768`** (TLS 1.3), **`SecP384r1MLKEM1024`**, **`mlkem768x25519-sha256`** (OpenSSH 9.9+), **`sntrup761x25519-sha512@openssh.com`** (OpenSSH 8.9–9.8) | Classical `X25519` / `curve25519` on system daemons | **Inbound TLS (`:443`, `:8444`), Outbound DoT, Browsers, Node, Go = `X25519MLKEM768`**; **SSH = `sntrup761x25519-sha512@openssh.com`** |
| **Digital Signatures (PKI / Auth)** | **ML-DSA-87** (FIPS 204, Level 5) | **Ed25519** / **ECDSA P-384** transitional; **ML-DSA-65/87** via OpenSSL 3.5+ internal PKI | RSA-2048 self-signed cert; Ed25519 SSH keys | **ECDSA P-384 / SHA-384** cert (365d + SANs); Ed25519/RSA-512 SSH |
| **Firmware & Software Signing** | **LMS** / **XMSS** / **ML-DSA-87** | Current UEFI/BIOS, `fwupd`, **UEFI Secure Boot**, **TPM 2.0** | Stale BIOS, Secure Boot OFF, fTPM OFF (`HSI:0!`) | Planned in **P2** reboot window |

> **Why Key Exchange Comes First:**
> *Harvest Now, Decrypt Later* (HNDL) attacks threaten **confidentiality** immediately — any classical TLS or SSH handshake recorded today can be decrypted retroactively later. Upgrading key exchange (`X25519MLKEM768` for TLS/DoT and `sntrup761x25519` / `mlkem768x25519` for SSH) delivers immediate HNDL protection while PQ digital signature ecosystems (WebPKI and OpenSSH native ML-DSA auth) mature.

---

## 2. Mapping Against NSA's 6 Immediate Actions

1. **Inventory Cryptographic Dependencies (CBOM):** Completed ([CRYPTO_INVENTORY_CBOM.md](CRYPTO_INVENTORY_CBOM.md)). Flagged OpenSSL 3.0.2, GnuTLS 3.7.3, weak SSH moduli/MACs/ciphers, TLS 1.2 + RSA-2048 cert, and stale UEFI root of trust.
2. **Transition Transport Layer Security (TLS) Services:** Enforced TLS 1.3 only (TLS 1.2 rejected) and bridged inbound HTTPS + outbound DoT to hybrid **`X25519MLKEM768`** via zero-dependency Go 1.25.6 daemons (`pq-tls-proxy`, `pq-dot-proxy`).
3. **Upgrade PKI, Certificates & Code Signing:** Replaced 10-year RSA-2048/SHA-256 cert with a 365-day **ECDSA P-384 / SHA-384** cert with explicit SANs; migrate internal CA to ML-DSA-87 once on OpenSSL 3.5+ (Ubuntu 26.04 LTS).
4. **Prioritize Firmware Signatures & Hardware Roots of Trust:** Scheduled in P2 — flash latest UEFI/BIOS, enable AMD fTPM 2.0 + IOMMU, enroll MOK for out-of-tree DKMS drivers, enable UEFI Secure Boot, and remove `mitigations=off`.
5. **Enforce CNSA 2.0 / PQC in Acquisitions & Upgrades:** Target **Ubuntu 26.04 LTS** before Ubuntu 22.04 LTS Standard Support ends in April 2027, bringing native OpenSSL 3.5+ (`ML-KEM`, `ML-DSA`, `SLH-DSA`) and OpenSSH 10.2+ (`mlkem768x25519-sha256`).
6. **Triage Legacy & Un-upgradable Components:** Avoid unstable global injections of experimental dev OQS modules into distro OpenSSL 3.0.2; isolate legacy services behind loopback + PQ-TLS reverse proxy until OS migration.
