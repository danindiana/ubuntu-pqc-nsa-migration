# Phased PQC Migration Playbook (Ubuntu 22.04 LTS → 26.04 LTS)

**Status:** **P0 & P1 Executed and Verified** (see [MIGRATION_EXECUTION_LOG.md](MIGRATION_EXECUTION_LOG.md)). **P2 & P3** are ready for scheduled maintenance/reboot windows.

---

## P0 — Immediate Hardening on Ubuntu 22.04 LTS (Low Risk, Reversible)

### 1. OpenSSH Server & Client Hybrid PQ KEX + Moduli Cleanup
Install [configs/ssh/20-pqc-hardening-sshd.conf](../configs/ssh/20-pqc-hardening-sshd.conf) to `/etc/ssh/sshd_config.d/20-pqc-hardening.conf` and [configs/ssh/20-pqc-hardening-ssh.conf](../configs/ssh/20-pqc-hardening-ssh.conf) to `/etc/ssh/ssh_config.d/20-pqc-hardening.conf` (uncomment and set `AllowUsers <your-user>` after confirming key-based login).

Purge `<3072`-bit DH moduli:
```bash
TS=$(date +%s)
sudo cp -a /etc/ssh/moduli "/etc/ssh/moduli.bak.${TS}"
sudo awk '$5 >= 3072' "/etc/ssh/moduli.bak.${TS}" | sudo tee /etc/ssh/moduli > /dev/null
sudo sshd -t && sudo systemctl reload ssh
```

### 2. ECDSA P-384 / SHA-384 Certificate & Nginx TLS 1.3-Only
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
Apply [configs/nginx/nginx-tls13-snippet.conf](../configs/nginx/nginx-tls13-snippet.conf) in `/etc/nginx/nginx.conf`, validate with `sudo nginx -t`, and reload Nginx.

---

## P1 — Hybrid `X25519MLKEM768` Bridges (Zero-Dependency Go 1.25+ Daemons)

### 1. Why NOT Globally Inject Dev `oqsprovider.so` into `/etc/ssl/openssl.cnf`
Loading an unmaintained user-space `-dev` OpenSSL provider into root daemons introduces privilege-boundary risks and potential TLS ClientHello compatibility regressions across `apt`, `python3`, and `curl`. Instead, terminate TLS 1.3 and DoT cleanly using Go `1.25+` stdlib binaries.

### 2. Deploy `pq-tls-proxy` in Front of Nginx
```bash
(cd cmd/pq-tls-proxy && go build -trimpath -ldflags="-s -w" -o /tmp/pq-tls-proxy .)
sudo install -m 0755 -o root -g root /tmp/pq-tls-proxy /usr/local/sbin/pq-tls-proxy
rm -f /tmp/pq-tls-proxy

# Update Nginx vhost to listen on loopback with PROXY protocol (see configs/nginx/services-proxy-protocol.conf.example)
sudo nginx -t && sudo systemctl reload nginx

sudo install -m 0644 configs/systemd/pq-tls-proxy.service /etc/systemd/system/pq-tls-proxy.service
sudo systemctl daemon-reload
sudo systemctl enable --now pq-tls-proxy.service
```

### 3. Deploy `pq-dot-proxy` & Harden `systemd-resolved`
```bash
(cd cmd/pq-dot-proxy && go build -trimpath -ldflags="-s -w" -o /tmp/pq-dot-proxy .)
sudo install -m 0755 -o root -g root /tmp/pq-dot-proxy /usr/local/sbin/pq-dot-proxy
rm -f /tmp/pq-dot-proxy

sudo install -m 0644 configs/systemd/pq-dot-proxy.service /etc/systemd/system/pq-dot-proxy.service
sudo systemctl daemon-reload
sudo systemctl enable --now pq-dot-proxy.service

# Test 127.0.0.54 directly before switching system DNS
dig +short @127.0.0.54 cloudflare.com A

# Route systemd-resolved through 127.0.0.54 and disable LLMNR/mDNS
sudo mkdir -p /etc/systemd/resolved.conf.d
sudo install -m 0644 configs/systemd/20-pqc-dns.conf /etc/systemd/resolved.conf.d/20-pqc-dns.conf
# Note: Remove any static per-link DNS= lines in /etc/systemd/network/*.network so Global PQ-DoT is authoritative
sudo systemctl restart systemd-resolved.service
```

### 4. VPN Guidance (WireGuard + Rosenpass)
Standard WireGuard uses Curve25519 for key exchange (symmetric ChaCha20-Poly1305 is PQ-safe). For self-hosted WireGuard tunnels, deploy **[Rosenpass](https://rosenpass.eu/)** to continuously rotate a hybrid post-quantum pre-shared key (Classic McEliece + ML-KEM/Kyber) into WireGuard's `PresharedKey` slot.

---

## P2 — Hardware Root of Trust, Firmware & Storage Encryption (Maintenance Window)

1. **Flash Latest UEFI/BIOS:** Update motherboard firmware (>2 years stale on baseline) to receive updated AGESA, microcode, and UEFI `db`/`dbx` revocation lists; run `fwupdmgr refresh && fwupdmgr get-updates`.
2. **Enable fTPM 2.0 & IOMMU in UEFI:** Verify `/dev/tpmrm0` appears after reboot and `fwupdmgr security` advances past `HSI:0!`.
3. **Enable UEFI Secure Boot & Remove `mitigations=off`:** Enroll MOK signing keys (`mokutil`) before enabling Secure Boot if using DKMS kernel modules (e.g., NVIDIA open kernel drivers). Remove `mitigations=off` from `/etc/default/grub` and run `sudo update-grub`.
4. **Provision CNSA 2.0 Data-at-Rest Encryption (`AES-256-XTS`):**
   - Create a LUKS2 (`--cipher aes-xts-plain64 --key-size 512 --hash sha512 --pbkdf argon2id`) encrypted volume for sensitive data and configure encrypted swap (or `zram`).
   - Pair full-disk LUKS2 + TPM 2.0 auto-unlock (`systemd-cryptenroll --tpm2-device=auto`) with P3.

---

## P3 — Strategic Upgrade to Ubuntu 26.04 LTS (Full Native OS-Wide PQC)

- **Ubuntu 22.04 LTS Standard Support ends April 2027.**
- **Ubuntu 26.04 LTS** delivers native, distro-maintained PQC across the entire OS:
  - **OpenSSL 3.5+:** Native FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), FIPS 205 (`SLH-DSA`), and default `X25519MLKEM768` + `TLS_AES_256_GCM_SHA384` across `nginx`, `curl`, `python3`, `git`, and `apt`.
  - **OpenSSH 10.2+:** Default hybrid **`mlkem768x25519-sha256`**, DSA fully removed, automatic PQ-downgrade warnings.
- **Recommended Path:** Back up data/configs to secondary storage and clean-install Ubuntu 26.04 LTS with **LUKS2 + TPM 2.0 + Secure Boot** enabled from day 1, retiring temporary P1 bridge daemons once native OpenSSL 3.5 handles `X25519MLKEM768` directly.
