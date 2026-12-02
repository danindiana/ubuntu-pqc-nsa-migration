#!/usr/bin/env bash
# Non-destructive verification script for Post-Quantum Cryptography (P0 + P1) hardening
set -euo pipefail

HTTPS_HOST="${1:-127.0.0.1}"
HTTPS_PORT="${2:-443}"
SSH_PORT="${3:-22}"

echo "=== 1. OpenSSH Moduli Audit (< 3072 bits should be 0) ==="
if [ -r /etc/ssh/moduli ]; then
  awk '$5 < 3072 {lt++} $5 >= 3072 {ge++} END {print "moduli <3072:", lt+0, "| moduli >=3072:", ge+0}' /etc/ssh/moduli
else
  echo "Skipped: /etc/ssh/moduli not readable"
fi

echo "=== 2. OpenSSH Client KEX Priority ==="
ssh -G localhost | grep -E '^(kexalgorithms|ciphers|macs|gssapiauthentication)'

echo "=== 3. TLS 1.2 Rejection Test (${HTTPS_HOST}:${HTTPS_PORT}) ==="
if openssl s_client -connect "${HTTPS_HOST}:${HTTPS_PORT}" -tls1_2 </dev/null >/dev/null 2>&1; then
  echo "FAIL: TLS 1.2 was accepted on ${HTTPS_HOST}:${HTTPS_PORT}"
  exit 1
else
  echo "PASS: TLS 1.2 rejected on ${HTTPS_HOST}:${HTTPS_PORT}"
fi

echo "=== 4. TLS 1.3 + X25519MLKEM768 Negotiation Test ==="
if command -v node >/dev/null 2>&1; then
  node -e "
    const tls = require('tls');
    const s = tls.connect({ host: '${HTTPS_HOST}', port: ${HTTPS_PORT}, rejectUnauthorized: false, ALPNProtocols: ['h2', 'http/1.1'] }, () => {
      console.log('Protocol:', s.getProtocol(), '| Cipher:', s.getCipher().name, '| Group:', s.getEphemeralKeyInfo(), '| ALPN:', s.alpnProtocol);
      s.end();
    });
    s.on('error', (e) => { console.error(e.message); process.exit(1); });
  "
else
  openssl s_client -connect "${HTTPS_HOST}:${HTTPS_PORT}" -tls1_3 </dev/null 2>/dev/null | grep -E 'Protocol|Cipher|Server Temp Key|Peer signature|Peer signing'
fi

echo "=== 5. DNS Resolution & systemd-resolved Status ==="
if command -v resolvectl >/dev/null 2>&1; then
  resolvectl status | head -n 10
  resolvectl query cloudflare.com | head -n 5
fi
