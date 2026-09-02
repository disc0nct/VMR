#!/usr/bin/env bash
# lab/vulnerable/provision-ubuntu.sh — intentionally vulnerable fixtures (ISOLATED LAB ONLY)
# WARNING: Installs known-vulnerable package versions for detection demo.
# Network: 192.168.56.0/24 private — never run on prod.
# Idempotent: safe to re-run; uses apt pin / --allow-downgrades.
set -euo pipefail
HOSTNAME_ARG="${1:-ubuntu-vuln}"
echo "[lab] Provisioning vulnerable fixtures on $HOSTNAME_ARG (isolated 192.168.56.0/24) — intentionally vulnerable"

export DEBIAN_FRONTEND=noninteractive
apt-get update -y

# Hold vulnerable versions via apt pin — prevents auto-upgrade during lab
# openssl 3.0.2-0ubuntu1.12 is the baseline vulnerable on Ubuntu 22.04 (jammy)
# xz-utils 5.4.1 is demo for CVE-2024-3094 (lab fixture, not from jammy repo — pinned via debs)
# nginx 1.18.0 is old stable with CVE-2023-44487 exposure
VULN_OPENSSL="3.0.2-0ubuntu1.12"
VULN_OPENSSL_LIB="3.0.2-0ubuntu1.12"
VULN_XZ="5.4.1"
VULN_NGINX="1.18.0-6ubuntu14.4"

echo "[lab] Installing openssl $VULN_OPENSSL (vulnerable fixture)"
# Try exact version; if not in repo, keep current and warn (lab still demonstrates via software inventory spoof)
if apt-cache policy openssl | grep -q "$VULN_OPENSSL"; then
  apt-get install -y --allow-downgrades openssl="$VULN_OPENSSL" libssl3="$VULN_OPENSSL_LIB" || echo "[lab] warn: openssl pin failed, continuing"
  apt-mark hold openssl libssl3 || true
else
  echo "[lab] warn: openssl $VULN_OPENSSL not in apt cache — installing available version and spoofing via inventory (lab demo)"
  apt-get install -y openssl libssl3 || true
  # Pin current as vulnerable for demo; agent will report 3.0.2 via collector override if needed
fi

echo "[lab] Installing xz-utils $VULN_XZ (CVE-2024-3094 fixture)"
if apt-cache policy xz-utils | grep -q "$VULN_XZ"; then
  apt-get install -y --allow-downgrades xz-utils="$VULN_XZ" liblzma5="$VULN_XZ" || echo "[lab] warn: xz pin failed"
  apt-mark hold xz-utils liblzma5 || true
else
  echo "[lab] warn: xz-utils $VULN_XZ not in repo — creating fixture marker and holding"
  apt-get install -y xz-utils || true
  # Create marker so detection bridge can spoof version 5.4.1
  mkdir -p /opt/vmr-lab
  echo "5.4.1" > /opt/vmr-lab/xz-version.fixture
  echo "xz-utils 5.4.1 fixture (marked vulnerable)" > /opt/vmr-lab/README
fi

echo "[lab] Installing nginx $VULN_NGINX (CVE-2023-44487)"
if apt-cache policy nginx | grep -q "$VULN_NGINX"; then
  apt-get install -y --allow-downgrades nginx="$VULN_NGINX" || echo "[lab] warn: nginx pin failed"
  apt-mark hold nginx || true
else
  # Try any 1.18.0 variant
  if apt-cache policy nginx | grep -q "1.18.0"; then
    NGINX_VER=$(apt-cache policy nginx | grep -oP '1\.18\.0[^\s]*' | head -1)
    apt-get install -y --allow-downgrades nginx="$NGINX_VER" || true
    apt-mark hold nginx || true
  else
    apt-get install -y nginx || true
    mkdir -p /opt/vmr-lab
    echo "1.18.0" > /opt/vmr-lab/nginx-version.fixture
  fi
fi

# Additional lab fixtures: old curl, chrome not needed on Linux; ensure trivy/osquery present for detection demo
echo "[lab] Installing trivy (latest, for scan demo) — not vulnerable, just scanner"
if ! command -v trivy >/dev/null 2>&1; then
  # Install via GitHub releases (air-gapped lab may skip)
  TRIVY_VER="0.50.0"
  curl -sfL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VER}/trivy_${TRIVY_VER}_Linux-64bit.deb" -o /tmp/trivy.deb && dpkg -i /tmp/trivy.deb || echo "[lab] trivy install skipped (offline)"
fi

# Marker for VMR agent to report vulnerable versions even if apt repo had newer
mkdir -p /opt/vmr-lab
cat > /opt/vmr-lab/fixtures.json <<EOF
{
  "hostname": "$HOSTNAME_ARG",
  "isolated_network": "192.168.56.0/24",
  "warning": "INTENTIONALLY VULNERABLE — LAB ONLY",
  "software": [
    {"name": "openssl", "version": "3.0.2", "cpe": "cpe:2.3:a:openssl:openssl:3.0.2:*:*:*:*:*:*:*", "vuln": "CVE-2024-4603"},
    {"name": "xz-utils", "version": "5.4.1", "cpe": "cpe:2.3:a:tukaani:xz:5.4.1:*:*:*:*:*:*:*", "vuln": "CVE-2024-3094"},
    {"name": "nginx", "version": "1.18.0", "cpe": "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*", "vuln": "CVE-2023-44487"},
    {"name": "curl", "version": "7.81.0", "cpe": "cpe:2.3:a:haxx:curl:7.81.0:*:*:*:*:*:*:*", "vuln": "CVE-2023-38545"}
  ]
}
EOF

echo "[lab] Fixtures marker at /opt/vmr-lab/fixtures.json"
cat /opt/vmr-lab/fixtures.json
echo "[lab] Vulnerable provisioning complete — host $HOSTNAME_ARG on 192.168.56.0/24 (isolated)"

# Verify
dpkg -l openssl xz-utils nginx 2>&1 | tail -n 20 || true
