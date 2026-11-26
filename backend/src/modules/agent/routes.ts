import { Router } from 'express';
import path from 'node:path';
import os from 'node:os';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { getLanUrls, enrollmentPayload, resolveServerUrl, resolveBootstrapOrigin, assertBootstrapOriginQuery, backendPort, invalidServerUrl, configuredPublicUrl, scriptOneLine, escapePsDoubleQuoted, escapePsSingleQuoted, escapeShDoubleQuoted, escapeShSingleQuoted } from '../../lib/net.js';
import { getOrCreateSigningKey, serverKeyFingerprint, serverKeyId } from '../../lib/pki.js';
import { registerDeviceResultKey } from '../../lib/command-store.js';
import { streamedFileDigest } from '../../lib/file-digest.js';
import { verifyResultKeyChallenge, issueResultKeyChallenge } from '../../lib/result-proof.js';
import { signArtifactManifest, verifyArtifactManifest, verifyArtifactManifestMetadata } from '../../lib/artifact-manifest.js';
// ONE derivation for every directory under the operator's staged mirror
// (lib/agent-mirror.ts). The bare DIST_DIR constant and the four constants
// derived from it that used to live in this file are gone: five restatements of
// one path, with the trivy copy duplicated verbatim in two other modules.
import { msuDir as storeMsuDir, msuCatalogPath as storeMsuCatalogPath, managersDir as mirrorManagersDir, packagesDir as mirrorPackagesDir, postureDir as mirrorPostureDir, trivyDir as mirrorTrivyDir, agentBinaryDir } from '../../lib/agent-mirror.js';
import { readPostureMeta } from '../../lib/posture-meta.js';
import { asyncHandler } from '../../middleware/async-handler.js';
// AG-029: the ONE pin-acceptance decision, shared with main.ts's device-identity
// gate and both EST routes, so an agent path, the acknowledgement path and the
// rotation path can never disagree about whether a pin is the device's.
import { acceptEstPinPresentation } from './est-pin.js';

export const agentRouter = Router();
// Wazuh-like install scripts — served with token injection for one-liner install
// Windows: powershell -ExecutionPolicy Bypass -Command "iwr -Uri http://vmr:3001/api/v1/agent/install.ps1?token=XXX -OutFile install.ps1; .\install.ps1"
// Linux:   curl -s http://vmr:3001/api/v1/agent/install.sh?token=XXX | sudo bash

function windowsInstallScript(serverUrl: string, failover: string[] = [], manifestUrl = '', keyFingerprint = ''): string {
  // S2: the failover list is baked into the agent config — drop anything that
  // is not a connectable http(s) URL so attacker bytes never ride along.
  const failoverList = [serverUrl, ...failover.filter(u => u && u !== serverUrl)].filter(u => !invalidServerUrl(u));
  const failoverJson = JSON.stringify(failoverList);
  return `# VMR Agent - Windows Plug & Play Install
# ONE COMMAND. No Python, no deps, no manual steps.
# Generated: ${new Date().toISOString()}
# Server: ${scriptOneLine(serverUrl)}
# Signed artifact manifest: ${scriptOneLine(manifestUrl || 'server default')}
# Expected server key fingerprint: ${scriptOneLine(keyFingerprint || 'server default')}
# NOTE: pure ASCII (no em-dashes) - PowerShell reads downloaded .ps1 files as
# ANSI, and multi-byte UTF-8 punctuation corrupts string parsing there.
# S2: serverUrl is escaped for the double-quoted assignment below (explicit
# ?serverUrl= is validated in resolveServerUrl; Host-derived fallbacks are
# attacker-controlled too, hence defense in depth here).
$ErrorActionPreference = "Stop"
$ServerUrl = "${escapePsDoubleQuoted(serverUrl)}"
$ExpectedServerKeyFingerprint = "${escapePsDoubleQuoted(keyFingerprint)}"
# Enroll token (H6 hygiene): NEVER baked into this script and NEVER passed on
# a command line - both persist in console transcripts, Task Scheduler
# definitions and service configs. Export it in THIS shell before running:
#   $env:VMR_ENROLL_TOKEN = '<enrollToken from the console: Devices > Enroll>'
$Token = $env:VMR_ENROLL_TOKEN
if ([string]::IsNullOrEmpty($Token)) {
  Write-Host "ERROR: VMR_ENROLL_TOKEN is not set." -ForegroundColor Red
  Write-Host "  Mint a token in the console (Devices > Enroll), then run:"
  Write-Host "    " + '$env:VMR_ENROLL_TOKEN = ' + "'<paste token>'" + '; .\\install.ps1'
  exit 1
}
$DataDir = "$env:ProgramData\\VMR"

Write-Host ""
Write-Host "=== VMR Agent - Plug & Play Install ===" -ForegroundColor Cyan
Write-Host "Server: $ServerUrl"
Write-Host ""

# 1. Admin check
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Host "ERROR: Run as Administrator" -ForegroundColor Red; exit 1
}

# 2. Download agent (single binary - includes collectors, enrollment, service)
New-Item -ItemType Directory -Force -Path $DataDir, "$DataDir\\queue" | Out-Null
Write-Host "[1/4] Downloading agent..." -ForegroundColor Yellow
$agentUrl = "$ServerUrl/api/v1/agent/download/vmr-agent-windows-amd64.exe"
Write-Host "      from $agentUrl"
Invoke-WebRequest -Uri $agentUrl -OutFile "$DataDir\\vmr-agent.exe" -UseBasicParsing -TimeoutSec 120
$dlLen = (Get-Item "$DataDir\\vmr-agent.exe").Length
if ($dlLen -lt 2000000) {
  Write-Host "ERROR: download too small ($dlLen bytes) - the server did not return the agent binary." -ForegroundColor Red
  Write-Host "      hint: on the server, run the backend from the repo with agent/dist built (see agent/README.md)" -ForegroundColor Yellow
  Remove-Item "$DataDir\\vmr-agent.exe" -Force -ErrorAction SilentlyContinue
  exit 1
}
Write-Host "      OK ($([math]::Round($dlLen/1MB,1)) MB)" -ForegroundColor Green

# 2b. Write config with server failover list (used if the primary address ever changes).
# Preserve serverPubKey from a previous install - reinstalling keeps the device
# identity, and without the key the agent refuses every signed command (fail-closed).
$OldPub = ""
if (Test-Path "$DataDir\\config.json") {
  try { $OldPub = (Get-Content "$DataDir\\config.json" -Raw | ConvertFrom-Json).serverPubKey } catch {}
}
if ($OldPub) { Write-Host "      preserving serverPubKey from previous install" -ForegroundColor DarkGray }
$ServerFailover = '${escapePsSingleQuoted(failoverJson)}'
$DataDirJson = $DataDir.Replace('\\', '\\\\')  # JSON-escape backslashes: C:\ProgramData\VMR would otherwise emit invalid \P escapes
$ConfigJson = '{ "serverUrl": "' + $ServerUrl + '", "serverUrls": ' + $ServerFailover + ', "enrollToken": "' + $Token + '", "dataDir": "' + $DataDirJson + '", "serverPubKey": "' + $OldPub + '", "serverKeyFingerprint": "' + $ExpectedServerKeyFingerprint + '" }'
Set-Content -Path "$DataDir\\config.json" -Value $ConfigJson -Encoding Ascii

# 3. Install as Windows service (the agent auto-enrolls on first boot using the token).
# H6: the token travels via the VMR_ENROLL_TOKEN environment reference
# (-tokenEnv), NEVER as a -token value on the command line (visible in
# process listings and persisted in service/scheduled-task definitions).
# Guard: with ErrorActionPreference=Stop, any stderr line the agent writes (debug
# output) becomes a TERMINATING NativeCommandError under 2>&1 - run the native
# call with Continue restored locally, then decide on $LASTEXITCODE.
Write-Host "[2/4] Installing service..." -ForegroundColor Yellow
$PrevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
& "$DataDir\\vmr-agent.exe" -svc install -config "$DataDir\\config.json" -server $ServerUrl -tokenEnv VMR_ENROLL_TOKEN 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) {
  # Fallback: scheduled task
  Write-Host "      Service install failed, using scheduled task" -ForegroundColor Yellow
  $action = New-ScheduledTaskAction -Execute "$DataDir\\vmr-agent.exe" -Argument "-config \`"$DataDir\\config.json\`" -server \`"$ServerUrl\`" -tokenEnv VMR_ENROLL_TOKEN"
  $trigger = New-ScheduledTaskTrigger -AtLogon
  Register-ScheduledTask -TaskName "VMR Agent" -Action $action -Trigger $trigger -RunLevel Highest -Force | Out-Null
  Start-Process -FilePath "$DataDir\\vmr-agent.exe" -ArgumentList "-config","$DataDir\\config.json","-server",$ServerUrl,"-tokenEnv","VMR_ENROLL_TOKEN" -WindowStyle Hidden
} else {
  Write-Host "      OK (auto-start on boot)" -ForegroundColor Green
}
$ErrorActionPreference = $PrevEap

Write-Host "[3/4] Waiting for enrollment + first scan..." -ForegroundColor Yellow
Start-Sleep -Seconds 10
$deviceId = "unknown"
# PS3+ null-coalescing is not available on PS 5.0/5.1 - plain if/else instead.
$deviceId = "unknown"
try { $tmpId = Get-Content "$DataDir\\device_id" -ErrorAction SilentlyContinue; if ($tmpId) { $deviceId = "$tmpId" } } catch {}
Write-Host "      Device ID: $deviceId" -ForegroundColor Green

Write-Host "[4/4] Agent will auto-install trivy; osquery installs on Windows (Linux needs a mirrored .deb)" -ForegroundColor Yellow
Start-Sleep -Seconds 5

Write-Host ""
Write-Host "=== VMR Agent Installed - Plug && Play ===" -ForegroundColor Cyan
Write-Host "  Device ID: $deviceId"
Write-Host "  Service:   auto-start on boot"
Write-Host "  Scan:      every 6h + heartbeat every 30s"
Write-Host "  Tools:     trivy auto-install; osquery on Windows (Linux needs a mirrored .deb)"
Write-Host "  Console:   http://localhost:3000"
Write-Host ""
`;
}

function linuxInstallScript(serverUrl: string, failover: string[] = [], manifestUrl = '', keyFingerprint = ''): string {
  // S2: the failover list is baked into the agent config — drop anything that
  // is not a connectable http(s) URL so attacker bytes never ride along.
  const failoverList = [serverUrl, ...failover.filter(u => u && u !== serverUrl)].filter(u => !invalidServerUrl(u));
  const failoverJson = JSON.stringify(failoverList);
  return `#!/bin/bash
# VMR Agent — Linux Plug & Play Install
# ONE COMMAND. No Python, no deps, no manual steps.
# Generated: ${new Date().toISOString()}
# Server: ${scriptOneLine(serverUrl)}
# Signed artifact manifest: ${scriptOneLine(manifestUrl || 'server default')}
# Expected server key fingerprint: ${scriptOneLine(keyFingerprint || 'server default')}
set -e
SERVER_URL="${escapeShDoubleQuoted(serverUrl)}"
EXPECTED_SERVER_KEY_FINGERPRINT="${escapeShDoubleQuoted(keyFingerprint)}"
# Enroll token (H6 hygiene): NEVER baked into this script. Export before running:
#   export VMR_ENROLL_TOKEN='<enrollToken from the console: Devices > Enroll>'
TOKEN="\${VMR_ENROLL_TOKEN:-}"
if [ -z "$TOKEN" ]; then
  echo "ERROR: VMR_ENROLL_TOKEN is not set."
  echo "  Mint a token in the console (Devices > Enroll), then run:"
  echo "    export VMR_ENROLL_TOKEN='<paste token>'; curl -s $SERVER_URL/api/v1/agent/install.sh | sudo -E bash"
  exit 1
fi
DATA_DIR="/var/lib/vmr"

echo ""
echo "=== VMR Agent — Plug & Play Install ==="
echo "Server: $SERVER_URL"

# 1. Root check
if [ "$EUID" -ne 0 ]; then echo "ERROR: Run as root (sudo)"; exit 1; fi

# 2. Download agent binary (single binary — includes collectors, enrollment, service)
mkdir -p "$DATA_DIR/queue"
chmod 700 "$DATA_DIR"
ARCH=$(uname -m)
case "$ARCH" in
  x86_64) AGENT_FILE="vmr-agent-linux-amd64" ;;
  aarch64|arm64) AGENT_FILE="vmr-agent-linux-arm64" ;;
  *) echo "ERROR: Unsupported arch $ARCH"; exit 1 ;;
esac
echo "[1/4] Downloading agent ($AGENT_FILE)..."
AGENT_URL="$SERVER_URL/api/v1/agent/download/$AGENT_FILE"
echo "      from $AGENT_URL"
# A stale DIRECTORY at the binary path (left by a previous failed install) makes
# curl fail with "curl: (23) Failed writing body (0 != N)" — it receives bytes but
# cannot open the output file. Remove it before downloading.
if [ -d "$DATA_DIR/vmr-agent" ]; then
  echo "      removing stale directory $DATA_DIR/vmr-agent from a previous failed install"
  rm -rf "$DATA_DIR/vmr-agent"
fi
# Stop a running agent first so the binary can be replaced cleanly.
if command -v systemctl &>/dev/null && systemctl is-active --quiet vmr-agent.service 2>/dev/null; then
  echo "      stopping existing vmr-agent.service"
  systemctl stop vmr-agent.service 2>/dev/null || true
fi
# Writability pre-check with an actionable error. curl error 23 ("Failed writing
# body", 0 bytes written) ALWAYS means the local file cannot be created —
# disk full, read-only mount, or bad permissions — never a server problem.
if ! touch "$DATA_DIR/.writetest" 2>/dev/null; then
  echo "ERROR: cannot write to $DATA_DIR"
  echo "      diagnose on this host: df -h $DATA_DIR ; ls -ld $DATA_DIR ; mount | grep ' /var '"
  df -h "$DATA_DIR" 2>/dev/null || true
  ls -ld "$DATA_DIR" 2>/dev/null || true
  exit 1
fi
rm -f "$DATA_DIR/.writetest"
# Download to a .tmp file (atomic move only on success — never leave a truncated binary).
DOWNLOAD_OK=0
# --retry-all-errors needs curl >= 7.71 (Ubuntu 20.04 ships 7.68) — detect support.
CURL_RETRY="--retry 3"
if command -v curl &>/dev/null && curl --help 2>/dev/null | grep -q "retry-all-errors"; then
  CURL_RETRY="$CURL_RETRY --retry-all-errors"
fi
if command -v curl &>/dev/null; then
  if curl -fSL $CURL_RETRY --connect-timeout 20 "$AGENT_URL" -o "$DATA_DIR/vmr-agent.tmp" 2>"$DATA_DIR/download.err"; then
    DOWNLOAD_OK=1
  else
    echo "      curl failed:"
    sed 's/^/      /' "$DATA_DIR/download.err" 2>/dev/null || true
  fi
elif command -v wget &>/dev/null; then
  if wget --tries=3 --timeout=20 -q "$AGENT_URL" -O "$DATA_DIR/vmr-agent.tmp" 2>"$DATA_DIR/download.err"; then
    DOWNLOAD_OK=1
  else
    echo "      wget failed:"
    sed 's/^/      /' "$DATA_DIR/download.err" 2>/dev/null || true
  fi
else
  echo "ERROR: curl or wget required"; exit 1
fi
if [ "$DOWNLOAD_OK" != "1" ]; then
  echo "Download failed"
  echo "      hint: check the server is reachable: curl -s $SERVER_URL/api/v1/health"
  rm -f "$DATA_DIR/vmr-agent.tmp"
  exit 1
fi
# Sanity: the real agent binary is several MB. A few KB means the server returned
# an error page (e.g. artifact not built) — show it instead of installing garbage.
SIZE=$(wc -c < "$DATA_DIR/vmr-agent.tmp" 2>/dev/null | tr -d ' ' || echo 0)
if [ -z "$SIZE" ] || [ "$SIZE" -lt 2000000 ]; then
  echo "ERROR: download too small (\${SIZE:-0} bytes) — the server did not return the agent binary."
  echo "      server reply (first bytes):"
  head -c 500 "$DATA_DIR/vmr-agent.tmp" 2>/dev/null; echo ""
  echo "      hint: on the server, run the backend from the repo with agent/dist built (see agent/README.md)"
  rm -f "$DATA_DIR/vmr-agent.tmp"
  exit 1
fi
mv -f "$DATA_DIR/vmr-agent.tmp" "$DATA_DIR/vmr-agent"
echo "      OK ($SIZE bytes)"
chmod 700 "$DATA_DIR/vmr-agent"

# 3. Write config — agent auto-enrolls on first boot using the token.
# serverUrls is the failover list the agent rotates through if the primary moves.
# Preserve serverPubKey from a previous install: reinstalling keeps the existing
# device identity (device_id is not deleted), and without the key the agent
# refuses every signed command (fail-closed) — including uninstall.
echo "[2/4] Configuring..."
FAILOVER_JSON='${escapeShSingleQuoted(failoverJson)}'
OLD_PUB=""
if [ -f "$DATA_DIR/config.json" ]; then
  OLD_PUB=$(sed -n 's/.*"serverPubKey"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\\1/p' "$DATA_DIR/config.json" 2>/dev/null | head -1)
  [ -n "$OLD_PUB" ] && echo "      preserving serverPubKey from previous install"
fi
cat > "$DATA_DIR/config.json" <<EOF2
{"serverUrl":"$SERVER_URL","serverUrls":$FAILOVER_JSON,"enrollToken":"$TOKEN","dataDir":"$DATA_DIR","serverPubKey":"$OLD_PUB","serverKeyFingerprint":"$EXPECTED_SERVER_KEY_FINGERPRINT"}
EOF2

# 4. Create systemd service (auto-start on boot, auto-restart on crash)
echo "[3/4] Installing systemd service..."
cat > /etc/systemd/system/vmr-agent.service <<EOF3
[Unit]
Description=VMR Agent - Vulnerability Management & Remediation
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$DATA_DIR/vmr-agent -config $DATA_DIR/config.json
Restart=always
RestartSec=10
User=root

[Install]
WantedBy=multi-user.target
EOF3
systemctl daemon-reload
systemctl enable --now vmr-agent.service

# 5. Wait for enrollment + first scan
echo "[4/4] Waiting for enrollment + first scan..."
sleep 10
DEVICE_ID=$(cat "$DATA_DIR/device_id" 2>/dev/null || echo "enrolling...")

echo ""
echo "=== VMR Agent Installed — Plug & Play ==="
echo "  Device ID: $DEVICE_ID"
echo "  Service:   auto-start on boot (systemd)"
echo "  Scan:      every 6h + heartbeat every 30s"
echo "  Tools:     trivy auto-install; osquery on Windows (Linux needs a mirrored .deb)"
echo "  Logs:      journalctl -u vmr-agent -f"
echo "  Console:   http://localhost:3000"
echo ""
`;
}

// Extra LAN addresses baked into install configs as the agent failover list.
function failoverExtras(primary: string): string[] {
  // AG-007: a configured origin is an allow-list of one. Never mix Host/LAN
  // discoveries into a production bootstrap config, and never bake a
  // candidate whose scheme the primary does not use (a TLS primary must not
  // gain a plaintext LAN fallback).
  if (configuredPublicUrl() || process.env.NODE_ENV === 'production') return [];
  try {
    const primaryScheme = new URL(primary).protocol.replace(':', '');
    return getLanUrls(backendPort()).urls
      .map(u => u.url)
      .filter(u => u && u !== primary && new URL(u).protocol.replace(':', '') === primaryScheme);
  } catch {
    return [];
  }
}

const MAX_MANIFEST_BYTES = 64 * 1024;
const MAX_BOOTSTRAP_ARTIFACT_BYTES = 512 * 1024 * 1024;

function artifactPath(file: string): string | null {
  if (!DIST_FILES[file] || file !== path.basename(file)) return null;
  const p = path.join(agentBinaryDir(), file);
  const root = path.resolve(agentBinaryDir());
  if (path.dirname(path.resolve(p)) !== root) return null;
  return p;
}

function manifestError(res: any): void {
  // Stable P0 response contract: never include the remote URL, attacker
  // origin, key material, or a parser error in the body.
  res.status(422).json({ error: 'artifact verification failed', code: 'ARTIFACT_SIGNATURE_INVALID' });
}

function installerServerUrl(req: any): string {
  if (process.env.NODE_ENV === 'production') {
    const origin = resolveBootstrapOrigin(req).origin;
    assertBootstrapOriginQuery(req, origin);
    return origin;
  }
  return resolveServerUrl(req);
}

function requireManifestOrigin(raw: unknown, expectedOrigin: string): URL {
  if (typeof raw !== 'string' || !raw.trim()) throw new Error('manifest URL is required');
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    throw new Error('manifest URL is invalid');
  }
  if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) throw new Error('manifest URL is invalid');
  if (parsed.origin !== expectedOrigin) throw new Error('manifest origin is not configured');
  return parsed;
}

async function fetchPinnedManifest(parsed: URL): Promise<any> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10_000);
  try {
    // redirect:error is deliberate: a same-origin manifest may not bounce the
    // privileged request to another host. The caller has already checked the
    // exact origin before this function is reached.
    const response = await fetch(parsed, { redirect: 'error', signal: controller.signal, headers: { accept: 'application/json' } });
    if (!response.ok) throw new Error('manifest fetch failed');
    const declared = Number(response.headers.get('content-length') || 0);
    if (Number.isFinite(declared) && declared > MAX_MANIFEST_BYTES) throw new Error('manifest is too large');
    const text = await response.text();
    if (Buffer.byteLength(text, 'utf8') > MAX_MANIFEST_BYTES) throw new Error('manifest is too large');
    try {
      return JSON.parse(text);
    } catch {
      throw new Error('manifest is not JSON');
    }
  } finally {
    clearTimeout(timer);
  }
}

async function readPinnedArtifact(url: URL, limit: number): Promise<Buffer | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 30_000);
  try {
    const response = await fetch(url, { redirect: 'error', signal: controller.signal });
    if (response.status === 404) {
      try { await response.body?.cancel(); } catch {}
      return null;
    }
    if (!response.ok) throw new Error('artifact fetch failed');
    const declared = Number(response.headers.get('content-length') || 0);
    if (Number.isFinite(declared) && declared > limit) throw new Error('artifact is too large');
    if (!response.body) throw new Error('artifact response has no body');
    const reader = response.body.getReader();
    const chunks: Buffer[] = [];
    let total = 0;
    try {
      for (;;) {
        const part = await reader.read();
        if (part.done) break;
        const chunk = Buffer.from(part.value);
        total += chunk.length;
        if (total > limit) throw new Error('artifact is too large');
        chunks.push(chunk);
      }
    } finally {
      try { reader.releaseLock(); } catch {}
    }
    return Buffer.concat(chunks, total);
  } finally {
    clearTimeout(timer);
  }
}

async function verifyInstallerManifest(rawUrl: unknown, expectedOrigin: string): Promise<{ url: string; fingerprint: string }> {
  const parsed = requireManifestOrigin(rawUrl, expectedOrigin);
  const manifest = await fetchPinnedManifest(parsed);
  let key: { publicKeyB64: string; privateKeyB64: string };
  try {
    key = getOrCreateSigningKey();
  } catch {
    throw new Error('signing trust material is unavailable');
  }
  const verified = verifyArtifactManifestMetadata(manifest, key.publicKeyB64);
  if (!verified.ok || verified.manifest.origin !== expectedOrigin) throw new Error('manifest verification failed');
  const file = verified.manifest.file;
  if (!DIST_FILES[file]) throw new Error('manifest artifact is not allow-listed');

  // When the artifact is locally staged, verify the exact bytes as well as
  // the signed metadata. The temporary/remote path is intentionally not
  // written into the live distribution directory.
  const local = artifactPath(file);
  if (local && fs.existsSync(local)) {
    const result = verifyArtifactManifest(verified.manifest, fs.readFileSync(local), key.publicKeyB64, expectedOrigin);
    if (!result.ok) throw new Error('artifact bytes failed verification');
  } else {
    // A remote manifest may describe an artifact served by the same origin.
    // A 404 is tolerated for the probe/manifest-only contract; any other
    // transport error is a failed trust decision.
    const artifactUrl = new URL(`/api/v1/agent/download/${encodeURIComponent(file)}`, expectedOrigin);
    const bytes = await readPinnedArtifact(artifactUrl, MAX_BOOTSTRAP_ARTIFACT_BYTES);
    if (bytes) {
      // Stage remote bytes privately, verify, and always remove the staging
      // directory. A failed download/verification never leaves executable
      // bytes in a cache or distribution directory.
      const staging = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-bootstrap-'));
      const staged = path.join(staging, file);
      try {
        fs.writeFileSync(staged, bytes, { mode: 0o600 });
        const result = verifyArtifactManifest(verified.manifest, fs.readFileSync(staged), key.publicKeyB64, expectedOrigin);
        if (!result.ok) throw new Error('artifact bytes failed verification');
      } finally {
        fs.rmSync(staging, { recursive: true, force: true });
      }
    }
  }
  return { url: parsed.toString(), fingerprint: verified.manifest.keyFingerprint };
}

function manifestKeyFingerprint(): string {
  try {
    return serverKeyFingerprint();
  } catch {
    return '';
  }
}

async function sendInstaller(req: any, res: any, kind: 'windows' | 'win7' | 'linux'): Promise<void> {
  void (req.query.token as string | undefined);
  let serverUrl: string;
  try {
    serverUrl = installerServerUrl(req);
  } catch (e: any) {
    const status = e?.status === 400 ? 400 : 503;
    if (status === 400) return res.status(400).json({ error: 'bootstrap origin is operator-configured', code: 'BOOTSTRAP_ORIGIN_CONFLICT' });
    return res.status(503).json({ error: 'bootstrap origin is not configured', code: 'BOOTSTRAP_ORIGIN_UNCONFIGURED' });
  }
  let manifestUrl = '';
  let keyFingerprint = manifestKeyFingerprint();
  const rawManifest = req.query?.manifestUrl;
  if (rawManifest !== undefined && rawManifest !== null && String(rawManifest).trim()) {
    try {
      const configured = configuredPublicUrl();
      if (configured) {
        let serverOrigin = '';
        try { serverOrigin = new URL(serverUrl).origin; } catch { throw new Error('server origin is invalid'); }
        if (serverOrigin !== configured) throw new Error('server origin is not configured');
      }
      const verified = await verifyInstallerManifest(rawManifest, resolveBootstrapOrigin(req).origin);
      manifestUrl = verified.url;
      keyFingerprint = verified.fingerprint;
    } catch {
      return manifestError(res);
    }
  }
  const failover = failoverExtras(serverUrl);
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="install${kind === 'windows' ? '.ps1' : kind === 'win7' ? '-win7.ps1' : '.sh'}"`);
  if (kind === 'windows') return res.send(windowsInstallScript(serverUrl, failover, manifestUrl, keyFingerprint));
  if (kind === 'win7') return res.send(windowsInstallScriptLegacy(serverUrl, failover, manifestUrl, keyFingerprint));
  return res.send(linuxInstallScript(serverUrl, failover, manifestUrl, keyFingerprint));
}

agentRouter.get('/install.ps1', (req, res) => { void sendInstaller(req, res, 'windows'); });

// Windows 7 / Server 2008 R2 variant: Go 1.20-built binary (modern Go cannot run
// there) + a PowerShell 2.0-compatible script. PS2.0 (Win7 default) predates the
// web-request cmdlet, the -Raw switch, the JSON cmdlet, the null-coalescing
// operator, and the ScheduledTasks module — hence WebClient, regex JSON peek,
// if/else, and schtasks.exe below. Kept as a SEPARATE artifact + script so the
// modern-Windows installer is untouched.
function windowsInstallScriptLegacy(serverUrl: string, failover: string[] = [], manifestUrl = '', keyFingerprint = ''): string {
  // S2: the failover list is baked into the agent config — drop anything that
  // is not a connectable http(s) URL so attacker bytes never ride along.
  const failoverList = [serverUrl, ...failover.filter(u => u && u !== serverUrl)].filter(u => !invalidServerUrl(u));
  const failoverJson = JSON.stringify(failoverList);
  return `# VMR Agent - Windows 7 / Server 2008 R2 Install (PowerShell 2.0 compatible)
# Generated: ${new Date().toISOString()}
# Server: ${scriptOneLine(serverUrl)}
# Signed artifact manifest: ${scriptOneLine(manifestUrl || 'server default')}
# Expected server key fingerprint: ${scriptOneLine(keyFingerprint || 'server default')}
$ErrorActionPreference = "Stop"
$ServerUrl = "${escapePsDoubleQuoted(serverUrl)}"
$ExpectedServerKeyFingerprint = "${escapePsDoubleQuoted(keyFingerprint)}"
# Enroll token (H6 hygiene): NEVER baked into this script and NEVER passed on
# a command line. Export it in THIS shell before running:
#   $env:VMR_ENROLL_TOKEN = '<enrollToken from the console: Devices > Enroll>'
$Token = $env:VMR_ENROLL_TOKEN
if ([string]::IsNullOrEmpty($Token)) {
  Write-Host "ERROR: VMR_ENROLL_TOKEN is not set. Mint a token in the console (Devices > Enroll), then run:" -ForegroundColor Red
  Write-Host "  " + '$env:VMR_ENROLL_TOKEN = ' + "'<paste token>'" + '; .\\install-win7.ps1'
  exit 1
}
$DataDir = "$env:ProgramData\\VMR"

Write-Host ""
Write-Host "=== VMR Agent - Windows 7 Install ===" -ForegroundColor Cyan
Write-Host "Server: $ServerUrl"
Write-Host ""

# 1. Admin check
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Host "ERROR: Run as Administrator" -ForegroundColor Red; exit 1
}

# 2. Download the Win7-compatible agent binary (Go 1.20 build; modern Go cannot run on Win7)
New-Item -ItemType Directory -Force -Path $DataDir, "$DataDir\\queue" | Out-Null
Write-Host "[1/4] Downloading agent (Windows 7 build)..." -ForegroundColor Yellow
$agentUrl = "$ServerUrl/api/v1/agent/download/vmr-agent-windows-amd64-win7.exe"
Write-Host "      from $agentUrl"
$client = New-Object System.Net.WebClient
$client.DownloadFile($agentUrl, "$DataDir\\vmr-agent.exe")
$dlLen = (Get-Item "$DataDir\\vmr-agent.exe").Length
if ($dlLen -lt 2000000) {
  Write-Host "ERROR: download too small ($dlLen bytes) - the server did not return the agent binary." -ForegroundColor Red
  Remove-Item "$DataDir\\vmr-agent.exe" -Force -ErrorAction SilentlyContinue
  exit 1
}
Write-Host "      OK ($([math]::Round($dlLen/1MB,1)) MB)" -ForegroundColor Green

# 2b. Write config with failover list. Preserve serverPubKey from a previous
# install: reinstalling keeps the device identity, and without the key the agent
# refuses every signed command (fail-closed). PS2.0 lacks the JSON cmdlet, so
# peek at the key with a regex on the raw text.
$OldPub = ""
if (Test-Path "$DataDir\\config.json") {
  try {
    $OldJson = [System.IO.File]::ReadAllText("$DataDir\\config.json")
    if ($OldJson -match '"serverPubKey"\\s*:\\s*"([^"]*)"') { $OldPub = $Matches[1] }
  } catch {}
}
if ($OldPub) { Write-Host "      preserving serverPubKey from previous install" -ForegroundColor DarkGray }
$ServerFailover = '${escapePsSingleQuoted(failoverJson)}'
$DataDirJson = $DataDir.Replace('\\', '\\\\')  # JSON-escape backslashes: C:\ProgramData\VMR would otherwise emit invalid \P escapes
$ConfigJson = '{ "serverUrl": "' + $ServerUrl + '", "serverUrls": ' + $ServerFailover + ', "enrollToken": "' + $Token + '", "dataDir": "' + $DataDirJson + '", "serverPubKey": "' + $OldPub + '", "serverKeyFingerprint": "' + $ExpectedServerKeyFingerprint + '" }'
Set-Content -Path "$DataDir\\config.json" -Value $ConfigJson -Encoding Ascii

# 3. Install as Windows service (x/sys svc works on Win7). Fallback: schtasks
# (PS2.0/Win7 has no ScheduledTasks module). H6: the token travels via the
# VMR_ENROLL_TOKEN environment reference (-tokenEnv), NEVER as a -token
# value on the command line. Guard: with ErrorActionPreference=Stop,
# PS2.0 turns every native stderr line (agent debug output) into a TERMINATING
# error under 2>&1 - so run the native calls with Continue restored locally.
Write-Host "[2/4] Installing service..." -ForegroundColor Yellow
$PrevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
& "$DataDir\\vmr-agent.exe" -svc install -config "$DataDir\\config.json" -server $ServerUrl -tokenEnv VMR_ENROLL_TOKEN 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) {
  Write-Host "      Service install failed, using scheduled task" -ForegroundColor Yellow
  schtasks /Create /F /SC ONLOGON /RL HIGHEST /TN "VMR Agent" /TR "$DataDir\\vmr-agent.exe -config $DataDir\\config.json -server $ServerUrl -tokenEnv VMR_ENROLL_TOKEN" 2>&1 | Out-Null
  Start-Process -FilePath "$DataDir\\vmr-agent.exe" -ArgumentList "-config","$DataDir\\config.json","-server",$ServerUrl,"-tokenEnv","VMR_ENROLL_TOKEN" -WindowStyle Hidden
} else {
  Write-Host "      OK (auto-start on boot)" -ForegroundColor Green
}
$ErrorActionPreference = $PrevEap

Write-Host "[3/4] Waiting for enrollment + first scan..." -ForegroundColor Yellow
Start-Sleep -Seconds 10
$deviceId = "unknown"
if (Test-Path "$DataDir\\device_id") { $deviceId = (Get-Content "$DataDir\\device_id" -ErrorAction SilentlyContinue | Select-Object -First 1) }
if ([string]::IsNullOrEmpty($deviceId)) { $deviceId = "unknown" }
Write-Host "      Device ID: $deviceId" -ForegroundColor Green

Write-Host "[4/4] Agent will auto-install trivy; osquery installs on Windows (Linux needs a mirrored .deb)" -ForegroundColor Yellow
Start-Sleep -Seconds 5

Write-Host ""
Write-Host "=== VMR Agent Installed - Plug && Play ===" -ForegroundColor Cyan
Write-Host "  Device ID: $deviceId"
Write-Host "  Service:   auto-start on boot"
Write-Host "  Console:   http://localhost:3000"
Write-Host ""
`;
}

agentRouter.get('/install-win7.ps1', (req, res) => { void sendInstaller(req, res, 'win7'); });

agentRouter.get('/install.sh', (req, res) => { void sendInstaller(req, res, 'linux'); });

// Server base URLs for THIS host (console enrollment wizard). Agents on other
// machines must use one of these — never localhost.
agentRouter.get('/server-urls', asyncHandler(async (_req, res) => {
  // AG-007: in production this is the same pinned seam the heartbeat
  // advertises, and an unconfigured origin fails closed instead of listing
  // plaintext LAN addresses an agent would persist as its failover pool.
  // OUTSIDE production the console may offer discovered LAN addresses
  // alongside the configured origin (enrollmentServerUrls documents the
  // bounds): a pinned `SERVER_URL` left over from a previous network otherwise
  // strands every install after an Ethernet -> Wi-Fi move.
  // The default-route probe only ORDERS the list: it answers "which of my
  // adapters is the machine actually using right now". `enrollmentPayload`
  // owns that whole decision (and skips the probe in production), so this
  // handler cannot forget to pass the answer through.
  const payload = await enrollmentPayload();
  if (payload.addresses.length === 0) {
    return res.status(503).json({ error: 'server origin is not configured', code: 'BOOTSTRAP_ORIGIN_UNCONFIGURED', urls: [], addresses: [], primary: '', widening: payload.widening, port: backendPort() });
  }
  return res.json({ ...payload, port: backendPort() });
}));

// Serve collector.py directly (for install scripts to download) — Windows native, no WSL
agentRouter.get('/collector.py', (req, res) => {
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  try {
    // Try to serve real collector from disk (backend -> ../../agent/collector/collect.py)
    const here = path.dirname(fileURLToPath(import.meta.url));
    const p = path.resolve(here, '../../../../agent/collector/collect.py');
    if (fs.existsSync(p)) {
      const txt = fs.readFileSync(p, 'utf8');
      res.setHeader('Content-Disposition', 'attachment; filename="collect.py"');
      return res.send(txt);
    }
  } catch {}
  // Fallback stub
  res.send(`#!/usr/bin/env python3\n# VMR collector stub — replace with agent/collector/collect.py\nimport json, platform; print(json.dumps({"hostname": platform.node(), "os": platform.system()}))`);
});

// Agent binary distribution — real compiled artifacts from agent/dist (or agent/supervisor for local exe)
const DIST_FILES: Record<string, { file: string; type: string }> = {
  'vmr-agent-windows-amd64.exe': { file: 'vmr-agent-windows-amd64.exe', type: 'application/octet-stream' },
  'vmr-agent-windows-amd64-win7.exe': { file: 'vmr-agent-windows-amd64-win7.exe', type: 'application/octet-stream' },
  'vmr-agent-linux-amd64': { file: 'vmr-agent-linux-amd64', type: 'application/octet-stream' },
  'vmr-agent-linux-arm64': { file: 'vmr-agent-linux-arm64', type: 'application/octet-stream' },
  'collect.py': { file: 'collect.py', type: 'text/x-python' },
};

// Real signed bootstrap manifest. The artifact name is an allow-list entry,
// never a caller-supplied path. VMR_P0_PROBE_ROOT (honored only by tests, and
// only for the binaries — see lib/agent-mirror.ts) lets a disposable fixture
// exercise this route without touching agent/dist.
agentRouter.get('/install-manifest', (req, res) => {
  const file = typeof req.query.artifact === 'string' ? req.query.artifact.trim() : '';
  if (!file || !DIST_FILES[file] || file !== path.basename(file)) {
    return res.status(400).json({ error: 'artifact must be an allow-listed file', code: 'VALIDATION' });
  }
  const artifact = artifactPath(file);
  if (!artifact || !fs.existsSync(artifact)) {
    return res.status(404).json({ error: 'Artifact not built', code: 'ARTIFACT_NOT_FOUND' });
  }
  let origin: string;
  try {
    origin = resolveBootstrapOrigin(req).origin;
  } catch (e: any) {
    return res.status(503).json({ error: 'bootstrap origin is not configured', code: 'BOOTSTRAP_ORIGIN_UNCONFIGURED' });
  }
  let key: { publicKeyB64: string; privateKeyB64: string };
  try {
    key = getOrCreateSigningKey();
  } catch {
    return res.status(503).json({ error: 'bootstrap trust material is unavailable', code: 'TRUST_MATERIAL_UNAVAILABLE' });
  }
  const bytes = fs.readFileSync(artifact);
  if (bytes.length > MAX_BOOTSTRAP_ARTIFACT_BYTES) return manifestError(res);
  try {
    const manifest = signArtifactManifest({ origin, file, sizeBytes: bytes.length, sha256: crypto.createHash('sha256').update(bytes).digest('hex'), keyId: serverKeyId() }, key.privateKeyB64);
    return res.json(manifest);
  } catch {
    return manifestError(res);
  }
});

agentRouter.get('/download/:file', (req, res) => {
  const entry = DIST_FILES[req.params.file];
  if (!entry) return res.status(404).json({ error: 'Unknown artifact', available: Object.keys(DIST_FILES) });
  // agentBinaryDir() and NOTHING else. The signed manifest above, this stream
  // and the listing below must all read the SAME directory, or a test that
  // stages a probe root gets a manifest for bytes it can never download.
  //
  // A second candidate used to sit in this array (agent/supervisor/
  // vmr-agent.exe, for local development) behind a `basename === entry.file`
  // guard that could never match: every allow-listed name is
  // `vmr-agent-<os>-<arch>`, so that path was unreachable while still being
  // read as a second answer to "where are the agent binaries" - a restated
  // repo path outside lib/agent-mirror.ts, exactly the shape this file's
  // mirror discipline exists to prevent. Its absolute paths were also echoed
  // in the 404 body, and this route is ANONYMOUS (bootstrap), so an
  // unprivileged caller could read the server's local directory layout out of
  // it. The 404 now names the artifact and the build step, nothing else.
  const p = path.join(agentBinaryDir(), entry.file);
  if (!fs.existsSync(p)) {
    return res.status(404).json({ error: 'Artifact not built. Run: go build (see agent/README.md)', file: entry.file });
  }
  res.setHeader('Content-Type', entry.type);
  res.setHeader('Content-Disposition', `attachment; filename="${entry.file}"`);
  return res.sendFile(p);
});
agentRouter.get('/downloads', (_req, res) => {
  const avail = Object.entries(DIST_FILES).map(([route, e]) => {
    const p = path.join(agentBinaryDir(), e.file);
    return { route: `/api/v1/agent/download/${route}`, file: e.file, sizeBytes: fs.existsSync(p) ? fs.statSync(p).size : null };
  });
  res.json({ downloads: avail, install: { windows: '/api/v1/agent/install.ps1?token=…', linux: '/api/v1/agent/install.sh?token=…' } });
});

// KB .msu catalog: operators drop Windows Update Standalone Installers into
// agent/dist/msu/ and list them in agent/dist/msu-catalog.json
// ({ "<KB number>": { "file": "<name>.msu", "sha256": "<hex>" } }). Agents
// running patch_install fetch them here and install via
// `wusa <file> /quiet /norestart` — the only reliable KB-install path on
// legacy Windows (bare `wusa /kb:` only works for UNinstall).
// CATALOG CONTRACT: sha256 is REQUIRED per entry — the agent fail-closes on
// msuUrl without a pinned hash, so an unhashed catalog entry would never be
// installable via the download path (task stamping skips it).
export interface MsuCatalogEntry {
  file: string;
  sha256: string;
}

export function loadMsuCatalog(): Record<string, MsuCatalogEntry> {
  try {
    const raw = fs.readFileSync(storeMsuCatalogPath(), 'utf8');
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

// Atomic catalog write: tmp + fsync + rename. Readers (loadMsuCatalog,
// GET /msu/:kb) see the old or the new file — never a torn write.
export function saveMsuCatalogAtomic(catalog: Record<string, MsuCatalogEntry>): void {
  const target = storeMsuCatalogPath();
  const tmp = `${target}.tmp-${process.pid}`;
  const fd = fs.openSync(tmp, 'w');
  try {
    fs.writeFileSync(fd, JSON.stringify(catalog, null, 2) + '\n');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, target);
}

// Real KB size/offline estimation source: the actual cached .msu bytes.
// { sizeBytes: null } for unknown KBs (never invent numbers) — the findings
// UI renders "size unknown" for those, and the remediate-KB modal shows the
// true on-disk size for catalogued ones. Exported for the vuln routes to
// annotate KbArticles + for unit tests.
export function msuSizeForKb(kb: string): { sizeBytes: number | null } {
  const kbNum = String(kb || '').replace(/^kb/i, '').replace(/\D/g, '');
  if (!kbNum) return { sizeBytes: null };
  const entry = loadMsuCatalog()[kbNum];
  if (!entry?.file) return { sizeBytes: null };
  try {
    const st = fs.statSync(path.join(storeMsuDir(), entry.file));
    return { sizeBytes: Number.isFinite(st.size) ? st.size : null };
  } catch {
    return { sizeBytes: null };
  }
}

agentRouter.get('/msu/:kb', (req, res) => {
  const kb = String(req.params.kb || '').replace(/^kb/i, '').replace(/\D/g, '');
  if (!kb) return res.status(400).json({ error: 'KB number required' });
  const catalog = loadMsuCatalog();
  const entry = catalog[kb];
  if (!entry?.file) {
    const known = Object.keys(catalog).map((k) => `KB${k}`);
    return res.status(404).json({ error: `KB ${kb} not in catalog`, known });
  }
  // P3: bare-filename guard — a poisoned catalog entry must not escape the
  // MSU store root (same check as the posture/managers/packages siblings).
  if (entry.file !== path.basename(entry.file)) {
    return res.status(400).json({ error: 'Catalog entry filename invalid', code: 'VALIDATION' });
  }
  const file = path.join(storeMsuDir(), entry.file);
  if (!fs.existsSync(file)) {
    return res.status(404).json({ error: `KB ${kb} catalogued but not cached on disk: ${entry.file}` });
  }
  if (entry.sha256) res.setHeader('X-MSU-SHA256', entry.sha256);
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('Content-Disposition', `attachment; filename="${entry.file}"`);
  return res.sendFile(file);
});

// Known KB numbers for the remediation UI's KB picker (no file data — the
// picker shows what the operator has cached; unlisted KBs fall back to the
// agent's legacy install path).
agentRouter.get('/msu-catalog', (_req, res) => {
  const catalog = loadMsuCatalog();
  res.json({ kbs: Object.keys(catalog).sort() });
});

// Health for agent
agentRouter.get('/health', (req, res) => {
  res.json({ status: 'ok', enroll: '/api/v1/enroll', install: { windows: '/api/v1/agent/install.ps1', linux: '/api/v1/agent/install.sh' } });
});

// --- Trivy distribution from the SERVER (air-gapped-safe) ---
// Agents pull the trivy binary + initial vulnerability DB from this server
// (operator mirrors agent/dist/trivy/), never from the public internet.
// Layout (engines see scripts/sync-trivy.ps1; the DB seed does NOT):
//   agent/dist/trivy/trivy-windows-amd64.exe   (pe binary)
//   agent/dist/trivy/trivy-linux-amd64[.exe]   (elf binary, no suffix required)
//   agent/dist/trivy/trivy-linux-arm64
//   agent/dist/trivy/trivy-db.tar.gz           (WORKER-owned: refreshDbSeed() runs
//                                               the staged engine with
//                                               `image --download-db-only` and tars
//                                               its cache dir. NOT sync-trivy.ps1 --
//                                               that script's db.tar.gz URL is a hard
//                                               404 and cannot be repointed, because
//                                               trivy-db is now an OCI artifact tagged
//                                               by schema version, not a release asset)
//   agent/dist/trivy/trivy-meta.json           (optional {version, sha256...})
// The directory itself is resolved per call by lib/agent-mirror.ts (never a
// module constant: a constant would freeze the test seam at import time and
// re-create the "which directory is this" ambiguity this module removed).

function trivyFileForPlatform(goos: string, arch: string): string | null {
  const a = arch.includes('arm') || arch.includes('aarch64') ? 'arm64' : 'amd64';
  if (goos === 'windows') return `trivy-windows-${a}.exe`;
  return `trivy-linux-${a}`;
}

/**
 * A mirrored engine is a CAPABILITY claim, and file existence is not one.
 *
 * The trivy engine is a statically linked Go executable measured in tens of
 * megabytes. Anything below this floor is a partial write, an interrupted
 * `curl -o`, or an operator's placeholder — and advertising it is not a
 * cosmetic problem: the manifest hands the agent a sha256 computed over those
 * same partial bytes, so the download matches its own pin, the agent logs
 * "scanner is ready", and the host is recorded as scanning with no scanner.
 * That is the same class of lie this whole module was written to end: a
 * capability reported as healthy on evidence that cannot support it.
 *
 * ONE resolver, used by BOTH the manifest and the stream, so the two can never
 * disagree about whether the mirrored artifact is usable. It resolves the
 * mirror directory per call, like every other consumer in this file.
 */
export const MIN_USABLE_TRIVY_ENGINE_BYTES = 1024 * 1024;

export interface TrivyEngineArtifact {
  file: string;
  path: string;
  sizeBytes: number;
  sha256: string;
}

/** Why the mirror cannot serve a usable engine for this platform, or null. */
function trivyEngineUnavailableReason(goos: string, arch: string): string | null {
  const file = trivyFileForPlatform(goos, arch);
  if (!file) return 'unsupported platform';
  const p = path.join(mirrorTrivyDir(), file);
  let st: fs.Stats;
  try {
    st = fs.statSync(p);
  } catch {
    return 'not-mirrored';
  }
  if (!st.isFile()) return 'not-a-regular-file';
  if (st.size < MIN_USABLE_TRIVY_ENGINE_BYTES) {
    return `staged engine is ${st.size} bytes, below the ${MIN_USABLE_TRIVY_ENGINE_BYTES}-byte floor for a usable scanner`;
  }
  return null;
}

async function mirroredTrivyEngine(goos: string, arch: string): Promise<TrivyEngineArtifact | null> {
  if (trivyEngineUnavailableReason(goos, arch) !== null) return null;
  const file = trivyFileForPlatform(goos, arch)!;
  const p = path.join(mirrorTrivyDir(), file);
  const facts = await artifactFacts(p);
  return facts ? { file, path: p, ...facts } : null;
}

function trivyMeta(): Record<string, any> {
  try {
    return JSON.parse(fs.readFileSync(path.join(mirrorTrivyDir(), 'trivy-meta.json'), 'utf8'));
  } catch { return {}; }
}

// GET /agent/trivy/manifest?os=windows&arch=amd64 — agent asks what is
// available for its platform BEFORE downloading (saves a 50MB miss).
agentRouter.get('/trivy/manifest', asyncHandler(async (req, res) => {
  const goos = String(req.query.os || '').toLowerCase();
  const arch = String(req.query.arch || 'amd64').toLowerCase();
  if (!['windows', 'linux'].includes(goos)) return res.status(400).json({ error: 'os must be windows|linux' });
  const engine = await mirroredTrivyEngine(goos, arch);
  const dbFile = path.join(mirrorTrivyDir(), 'trivy-db.tar.gz');
  const dbFacts = await artifactFacts(dbFile);
  const db = dbFacts ? { file: 'trivy-db.tar.gz', ...dbFacts } : null;
  const meta = trivyMeta();
  res.json({
    available: !!engine,
    binary: engine ? { file: engine.file, sizeBytes: engine.sizeBytes, sha256: engine.sha256 } : null,
    db,
    version: meta.version || null,
    source: 'server-mirror',
    // Why not, in the operator's terms: "not-mirrored" and "the staged engine
    // is a 0-byte partial" are different problems with different fixes, and the
    // agent can only log the reason it is given.
    unavailableReason: engine ? null : trivyEngineUnavailableReason(goos, arch),
  });
}));

// GET /agent/trivy/binary?os=&arch= — stream the trivy binary.
agentRouter.get('/trivy/binary', asyncHandler(async (req, res) => {
  const goos = String(req.query.os || '').toLowerCase();
  const arch = String(req.query.arch || 'amd64').toLowerCase();
  if (!['windows', 'linux'].includes(goos)) return res.status(400).json({ error: 'os must be windows|linux' });
  const engine = await mirroredTrivyEngine(goos, arch);
  if (!engine) {
    return res.status(404).json({
      error: `trivy binary not usable for this platform: ${trivyFileForPlatform(goos, arch)}`,
      code: 'TRIVY_ENGINE_NOT_USABLE',
      reason: trivyEngineUnavailableReason(goos, arch),
      hint: 'scripts/sync-trivy.ps1',
    });
  }
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('Content-Disposition', `attachment; filename="${engine.file}"`);
  return res.sendFile(engine.path);
}));

// GET /agent/trivy/db — stream the trivy-db seed archive (trivy --download-db-only cache).
agentRouter.get('/trivy/db', (_req, res) => {
  const p = path.join(mirrorTrivyDir(), 'trivy-db.tar.gz');
  if (!fs.existsSync(p)) {
    // The hint names the writer that CAN produce this file. It used to name
    // scripts/sync-trivy.ps1, which cannot: its db.tar.gz URL 404s for every
    // version (the trivy-db repo's newest release is v1-end-of-support, 2023,
    // zero assets), so an operator following it would re-run a failing script
    // and learn nothing. The seed is WORKER-owned: `POST /api/v1/settings/trivy/check`
    // runs syncTrivyDbIfStale(), which drives the staged engine to fetch it,
    // and which needs a staged engine plus trivy_auto_update_db=ON to succeed.
    return res.status(404).json({
      error: 'trivy-db seed not mirrored',
      code: 'TRIVY_DB_SEED_NOT_MIRRORED',
      hint: 'POST /api/v1/settings/trivy/check (SuperAdmin) - the seed is worker-managed; requires a staged trivy-windows-amd64.exe and trivy_auto_update_db=ON',
    });
  }
  res.setHeader('Content-Type', 'application/gzip');
  res.setHeader('Content-Disposition', 'attachment; filename="trivy-db.tar.gz"');
  return res.sendFile(p);
});

// The digest helper this module used to carry lives in `lib/file-digest.ts` now, because a second
// copy of it existed in `modules/settings/routes.ts` and the two had each fixed the other's defect.
// What this module contributed was the ASYNC property, which is why the shared one is async.
//
// BE-026. This used to be `crypto.createHash('sha256').update(fs.readFileSync(p))`
// — the WHOLE artifact read into memory, synchronously, on the event loop. The
// files it hashes are the ones this same server serves to the fleet: a ~50MB
// trivy engine, a ~50MB trivy-db seed, a Lynis tarball, a staged installer. A
// handful of agents asking for their manifest at boot - which is exactly when
// a whole fleet asks - serialised that many synchronous multi-megabyte reads
// through the one thread, and every other request in the process (heartbeats,
// inventory POSTs, the console) waited for them. The work was never "an
// absence" so much as a stall nobody could attribute, because nothing said a
// manifest was being computed.
//
// THE `stat`/DIGEST SPLIT IS ALSO GONE, and that was a TOCTOU on a SIGNED manifest.
// `artifactFacts` used to take `sizeBytes` from `fs.promises.stat(p)` and then hash the
// file - two separate instants. Rewriting the file between them produced a manifest
// carrying `sizeBytes = 157286400` beside a digest over `157290496` bytes: the two
// fields describing different contents, off by 4096 bytes, on a manifest this server
// signs and the agent pins. `stat` is still taken, but ONLY to answer "is this a
// regular file"; the recorded size comes from the digest's own pass and therefore
// cannot disagree with it.

/** size + digest of one mirrored artifact, or null if it is not readable. */
async function artifactFacts(p: string): Promise<{ sizeBytes: number; sha256: string } | null> {
  try {
    const st = await fs.promises.stat(p);
    if (!st.isFile()) return null;
    const d = await streamedFileDigest(p);
    return { sizeBytes: d.size, sha256: d.sha256 };
  } catch {
    // An unreadable artifact is an ABSENCE, and reporting it as "no size, no
    // digest" would let a manifest describe a file it never read. It is null
    // here, and every call site treats null as "not available" rather than
    // inventing a value.
    return null;
  }
}

// --- Posture auditing tools from the SERVER (air-gapped-safe) ---
// Lynis (Linux/macOS) tarball + Apotrope (Windows) exe, mirrored by the
// operator (agent/dist/posture/ + posture-meta.json) and served sha-pinned —
// the same distribution model as trivy. Agents run these as READ-ONLY
// posture auditors; only their machine-readable reports are ingested.
// POSTURE-META CONTRACT (agent/dist/posture/posture-meta.json):
//   {
//     "lynis":    { "version": "3.1.7", "tarball": { "file": "lynis-3.1.7.tar.gz" } },
//     "apotrope": { "version": "0.2.0", "exe":     { "file": "apotrope.exe" } }
//   }
// sha256/sizeBytes are computed server-side over the exact mirrored bytes
// (never trusted from the meta file) — the same fail-closed model as trivy.
function postureMeta(): Record<string, any> {
  // The reader moved to lib/posture-meta.ts so the posture WORKER and this route
  // share ONE derivation of the contract instead of each parsing the file and
  // drifting. See that file for why a second copy was not acceptable here.
  return readPostureMeta() as Record<string, any>;
}

export async function postureArtifact(kind: 'lynis' | 'apotrope'): Promise<{ file: string; sizeBytes: number; sha256: string } | null> {
  const entry = postureMeta()?.[kind];
  const file = kind === 'lynis' ? entry?.tarball?.file : entry?.exe?.file;
  if (!file || typeof file !== 'string') return null;
  // Path-traversal guard: only bare filenames inside the posture mirror dir.
  if (file.includes('/') || file.includes('\\') || file.includes('..')) return null;
  const p = path.join(mirrorPostureDir(), file);
  if (!fs.existsSync(p)) return null;
  const facts = await artifactFacts(p);
  return facts ? { file, ...facts } : null;
}

// GET /agent/posture/manifest — what posture tools are mirrored (and their
// pinned digests)? Agents check this before downloading anything.
agentRouter.get('/posture/manifest', asyncHandler(async (_req, res) => {
  const meta = postureMeta();
  const lynis = await postureArtifact('lynis');
  const apotrope = await postureArtifact('apotrope');
  res.json({
    available: !!(lynis || apotrope),
    lynis: lynis ? { ...lynis, version: meta?.lynis?.version || null } : null,
    apotrope: apotrope ? { ...apotrope, version: meta?.apotrope?.version || null } : null,
    source: 'server-mirror',
  });
}));

// GET /agent/posture/lynis — stream the Lynis tarball (extract on the agent).
agentRouter.get('/posture/lynis', asyncHandler(async (_req, res) => {
  const artifact = await postureArtifact('lynis');
  if (!artifact) return res.status(404).json({ error: 'lynis tarball not mirrored', hint: 'scripts/sync-posture.ps1' });
  res.setHeader('Content-Type', 'application/gzip');
  res.setHeader('X-Posture-SHA256', artifact.sha256);
  res.setHeader('Content-Disposition', `attachment; filename="${artifact.file}"`);
  return res.sendFile(path.join(mirrorPostureDir(), artifact.file));
}));

// GET /agent/posture/apotrope — stream the Apotrope exe.
agentRouter.get('/posture/apotrope', asyncHandler(async (_req, res) => {
  const artifact = await postureArtifact('apotrope');
  if (!artifact) return res.status(404).json({ error: 'apotrope exe not mirrored', hint: 'scripts/sync-posture.ps1' });
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('X-Posture-SHA256', artifact.sha256);
  res.setHeader('Content-Disposition', `attachment; filename="${artifact.file}"`);
  return res.sendFile(path.join(mirrorPostureDir(), artifact.file));
}));

// --- Built-in package managers from the SERVER (v2, air-gapped-safe) ---
// Winget (Windows 1809+) + Chocolatey (all Windows builds incl. 1507/Win7)
// are mirrored by the operator (agent/dist/managers/ + managers-meta.json)
// and served sha-pinned — the same distribution model as trivy/posture.
// Agents silently auto-provision the build-appropriate manager instead of
// failing pkg_update with MANAGER_MISSING.
// MANAGERS-META CONTRACT (agent/dist/managers/managers-meta.json):
//   {
//     "winget": { "version": "1.8.0", "file": "winget-1.8.0.msixbundle" },
//     "choco":  { "version": "2.2.2", "file": "chocolatey-2.2.2.nupkg" },
//     "chocoLegacy": { "version": "1.4.7", "file": "chocolatey.1.4.7.nupkg" }
//   }
// R2: choco 2.x requires .NET 4.8 — .NET-floor hosts (Win10 1507, .NET 4.6)
// get the legacy 1.x build instead (runs on .NET 4.x). Served under kind
// 'choco-legacy'; the agent selects via chocoKindForHost().
// sha256/sizeBytes are computed server-side over the exact mirrored bytes
// (never trusted from the meta file) — the same fail-closed model.
function managersMeta(): Record<string, any> {
  try {
    return JSON.parse(fs.readFileSync(path.join(mirrorManagersDir(), 'managers-meta.json'), 'utf8'));
  } catch { return {}; }
}

// kind 'choco-legacy' maps to the camelCase meta key (URL-safe name).
const MANAGER_META_KEY: Record<string, string> = {
  winget: 'winget',
  choco: 'choco',
  'choco-legacy': 'chocoLegacy',
  // Linux osquery .debs (air-gapped Linux provisioning). One per arch; the
  // agent picks by runtime.GOARCH. Windows keeps its own MSI/Chocolatey path.
  'osquery-amd64': 'osqueryAmd64',
  'osquery-arm64': 'osqueryArm64',
};

export type ManagerKind = 'winget' | 'choco' | 'choco-legacy' | 'osquery-amd64' | 'osquery-arm64';

export async function managerArtifact(kind: ManagerKind): Promise<{ file: string; sizeBytes: number; sha256: string } | null> {
  const entry = managersMeta()?.[MANAGER_META_KEY[kind]];
  const file = entry?.file;
  if (!file || typeof file !== 'string') return null;
  // Path-traversal guard: only bare filenames inside the managers mirror dir.
  if (file.includes('/') || file.includes('\\') || file.includes('..')) return null;
  const p = path.join(mirrorManagersDir(), file);
  if (!fs.existsSync(p)) return null;
  const facts = await artifactFacts(p);
  return facts ? { file, ...facts } : null;
}

// GET /agent/managers/manifest — which managers are mirrored (and their
// pinned digests)? Agents check this before downloading anything.
agentRouter.get('/managers/manifest', asyncHandler(async (_req, res) => {
  const meta = managersMeta();
  const winget = await managerArtifact('winget');
  const choco = await managerArtifact('choco');
  const chocoLegacy = await managerArtifact('choco-legacy');
  const osqueryAmd64 = await managerArtifact('osquery-amd64');
  const osqueryArm64 = await managerArtifact('osquery-arm64');
  res.json({
    available: !!(winget || choco || chocoLegacy || osqueryAmd64 || osqueryArm64),
    winget: winget ? { ...winget, version: meta?.winget?.version || null } : null,
    choco: choco ? { ...choco, version: meta?.choco?.version || null } : null,
    chocoLegacy: chocoLegacy ? { ...chocoLegacy, version: meta?.chocoLegacy?.version || null } : null,
    // Linux agents consume this nested block; Windows agents ignore it.
    osquery: {
      amd64: osqueryAmd64 ? { ...osqueryAmd64, version: meta?.osqueryAmd64?.version || null } : null,
      arm64: osqueryArm64 ? { ...osqueryArm64, version: meta?.osqueryArm64?.version || null } : null,
    },
    source: 'server-mirror',
  });
}));

// GET /agent/managers/winget|choco|choco-legacy|osquery-amd64|osquery-arm64 —
// stream the installer/.deb.
agentRouter.get('/managers/:kind', asyncHandler(async (req, res) => {
  const kind = String(req.params.kind || '').toLowerCase();
  const allowed: ManagerKind[] = ['winget', 'choco', 'choco-legacy', 'osquery-amd64', 'osquery-arm64'];
  if (!allowed.includes(kind as ManagerKind)) return res.status(400).json({ error: 'kind must be winget|choco|choco-legacy|osquery-amd64|osquery-arm64', code: 'VALIDATION' });
  const artifact = await managerArtifact(kind as ManagerKind);
  if (!artifact) return res.status(404).json({ error: `${kind} installer not mirrored`, hint: 'scripts/sync-managers.ps1' });
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('X-Manager-SHA256', artifact.sha256);
  res.setHeader('Content-Disposition', `attachment; filename="${artifact.file}"`);
  return res.sendFile(path.join(mirrorManagersDir(), artifact.file));
}));

// --- Per-app package mirror from the SERVER (v2, ON-DEMAND) ---
// Nothing is pre-staged: apps enter agent/dist/packages/ only when first
// needed (operator runs scripts/sync-packages.ps1 -App <name> -Version
// <ver>, or POSTs the installer to /settings/packages/stage). A serve miss
// returns 404 PACKAGE_NOT_MIRRORED with stage instructions (fail-closed).
// PACKAGES-META CONTRACT (agent/dist/packages/packages-meta.json):
//   { "apps": { "<app>": { "version": "22.01", "file": "7zip-22.01.msi" } } }
// sha256/sizeBytes are computed server-side over the exact staged bytes.
// Retention honors the package_mirror_retain_server toggle (default ON):
// OFF = pass-through cache — the staged file is deleted after serving.
const APP_ID_RE = /^[a-z0-9._-]{1,64}$/;

function packagesMeta(): Record<string, any> {
  try {
    return JSON.parse(fs.readFileSync(path.join(mirrorPackagesDir(), 'packages-meta.json'), 'utf8'));
  } catch { return {}; }
}

// listMirroredPackages returns every staged app id with its pinned version
// (mirror owner; remediation stamping consumes this, never the FS directly).
export function listMirroredPackages(): Record<string, { version: string; file: string }> {
  const apps = packagesMeta()?.apps;
  if (!apps || typeof apps !== 'object' || Array.isArray(apps)) return {};
  const out: Record<string, { version: string; file: string }> = {};
  for (const name of Object.keys(apps)) {
    if (!APP_ID_RE.test(name)) continue;
    const e = apps[name];
    if (e && typeof e.version === 'string' && typeof e.file === 'string') out[name] = { version: e.version, file: e.file };
  }
  return out;
}

// resolveMirroredPackage maps a remediation package name to a staged mirror
// app (lowercase + strip everything outside the app-id vocabulary, e.g.
// "7zip" → "7zip"). Returns null when nothing staged matches — the caller
// keeps the legacy winget/choco path.
export async function resolveMirroredPackage(pkgName: string): Promise<{ app: string; version: string; file: string; sha256: string; sizeBytes: number } | null> {
  const norm = String(pkgName || '').toLowerCase().replace(/[^a-z0-9._-]/g, '');
  if (!norm) return null;
  const staged = listMirroredPackages();
  if (!staged[norm]) return null;
  const artifact = await packageArtifact(norm);
  if (!artifact) return null;
  return { app: norm, version: staged[norm].version, file: artifact.file, sha256: artifact.sha256, sizeBytes: artifact.sizeBytes };
}

export async function packageArtifact(app: string): Promise<{ file: string; sizeBytes: number; sha256: string } | null> {
  if (!APP_ID_RE.test(app)) return null;
  const entry = packagesMeta()?.apps?.[app];
  const file = entry?.file;
  if (!file || typeof file !== 'string') return null;
  // Path-traversal guard: only bare filenames inside the packages mirror dir.
  if (file.includes('/') || file.includes('\\') || file.includes('..')) return null;
  const p = path.join(mirrorPackagesDir(), file);
  if (!fs.existsSync(p)) return null;
  const facts = await artifactFacts(p);
  return facts ? { file, ...facts } : null;
}

// GET /agent/packages/manifest — which apps are staged (and digests)?
agentRouter.get('/packages/manifest', asyncHandler(async (_req, res) => {
  const meta = packagesMeta();
  const apps: Record<string, any> = {};
  const staged = meta?.apps && typeof meta.apps === 'object' ? meta.apps : {};
  for (const name of Object.keys(staged)) {
    const a = await packageArtifact(name);
    if (a) apps[name] = { ...a, version: staged[name]?.version || null };
  }
  let retained = true;
  try {
    const { isPackageMirrorRetained } = await import('../settings/routes.js');
    retained = await isPackageMirrorRetained();
  } catch {}
  res.json({ available: Object.keys(apps).length > 0, apps, retained, source: 'server-mirror' });
}));

// GET /agent/packages/:app — stream a staged installer (sha-pinned).
agentRouter.get('/packages/:app', asyncHandler(async (req, res) => {
  const app = String(req.params.app || '').toLowerCase();
  if (!APP_ID_RE.test(app)) return res.status(400).json({ error: 'invalid app id (use [a-z0-9._-], max 64 chars)', code: 'VALIDATION' });
  const artifact = await packageArtifact(app);
  if (!artifact) return res.status(404).json({ error: `package not mirrored: ${app}`, code: 'PACKAGE_NOT_MIRRORED', hint: 'stage it on demand: scripts/sync-packages.ps1 -App <name> -Version <ver> or POST /api/v1/settings/packages/stage' });
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('X-Package-SHA256', artifact.sha256);
  res.setHeader('Content-Disposition', `attachment; filename="${artifact.file}"`);
  // Toggle OFF = pass-through cache: delete the staged file once served.
  // The agent already holds its bytes (or the download failed and nothing
  // was consumed) — deletion only affects future serves, which re-fetch.
  let retained = true;
  try {
    const { isPackageMirrorRetained } = await import('../settings/routes.js');
    retained = await isPackageMirrorRetained();
  } catch {}
  const filePath = path.join(mirrorPackagesDir(), artifact.file);
  if (!retained) {
    res.on('finish', () => { try { fs.rmSync(filePath, { force: true }); } catch {} });
  }
  return res.sendFile(filePath);
}));

/**
 * AG-003: mint a result-key challenge (POST /api/v1/agent/result-key/challenge).
 *
 * The enroll response already hands a freshly enrolled device its challenge, so
 * this exists for the other cases: an EST rotation, a device whose stored key
 * was lost, or an agent that skipped the inline step. The caller must present
 * the enrolled cert pin, and the challenge it gets back is bound to that device
 * AND its tenant - so it is useless to anyone else, and proves nothing on its
 * own (possession still has to be shown with the key itself).
 *
 * AG-029: THIS ROUTE IS ALSO THE ACKNOWLEDGEMENT. `agent/supervisor/est.go`
 * calls it from `ensureResultKeyRegistered` the moment `persistIssuedPair`
 * returns nil - i.e. the instant the new certificate, chain, key and fingerprint
 * are all on the device's disk - and the agent's HTTP client stamps
 * `X-VMR-Cert-Fingerprint` from that on-disk file, so the request carries the
 * NEW pin while the device row still pins the OLD one. A rotation whose
 * acknowledgement never arrived (a crashed agent, a dead network between the two
 * calls) is recoverable here: the presented pin is promoted through the same
 * compare-and-set every device path uses, and the old pin is retired only then.
 * The negative case is unchanged and still 401: any pin that is neither the
 * enrolled one nor a pending transition this server issued is refused.
 */
agentRouter.post('/result-key/challenge', asyncHandler(async (req: any, res) => {
  const body = (req.body && typeof req.body === 'object' ? req.body : {}) as any;
  const deviceId = typeof body.deviceId === 'string' ? body.deviceId.trim() : '';
  if (!deviceId) return res.status(400).json({ error: 'deviceId required', code: 'VALIDATION' });
  const { isDbAvailable, prisma } = await import('../../lib/prisma.js');
  if (!(await isDbAvailable())) {
    return res.status(503).json({ error: 'Database unavailable — retry shortly', code: 'DB_UNAVAILABLE' });
  }
  const dev: any = await prisma.device.findUnique({ where: { id: deviceId }, select: { id: true, tenantId: true, certFingerprint: true } });
  if (!dev) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  const presented = String(req.headers['x-vmr-cert-fingerprint'] || '').trim();
  const verdict = await acceptEstPinPresentation({ deviceId: dev.id, storedPin: dev.certFingerprint, presentedPin: presented });
  if (!verdict.ok) {
    // An unreadable claim set is not the same answer as a wrong pin: a device
    // retrying on 503 will be answered, a device guessing on 401 will not.
    if (verdict.state === 'unavailable') {
      return res.status(503).json({ error: 'Database unavailable — retry shortly', code: 'DB_UNAVAILABLE' });
    }
    return res.status(401).json({ error: 'Invalid or missing client cert fingerprint', code: 'RESULT_KEY_UNAUTHORIZED' });
  }
  const { getEnrollSecret } = await import('../../lib/vault.js');
  return res.json({
    deviceId: dev.id,
    // AG-029: the challenge is bound to the pin the request actually proved,
    // which is the promoted one when a pending transition just committed.
    challenge: issueResultKeyChallenge({ deviceId: dev.id, tenantId: String(dev.tenantId), secret: getEnrollSecret() }),
    pinTransition: verdict.state,
  });
}));

/**
 * AG-003: register the device-held RESULT key (POST /api/v1/agent/result-key).
 *
 * A first enrollment cannot do this inline: the proof message binds the device
 * id, and the SERVER mints that id, so the device cannot sign a proof about an
 * identity it does not have yet. The enroll response therefore returns a
 * short-lived, signed, device+tenant-bound challenge which the device redeems
 * here, in one call, once it knows its own id.
 *
 * Two independent credentials, both required:
 *   - the enrolled cert pin (X-VMR-Cert-Fingerprint == the device row's pin):
 *     only the device that was just enrolled can claim this challenge;
 *   - the challenge itself, which is bound to that device AND tenant, so a
 *     stolen challenge is useless to anyone else.
 *
 * The device proves possession of the key it is registering. The server stores
 * the public half, its fingerprint, and the proof - and returns no private key,
 * because it never had one.
 */
agentRouter.post('/result-key', asyncHandler(async (req: any, res) => {
  const body = (req.body && typeof req.body === 'object' ? req.body : {}) as any;
  const deviceId = typeof body.deviceId === 'string' ? body.deviceId.trim() : '';
  const challenge = typeof body.challenge === 'string' ? body.challenge : '';
  if (!deviceId || !challenge) {
    return res.status(400).json({ error: 'deviceId and challenge required', code: 'VALIDATION' });
  }
  const { isDbAvailable, prisma } = await import('../../lib/prisma.js');
  if (!(await isDbAvailable())) {
    return res.status(503).json({ error: 'Database unavailable — retry shortly', code: 'DB_UNAVAILABLE' });
  }
  const dev: any = await prisma.device.findUnique({ where: { id: deviceId }, select: { id: true, tenantId: true, certFingerprint: true } });
  if (!dev) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  // Device identity: the presented pin must equal the enrolled pin. This route
  // is mounted under /agent/*, which the global gate lets through pre-auth, so
  // the check is enforced here - fail closed, no JWT fallback: a result key is
  // a device credential, not an operator action.
  const presented = String(req.headers['x-vmr-cert-fingerprint'] || '').trim().toLowerCase();
  const stored = String(dev.certFingerprint || '').trim().toLowerCase();
  if (!stored || !presented || presented !== stored) {
    return res.status(401).json({ error: 'Invalid or missing client cert fingerprint', code: 'RESULT_KEY_UNAUTHORIZED' });
  }
  const { getEnrollSecret } = await import('../../lib/vault.js');
  const bound = verifyResultKeyChallenge({ challenge, secret: getEnrollSecret() });
  if (!bound || bound.deviceId !== dev.id || String(bound.tenantId) !== String(dev.tenantId)) {
    return res.status(401).json({ error: 'Result-key challenge is invalid or bound to another device', code: 'RESULT_KEY_UNAUTHORIZED' });
  }
  try {
    const registered = await registerDeviceResultKey({
      deviceId: dev.id,
      tenantId: String(dev.tenantId),
      // The proof was signed over the challenge string the device held, which is
      // the same token it just presented - and `verifyResultKeyChallenge` above
      // proved that token is bound to this device and tenant. There is no second
      // `challenge` body field to disagree with.
      challenge,
      resultKeyId: String(body.resultKeyId || ''),
      resultPublicKeyB64: String(body.resultPublicKeyB64 || ''),
      resultKeyProof: String(body.resultKeyProof || ''),
    });
    return res.json({ deviceId: dev.id, resultKeyId: registered.keyId, resultKeyFingerprint: registered.fingerprint });
  } catch (e: any) {
    const code = String(e?.code || 'RESULT_KEY_PROOF_INVALID');
    const isProofRejection = code === 'RESULT_ENROLLMENT_PROOF_INVALID' || code === 'RESULT_ENROLLMENT_PROOF_KEY';
    // A result key bound to ANOTHER device is not a transient storage failure:
    // answering 503 DB_UNAVAILABLE made a cloned host retry forever. It is a
    // 409 the agent must act on by generating its own key, and the message
    // names the holder so an operator can tell a clone from a copied file.
    if (code === 'RESULT_KEY_ALREADY_BOUND') {
      console.warn('[agent] result key refused - bound to another device', String(e?.message || e).slice(0, 300));
      return res.status(409).json({
        error: String(e?.message || 'result key is already bound to another device'),
        code: 'RESULT_KEY_ALREADY_BOUND',
      });
    }
    if (!isProofRejection) {
      // Never echo an internal failure to the device: log it server-side and
      // answer with a stable code so the agent can retry rather than parse prose.
      console.warn('[agent] result key registration failed', code, String(e?.message || e).slice(0, 300));
    }
    return res.status(isProofRejection ? 400 : 503).json({ error: isProofRejection ? String(e?.message || 'result key proof rejected') : 'Result key could not be stored — retry shortly', code: isProofRejection ? 'RESULT_KEY_PROOF_INVALID' : 'DB_UNAVAILABLE' });
  }
}));
