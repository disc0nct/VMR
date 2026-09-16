// Agent-flavor routing — ONE derivation for which installer binary a host takes.
// Numeric Windows build family >= 10240 → modern Go binary, else the Go 1.20
// legacy binary. NEVER string-equality on osBuild: UBR suffixes
// ("7601.24560") bricked a Win7 fleet box once (round-5 incident), so only the
// leading numeric run counts. Unknown/empty Windows info defaults modern
// (fail-open to the maintained binary); explicit Win7/8.x markers route legacy.
export interface AgentHostInfo {
  os?: string | null;
  osVersion?: string | null;
  osBuild?: string | null;
  arch?: string | null;
}

// Product-name fallback when no numeric build exists anywhere. 2016 is
// deliberately ABSENT: Server 2016 (build 14393) is modern Go's floor and
// runs the current binary — only pre-floor families route legacy by name.
const LEGACY_WINDOWS_NAMES = /windows\s*(7|8|8\.1|vista|xp)|server\s*2008|server\s*2012|6\.[013]/i;

function firstBuildNumber(...sources: Array<string | null | undefined>): number | null {
  // osBuild first, osVersion second; first 4-6-digit run wins (UBR suffixes
  // like "7601.24560" parse to the FAMILY "7601" — never string-compare the
  // whole token). Deliberately no "Version X.Y" stripping: the product
  // version's own build run ("[Version 6.1.7601]" -> 7601) IS the family
  // signal when osBuild is absent.
  for (const s of sources) {
    if (!s) continue;
    const m = String(s).match(/(\d{4,6})(?:\.\d+)?/);
    if (m) {
      const n = parseInt(m[1], 10);
      if (Number.isFinite(n)) return n;
    }
  }
  return null;
}

export function agentBinaryFile(host: AgentHostInfo): string {
  const os = String(host?.os || '').toLowerCase();
  if (os.includes('linux')) {
    const arch = String(host?.arch || '').toLowerCase();
    return arch.includes('arm64') || arch.includes('aarch64')
      ? 'vmr-agent-linux-arm64'
      : 'vmr-agent-linux-amd64';
  }
  if (os.includes('windows') || host?.osVersion || host?.osBuild) {
    const build = firstBuildNumber(host?.osBuild, host?.osVersion);
    // NOTE: Windows ARM has no dedicated artifact (agent/dist ships x64
    // only) — ARM hosts intentionally get the x64 binary (runs under
    // emulation), never a name that 404s in /agent/download.
    if (build !== null) return build >= 10240 ? 'vmr-agent-windows-amd64.exe' : 'vmr-agent-windows-amd64-win7.exe';
    // No numeric build: fall back to product-name markers, else modern.
    const hay = `${host?.osVersion || ''} ${host?.os || ''}`;
    return LEGACY_WINDOWS_NAMES.test(hay) ? 'vmr-agent-windows-amd64-win7.exe' : 'vmr-agent-windows-amd64.exe';
  }
  return 'vmr-agent-windows-amd64.exe';
}
