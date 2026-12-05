/**
 * Parse a `<sha256>  <filename>` checksum manifest.
 *
 * Unknown line shapes are skipped. The caller must refuse when its asset has no
 * entry; an empty map is never permission to skip verification.
 */
export function parseChecksumManifest(text: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    // `<64 hex><whitespace><one or two asterisks><name>` is what sha256sum emits.
    const m = line.match(/^([0-9a-fA-F]{64})\s+\*?(.+)$/);
    if (!m) continue;
    out.set(m[2].trim(), m[1].toLowerCase());
  }
  return out;
}
