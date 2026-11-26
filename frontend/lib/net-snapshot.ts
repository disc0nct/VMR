/**
 * Listening-port rows, in words.
 *
 * The agent's port snapshot is `ss`-shaped: the process column looks like
 * `users:(("avahi-daemon",pid=929,fd=12))`, which is not something to show an
 * operator verbatim. The helper is pure so the parsing is testable without a
 * DOM, and it never invents a process when the field is absent.
 */
export function portProcessLabel(raw: unknown): string {
  const text = String(raw ?? "").trim();
  if (!text) return "";
  const m = /\(\("([^"]+)"(?:,pid=(\d+))?/.exec(text);
  if (m) return m[2] ? `${m[1]} (pid ${m[2]})` : m[1];
  // Windows/other collectors may already supply a bare name.
  return text;
}

/** "443/tcp" — never a bare number without its protocol. */
export function portLabel(row: any): string {
  const port = row?.port ?? row?.local_port ?? null;
  const proto = row?.proto ?? row?.protocol ?? null;
  if (port == null || port === "") return proto ? String(proto) : "—";
  return proto ? `${port}/${proto}` : String(port);
}
