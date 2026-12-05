export function fmtBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "-";
  return `${(bytes / 1048576).toFixed(0)} MB`;
}
