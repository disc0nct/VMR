// Server-side posture grade derivation (single source of truth).
// The agent-reported grade is untrusted input: the ingestion route always
// re-derives the grade from the numeric score via this function and stores
// the server value (client grade is ignored/quarantined).
export function postureGradeFor(score: number): string {
  if (!Number.isFinite(score) || score < 0) return 'F';
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  return 'F';
}
