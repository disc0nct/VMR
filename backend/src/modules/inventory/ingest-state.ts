// The state shared by the ingest pipeline stages. One object, so every stage
// writes the same device row, the same package-change feed and the same
// deferred auto-remediation queue the pre-split closure used.
export interface IngestState {
  /** The request body exactly as the route parsed it (historically parsed.data). */
  data: any;
  /** The Device row updated by this ingest. */
  updated: any;
  /** The Device row read with its Agent (heartbeat used by auto-remediation). */
  dev: any;
  /** One policy memo per inventory POST, shared by every auto-remediation trigger. */
  autoPolicyCache: Map<string, any | null>;
  /** Vulnerability ids still version-matched by this cycle's software. */
  matchedVulnIds: Set<string>;
  /** CVEs the scanner reported in this payload. */
  trivyReportedCves: Set<string>;
  /** Package version changes fed to the single-pass verifier. */
  changedPkgs: Array<{ name: string; version: string; vendor?: string }>;
  /** Auto-remediation contexts deferred until both resolution passes ran. */
  deferredAutoRemediate: any[];
  /** Unique CVEs this scan reported, hoisted for the correlation resolver. */
  trivySeen: Map<string, any>;
  /** Open trivy-finding count before resolution (small-scan guard). */
  openTrivyCount: number;
}
