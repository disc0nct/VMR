/**
 * The Reports page's export/bundle contract, derived from the ROUTES.
 *
 * Two buttons on that page were guaranteed to fail for most of the fleet:
 *
 *   GET /reports/export/csv            requireRole(SuperAdmin, TenantAdmin,
 *                                       Analyst, Operator) — so Auditor and
 *                                       Viewer always 403, and the page showed
 *                                       them the button anyway.
 *   GET /reports/evidence/bundle.zip   a hard 400 `deviceId query is required`
 *                                       for EVERY non-SuperAdmin role (an
 *                                       unscoped bundle would dump every
 *                                       tenant's evidence), and the page had
 *                                       no device selector to satisfy it.
 *
 * Both are stated here so the page renders a control that can actually work,
 * instead of a button whose only outcome is a red error banner.
 */

/** Mirrors backend `requireRole('SuperAdmin','TenantAdmin','Analyst','Operator')`. */
export const EXPORT_ROLES = ["SuperAdmin", "TenantAdmin", "Analyst", "Operator"] as const;

/** True when the role may run the CSV export (Auditor/Viewer are read-only). */
export function canExportFindingsCsv(role: string | null | undefined): boolean {
  return !!role && (EXPORT_ROLES as readonly string[]).includes(role);
}

/** Only SuperAdmin may pull an UNSCOPED evidence bundle. */
export function canBundleAllTenants(role: string | null | undefined): boolean {
  return role === "SuperAdmin";
}

export type BundleRequest = { path: string; /** Set when the request cannot be sent as-is. */ blocked: string | null };

/**
 * The bundle.zip URL to request, or the reason the request is not sendable.
 *
 * Non-SuperAdmin callers MUST scope to one device: the server refuses an
 * unscoped request with a 400, and would be right to — an unscoped bundle is
 * every tenant's evidence in one file.
 */
export function bundleZipRequest(role: string | null | undefined, deviceId: string | null | undefined): BundleRequest {
  const id = String(deviceId ?? "").trim();
  if (canBundleAllTenants(role)) {
    return { path: id ? `/reports/evidence/bundle.zip?deviceId=${encodeURIComponent(id)}` : "/reports/evidence/bundle.zip", blocked: null };
  }
  if (!id) {
    return {
      path: "/reports/evidence/bundle.zip",
      blocked: "Pick a device first — an unscoped evidence bundle is SuperAdmin-only, and the server refuses it for every other role.",
    };
  }
  return { path: `/reports/evidence/bundle.zip?deviceId=${encodeURIComponent(id)}`, blocked: null };
}

/** Encode a findings CSV export period into the download filename. */
export function findingsCsvFilename(period: string): string {
  return `vmr-findings-${String(period || "").trim() || "30d"}.csv`;
}

/** Encode a scoped evidence bundle into its download filename. */
export function evidenceBundleFilename(period: string, deviceId: string | null | undefined): string {
  const scope = String(deviceId ?? "").trim() || "all";
  return `vmr-evidence-${String(period || "").trim() || "30d"}-${scope}.zip`;
}
