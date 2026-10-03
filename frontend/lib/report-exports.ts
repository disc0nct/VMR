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
 *
 * THE ROLE LIST IS NOT RE-STATED HERE. It used to be, as `EXPORT_ROLES`, while
 * `components/rbac.tsx` carried `PERM_MAP.export_reports` for the same question
 * — two tables for one fact, which is the drift this repo has now paid for four
 * times (see rbac.tsx's header). `canExportFindingsCsv` and
 * `canBundleAllTenants` now both ask the canonical `roleCan`, so a role added
 * in one place cannot be missing from the other.
 */
import { roleCan } from "../components/rbac";

/**
 * True when the role may run the findings CSV export.
 *
 * Mirrors the backend `requireRole('SuperAdmin','TenantAdmin','Analyst',
 * 'Operator')` via the console's canonical capability table. An UNKNOWN action
 * fails closed, so this can never be widened by accident.
 */
export function canExportFindingsCsv(role: string | null | undefined): boolean {
  return roleCan(role, "export_reports");
}

/**
 * Only SuperAdmin may pull an UNSCOPED evidence bundle.
 *
 * The bundle itself is not write-tier: `GET /reports/evidence/bundle.zip` has no
 * `requireRole`, because an auditor's evidence bundle is the artifact an audit
 * exists to produce. This is the platform-scope half only.
 */
export function canBundleAllTenants(role: string | null | undefined): boolean {
  return roleCan(role, "bundle_evidence_all_tenants");
}

export type BundleRequest = { path: string; /** Set when the request cannot be sent as-is. */ blocked: string | null };

/**
 * The bundle.zip URL to request, or the reason the request is not sendable.
 *
 * Non-SuperAdmin callers MUST scope to one device: the server refuses an
 * unscoped request with a 400, and would be right to — an unscoped bundle is
 * every tenant's evidence in one file.
 *
 * `offeredDeviceIds` is the caller's own device list (what the picker shows).
 * When it is supplied, a device that is NOT in it is refused here rather than
 * sent: the server answers a foreign id with 404 (`deviceInTenant`), and this is
 * the console's half of the same rule, so a hand-typed or stale id is a
 * labelled refusal instead of a red 404. Omitting the argument disables the
 * check, which is why the `blocked` reason for a missing device is unchanged.
 */
export function bundleZipRequest(
  role: string | null | undefined,
  deviceId: string | null | undefined,
  offeredDeviceIds?: readonly string[],
): BundleRequest {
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
  if (Array.isArray(offeredDeviceIds) && !offeredDeviceIds.includes(id)) {
    return {
      path: "/reports/evidence/bundle.zip",
      blocked: "That device is not in the list you can see, so the bundle was not requested. The server would refuse it as not found.",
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

/* ------------------------------------------------------------------ *
 * The download contract: a body is only a file if it IS one.
 *
 * `res.ok` is not enough. A reverse proxy in front of the API answers 200 with
 * an HTML error page on plenty of misconfigurations, and both download handlers
 * would then blob that page, write it to disk under `vmr-findings-all.csv` /
 * `vmr-evidence-all-<device>.zip`, and — worse, for the bundle — hash it and
 * print the hash inline as `sha256(bundle.zip)`, which is an integrity
 * attestation for bytes that are not a bundle at all.
 *
 * The old CSV guard (`!csvContentType && blob.size === 0`) only fired when BOTH
 * the type was wrong AND the body was empty, so a non-empty HTML error page was
 * saved as data. A media type that is absent is not evidence either way: this
 * returns null for "unknown" and the caller decides, so a header-less 200 with a
 * real body is still checked against the payload.
 * ------------------------------------------------------------------ */

/**
 * The refusal for a download whose body is not the promised file, or null when
 * the response can be saved. `kind` names what was actually received.
 */
export function downloadContractRefusal(
  kind: "csv" | "zip",
  contentType: string,
  bodyBytes: number,
): { reason: string; got: string } | null {
  const media = String(contentType || "").split(";")[0].trim().toLowerCase();
  const wanted = kind === "csv" ? /^(?:text\/csv|application\/csv|text\/plain)$/ : /^application\/(?:zip|x-zip-compressed|octet-stream)$/;
  if (media && wanted.test(media)) return null;
  const got = media
    ? `${media} (${bodyBytes} bytes)`
    : bodyBytes === 0
      ? "an empty body with no content type"
      : `${bodyBytes} bytes with no content type`;
  return {
    got,
    reason:
      `The server answered ${got} instead of ${kind === "csv" ? "a CSV" : "a zip"}, so nothing was downloaded. `
      + `A reverse proxy error page is not ${kind === "csv" ? "a findings export" : "an evidence bundle"}, and saving it as one produces a file that reads as real data.`,
  };
}

/**
 * What a bundle response says about its OWN completeness, read from the headers
 * the route sets (`X-Evidence-Truncated` / `-Reason`). A capped bundle is not a
 * wrong bundle, but presenting a partial archive's SHA-256 as the integrity
 * proof of "the evidence" without saying it was capped is the same tonnage lie
 * in a different field.
 */
export function bundleTruncationNotice(headers: { get(name: string): string | null }): string | null {
  const truncated = String(headers.get("X-Evidence-Truncated") || "").trim().toLowerCase();
  if (truncated !== "true") return null;
  const reason = String(headers.get("X-Evidence-Truncation-Reason") || "").trim();
  const included = String(headers.get("X-Evidence-Files") || "").trim();
  const matched = String(headers.get("X-Evidence-Matched-Files") || "").trim();
  const counts = included && matched ? ` It holds ${included} of ${matched} matching files.` : "";
  return `The bundle is TRUNCATED — this archive is not the whole evidence tree.${counts}${reason ? ` (${reason})` : ""} The sha256 below covers only these bytes.`;
}
