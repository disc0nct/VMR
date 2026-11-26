/**
 * Turn POST /remediations/:id/fallback-resolve's failure into the sentence the
 * operator needs.
 *
 * A 404 has TWO meanings, and the queue page used to collapse them:
 *
 *   1. this server has no Track C endpoint at all; and
 *   2. the resolver WORKED and answered that the package is not in any
 *      reachable mirror (`PACKAGE_NOT_MIRRORED`, with a precise reason such as
 *      "libwebp6 999.0.0 is not in any reachable ubuntu mirror").
 *
 * Reporting (2) as a missing backend sent operators hunting a deployment
 * problem that did not exist, while the real answer - the package is not
 * mirrored - was already in the response body.
 */
export function fallbackResolveError(status: number, body: any): string {
  const reason = String(body?.reason || body?.error || "").trim();
  if (status === 404 && body?.code === "PACKAGE_NOT_MIRRORED") {
    return `No fallback bundle: ${reason ? reason.slice(0, 160) : "the package is not in any reachable mirror"}.`;
  }
  if (status === 404) {
    return "Fallback resolution is not available on this server yet (unknown endpoint) - Track C backend is required.";
  }
  if (status === 403) {
    return `Could not resolve a fallback bundle${reason ? `: ${reason.slice(0, 120)}` : ""} (permission or tenant policy).`;
  }
  return `Could not resolve a fallback bundle${reason ? `: ${reason.slice(0, 120)}` : ""}.`;
}
