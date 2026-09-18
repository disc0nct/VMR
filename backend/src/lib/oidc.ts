/**
 * Task 6 Phase D — OIDC/SAML + SCIM behind AUTH_OIDC_* (default OFF).
 *
 * Spec L179-182: IdP OIDC/SAML (Keycloak/Authentik/ADFS) + SCIM stub. Repo
 * reality: auth is local JWT (HS256 via vault getJwtSecret) + TOTP MFA; no
 * IdP client exists and vendoring one (openid-client) is out of scope for
 * this phase. Contract enforced here:
 *   - AUTH_OIDC_ISSUER + AUTH_OIDC_CLIENT_ID unset (default) → disabled:
 *     nothing mounted, local JWT byte-identical (oidcRoutes() is empty).
 *   - Set → enabled reports stub mode: the flag surface exists for the
 *     future IdP exchange, but verification STAYS on local JWT (status says
 *     so explicitly) — never a half-wired auth path.
 *   - SCIM stays a documented stub in both modes.
 * Recorded in docs/adr/0017-spec-drift-closure.md.
 */

function env(name: string): string | null {
  const v = (process.env[name] || '').trim();
  return v ? v : null;
}

/** Issuer URL, or null when OIDC is off (default). */
export function oidcIssuer(): string | null {
  return env('AUTH_OIDC_ISSUER');
}

/** Client ID, or null when unset. */
export function oidcClientId(): string | null {
  return env('AUTH_OIDC_CLIENT_ID');
}

/** True only when an operator configured issuer + client id. */
export function isOidcEnabled(): boolean {
  return oidcIssuer() !== null && oidcClientId() !== null;
}

export interface OidcStatus {
  enabled: boolean;
  issuer: string | null;
  /** Local-JWT behavior: ALWAYS 'unchanged' this phase (both modes). */
  localJwt: 'unchanged';
  /** IdP code-exchange state. */
  mode: 'off' | 'stub';
  /** SCIM provisioning state (stub in both modes this phase). */
  scim: 'stub';
}

/** Operator-facing OIDC state (pure, safe to expose on /settings). */
export function oidcStatus(): OidcStatus {
  const enabled = isOidcEnabled();
  return {
    enabled,
    issuer: oidcIssuer(),
    localJwt: 'unchanged',
    mode: enabled ? 'stub' : 'off',
    scim: 'stub',
  };
}

export interface OidcRouteSpec {
  method: 'get' | 'post';
  path: string;
}

/**
 * Routes to mount for OIDC. Empty while disabled OR stubbed — mounting a
 * half-wired /authorize that cannot verify tokens would be worse than the
 * honest 404. Returns route specs only once a real IdP exchange lands.
 */
export function oidcRoutes(): OidcRouteSpec[] {
  return [];
}
