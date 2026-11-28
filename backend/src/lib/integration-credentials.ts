import { prisma } from './prisma.js';
import { getSecret, setSecretAudited, deleteSecretAudited } from './vault.js';

/**
 * F-14 — the ONE registry of integration credentials.
 *
 * Integration adapters historically read credentials from `process.env` only.
 * An operator had no supported way to rotate a server token without editing the
 * environment and restarting, and nothing encrypted those credentials at rest.
 * This registry gives every provider field one vault key, keeps environment
 * variables as a backward-compatible fallback, and never returns plaintext on a
 * status read.
 *
 * Precedence is VAULT FIRST, then environment. That order is deliberate: a
 * credential written through the settings route takes effect without an
 * environment edit or restart, even if the old environment value is still
 * present. A process that already cached the previous plaintext may serve it for
 * up to the five-minute TTL (docs/security.md). Clearing a vault value restores
 * the environment fallback for deployment-managed credentials.
 */

export type IntegrationProvider =
  | 'jira'
  | 'servicenow'
  | 'awx'
  | 'wazuh'
  | 'tactical'
  | 'ocs'
  | 'glpi'
  | 'grafana'
  | 'smtp'
  | 'webhook';

export interface IntegrationFieldDefinition {
  label: string;
  secret: boolean;
  /** Environment names, in precedence order, used only when no vault row exists. */
  env: readonly string[];
}

export interface IntegrationProviderDefinition {
  label: string;
  fields: Record<string, IntegrationFieldDefinition>;
}

export const INTEGRATION_PROVIDERS: Record<IntegrationProvider, IntegrationProviderDefinition> = {
  jira: {
    label: 'Jira',
    fields: {
      url: { label: 'Base URL', secret: false, env: ['JIRA_URL'] },
      email: { label: 'Account email', secret: false, env: ['JIRA_EMAIL'] },
      apiToken: { label: 'API token', secret: true, env: ['JIRA_API_TOKEN'] },
      project: { label: 'Project key', secret: false, env: ['JIRA_PROJECT'] },
      closeTransitionId: { label: 'Close transition id', secret: false, env: ['JIRA_CLOSE_TRANSITION_ID'] },
    },
  },
  servicenow: {
    label: 'ServiceNow',
    fields: {
      url: { label: 'Base URL', secret: false, env: ['SNOW_URL', 'SERVICENOW_URL'] },
      user: { label: 'Username', secret: false, env: ['SNOW_USER', 'SERVICENOW_USER'] },
      pass: { label: 'Password', secret: true, env: ['SNOW_PASS', 'SERVICENOW_PASS'] },
      token: { label: 'Bearer token', secret: true, env: ['SNOW_TOKEN', 'SERVICENOW_TOKEN'] },
      closeState: { label: 'Closed state', secret: false, env: ['SNOW_CLOSE_STATE'] },
    },
  },
  awx: {
    label: 'AWX',
    fields: {
      url: { label: 'Base URL', secret: false, env: ['AWX_URL'] },
      token: { label: 'API token', secret: true, env: ['AWX_TOKEN', 'AWX_API_TOKEN'] },
    },
  },
  wazuh: {
    label: 'Wazuh / SIEM',
    fields: {
      url: { label: 'Manager URL', secret: false, env: ['WAZUH_URL', 'SIEM_URL'] },
      user: { label: 'Username', secret: false, env: ['WAZUH_USER'] },
      pass: { label: 'Password', secret: true, env: ['WAZUH_PASS'] },
      token: { label: 'Bearer token', secret: true, env: ['WAZUH_TOKEN'] },
    },
  },
  tactical: {
    label: 'Tactical RMM',
    fields: {
      url: { label: 'Base URL', secret: false, env: ['TACTICAL_URL', 'TACTICAL_RMM_URL'] },
      token: { label: 'API token', secret: true, env: ['TACTICAL_TOKEN', 'TACTICAL_API_TOKEN'] },
    },
  },
  ocs: {
    label: 'OCS Inventory',
    fields: {
      url: { label: 'Base URL', secret: false, env: ['OCS_URL', 'OCS_HOST'] },
      user: { label: 'Username', secret: false, env: ['OCS_USER'] },
      pass: { label: 'Password', secret: true, env: ['OCS_PASS'] },
      token: { label: 'Bearer token', secret: true, env: ['OCS_TOKEN'] },
    },
  },
  glpi: {
    label: 'GLPI',
    fields: {
      url: { label: 'Base URL', secret: false, env: ['GLPI_URL'] },
      appToken: { label: 'App token', secret: true, env: ['GLPI_APP_TOKEN', 'GLPI_APPTOKEN'] },
      userToken: { label: 'User token', secret: true, env: ['GLPI_USER_TOKEN', 'GLPI_USERTOKEN'] },
    },
  },
  grafana: {
    label: 'Grafana',
    fields: {
      url: { label: 'Base URL', secret: false, env: ['GRAFANA_URL'] },
      apiKey: { label: 'API key', secret: true, env: ['GRAFANA_API_KEY', 'GRAFANA_TOKEN', 'GF_SECURITY_ADMIN_APIKEY'] },
    },
  },
  smtp: {
    label: 'SMTP relay',
    fields: {
      host: { label: 'Host', secret: false, env: ['SMTP_HOST', 'VMR_SMTP_HOST'] },
      port: { label: 'Port', secret: false, env: ['SMTP_PORT', 'VMR_SMTP_PORT'] },
      secure: { label: 'Implicit TLS (true/false)', secret: false, env: ['SMTP_SECURE', 'VMR_SMTP_SECURE'] },
      user: { label: 'Username', secret: false, env: ['SMTP_USER', 'VMR_SMTP_USER'] },
      pass: { label: 'Password', secret: true, env: ['SMTP_PASS', 'VMR_SMTP_PASS'] },
      from: { label: 'From address', secret: false, env: ['SMTP_FROM', 'VMR_SMTP_FROM'] },
    },
  },
  webhook: {
    label: 'Outbound webhooks',
    fields: {
      secret: { label: 'HMAC signing secret', secret: true, env: ['WEBHOOK_SECRET'] },
    },
  },
};

export const INTEGRATION_PROVIDER_IDS = Object.keys(INTEGRATION_PROVIDERS) as IntegrationProvider[];

export class IntegrationCredentialError extends Error {
  readonly code: 'UNKNOWN_PROVIDER' | 'UNKNOWN_FIELD' | 'INVALID_VALUE';

  constructor(code: IntegrationCredentialError['code'], message: string) {
    super(message);
    this.name = 'IntegrationCredentialError';
    this.code = code;
  }
}

export function integrationCredentialKey(provider: IntegrationProvider, field: string): string {
  return `integration:${provider}:${field}`;
}

function definition(provider: IntegrationProvider, field: string): IntegrationFieldDefinition {
  const providerDef = INTEGRATION_PROVIDERS[provider];
  if (!providerDef) {
    throw new IntegrationCredentialError('UNKNOWN_PROVIDER', `Unknown integration provider: ${provider}`);
  }
  // OWN properties only. `providerDef.fields[field]` would also resolve
  // Object.prototype keys, and Zod's record preserves `constructor`/`toString`
  // as own keys, so an undeclared field could be sealed and audited as if it
  // were part of the provider contract.
  const fieldDef = Object.prototype.hasOwnProperty.call(providerDef.fields, field)
    ? providerDef.fields[field]
    : undefined;
  if (!fieldDef) {
    throw new IntegrationCredentialError('UNKNOWN_FIELD', `Unknown field '${field}' for ${provider}`);
  }
  return fieldDef;
}

function envValue(field: IntegrationFieldDefinition): string | null {
  for (const name of field.env) {
    const value = (process.env[name] || '').trim();
    if (value) return value;
  }
  return null;
}

/**
 * Resolve one field: vault row first, environment fallback second. A vault read
 * that fails (database/cache/opening error) throws instead of silently using an
 * environment value, because the durable credential may be the newer one.
 */
export async function readIntegrationValue(provider: IntegrationProvider, field: string): Promise<string | null> {
  const fieldDef = definition(provider, field);
  const key = integrationCredentialKey(provider, field);
  // Fast, fail-closed path for the overwhelmingly common deployment case where
  // the field is still environment-managed: only touch the vault (and its
  // Redis-backed plaintext cache) when a durable row actually exists. A
  // configured database that cannot answer this query throws, so the caller
  // never silently falls back to a stale environment credential.
  if (process.env.DATABASE_URL?.trim()) {
    const row = await prisma.secretVault.findUnique({ where: { key }, select: { key: true } });
    if (!row) return envValue(fieldDef);
  }
  const fromVault = await getSecret(key);
  if (fromVault !== null && fromVault !== '') return fromVault;
  return envValue(fieldDef);
}

/** Resolve every field of a provider into one plain object for the adapters. */
export async function readIntegrationConfig(provider: IntegrationProvider): Promise<Record<string, string | null>> {
  const providerDef = INTEGRATION_PROVIDERS[provider];
  if (!providerDef) throw new IntegrationCredentialError('UNKNOWN_PROVIDER', `Unknown integration provider: ${provider}`);
  const out: Record<string, string | null> = {};
  const fields = Object.keys(providerDef.fields);
  const values = await Promise.all(fields.map((field) => readIntegrationValue(provider, field)));
  fields.forEach((field, i) => { out[field] = values[i]; });
  return out;
}

export interface IntegrationFieldStatus {
  name: string;
  label: string;
  secret: boolean;
  configured: boolean;
  source: 'vault' | 'environment' | 'missing';
  value?: string;
}

export interface IntegrationProviderStatus {
  id: IntegrationProvider;
  label: string;
  configured: boolean;
  fields: IntegrationFieldStatus[];
}

/** A status read never returns a secret value. Non-secret fields are editable values. */
export async function integrationProviderStatus(provider: IntegrationProvider): Promise<IntegrationProviderStatus> {
  const providerDef = INTEGRATION_PROVIDERS[provider];
  if (!providerDef) throw new IntegrationCredentialError('UNKNOWN_PROVIDER', `Unknown integration provider: ${provider}`);
  const fields: IntegrationFieldStatus[] = [];
  for (const [name, fieldDef] of Object.entries(providerDef.fields)) {
    const key = integrationCredentialKey(provider, name);
    const row = await prisma.secretVault.findUnique({ where: { key }, select: { key: true } });
    let value: string | null = null;
    let source: IntegrationFieldStatus['source'] = 'missing';
    if (row) {
      // Authenticate the row; a corrupt persisted value must be visible as a
      // failed status read, not reported as a working credential.
      value = await getSecret(key);
      if (value !== null && value !== '') source = 'vault';
    } else {
      value = envValue(fieldDef);
      if (value !== null) source = 'environment';
    }
    fields.push({
      name,
      label: fieldDef.label,
      secret: fieldDef.secret,
      configured: value !== null && value !== '',
      source,
      ...(fieldDef.secret ? {} : { value: value ?? '' }),
    });
  }
  return {
    id: provider,
    label: providerDef.label,
    configured: fields.some((field) => field.configured),
    fields,
  };
}

export async function allIntegrationProviderStatuses(): Promise<IntegrationProviderStatus[]> {
  const out: IntegrationProviderStatus[] = [];
  for (const provider of INTEGRATION_PROVIDER_IDS) out.push(await integrationProviderStatus(provider));
  return out;
}

export interface IntegrationCredentialAuditContext {
  actorId: string | null;
}

export interface SetIntegrationValuesResult {
  provider: IntegrationProvider;
  changed: Array<{ field: string; cleared: boolean }>;
}

/**
 * Persist supplied provider fields. Each field is its own audited vault write:
 * an operator retrying after a partial failure sees exactly which fields are
 * already stored. Empty strings clear the vault value and restore the
 * environment fallback, if one exists.
 */
export async function setIntegrationValues(
  provider: IntegrationProvider,
  values: Record<string, unknown>,
  context: IntegrationCredentialAuditContext,
): Promise<SetIntegrationValuesResult> {
  if (!INTEGRATION_PROVIDERS[provider]) {
    throw new IntegrationCredentialError('UNKNOWN_PROVIDER', `Unknown integration provider: ${provider}`);
  }
  const changed: Array<{ field: string; cleared: boolean }> = [];
  const prepared: Array<{ field: string; value: string; fieldDef: IntegrationFieldDefinition }> = [];
  // Validate the ENTIRE body before the first write. A later invalid field must
  // not leave the provider with half of a new credential set.
  for (const [field, raw] of Object.entries(values)) {
    const fieldDef = definition(provider, field);
    if (raw !== null && raw !== undefined && typeof raw !== 'string') {
      throw new IntegrationCredentialError('INVALID_VALUE', `${provider}.${field} must be a string or null`);
    }
    const value = typeof raw === 'string' ? raw.trim() : '';
    if (value.length > 8192) {
      throw new IntegrationCredentialError('INVALID_VALUE', `${provider}.${field} is too long`);
    }
    if (!fieldDef.secret && field === 'url' && value) {
      let parsed: URL;
      try { parsed = new URL(value); } catch {
        throw new IntegrationCredentialError('INVALID_VALUE', `${provider}.url must be an absolute http(s) URL`);
      }
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new IntegrationCredentialError('INVALID_VALUE', `${provider}.url must be an absolute http(s) URL`);
      }
    }
    prepared.push({ field, value, fieldDef });
  }
  for (const { field, value, fieldDef } of prepared) {
    try {
      if (!value) {
        await deleteSecretAudited(integrationCredentialKey(provider, field), {
          action: 'integration.credential_cleared',
          targetType: 'integration',
          targetId: provider,
          actorId: context.actorId,
          afterJson: { provider, field, secret: fieldDef.secret, configured: false },
        });
        changed.push({ field, cleared: true });
        continue;
      }
      await setSecretAudited(integrationCredentialKey(provider, field), value, {
        action: 'integration.credential_set',
        targetType: 'integration',
        targetId: provider,
        actorId: context.actorId,
        afterJson: { provider, field, secret: fieldDef.secret, configured: true },
      });
      changed.push({ field, cleared: false });
    } catch (error) {
      // Each field is its own audited transaction, so a later failure leaves the
      // earlier fields committed. Attach what actually changed to the error so
      // the route can tell the operator which fields are already stored instead
      // of implying nothing was written.
      (error as any).changed = changed;
      throw error;
    }
  }
  return { provider, changed };
}
