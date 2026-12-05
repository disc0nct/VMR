import fs from 'node:fs';
import { timingSafeEqual, verify as cryptoVerify, X509Certificate } from 'node:crypto';

/**
 * The closed outcome vocabulary. `verified` and `disabled` are the only states
 * that permit installation, and they are deliberately different facts.
 */
export const TRIVY_SIGNATURE_STATES = Object.freeze([
  'disabled',
  'verified',
  'no-root',
  'no-identity',
  'bundle-unavailable',
  'no-bundle',
  'bundle-unparseable',
  'bundle-incomplete',
  'untrusted-chain',
  'unsupported-key',
  'bad-signature',
  'identity-mismatch',
  'unsupported-digest',
  'subject-name-mismatch',
  'digest-mismatch',
  'not-reached',
] as const);

export type TrivySignatureState = (typeof TRIVY_SIGNATURE_STATES)[number];

/** The two states that let an asset be installed, and the only two. */
const TRIVY_SIGNATURE_PERMITTED: ReadonlySet<TrivySignatureState> = new Set<TrivySignatureState>(['verified', 'disabled']);

/** True when a state permits installation. `disabled` is permitted and is NOT a verification. */
export function signatureStatePermitsInstall(state: TrivySignatureState): boolean {
  return TRIVY_SIGNATURE_PERMITTED.has(state);
}

/** One asset's outcome, as reported and as counted. */
export interface TrivySignatureObservation {
  asset: string;
  state: TrivySignatureState;
  /** Operator-facing sentence. Never the only record: the state is the record. */
  detail: string;
  /** The certificate's SAN that was matched, when one was. */
  identity?: string;
}

/** The whole run's outcome, carried on the worker's returned stats. */
export interface TrivySignatureRun {
  /** Whether the operator had opted in when this run read the gate. */
  gate: 'on' | 'off';
  /** The first refusal, or the all-assets permitted outcome. */
  outcome: TrivySignatureState;
  /** One entry per asset this worker was about to install, in order. */
  assets: TrivySignatureObservation[];
}

/** The operator-provisioned trust configuration, resolved ONCE per run. */
export interface TrivySignatureTrust {
  enabled: boolean;
  /** Parsed trust anchors, CA certificates only. */
  roots: X509Certificate[];
  /** The substring the signing certificate's identity must contain. */
  identity: string;
  /** Where the roots came from, for the operator's log line. */
  rootsSource?: string;
  /** What is missing or unreadable. Empty when the gate is off. */
  problems: string[];
}

/** The only spellings that turn the gate on. */
const SIGNATURE_GATE_ON = new Set(['1', 'true', 'yes', 'on']);

/** A pin shorter than this proves nothing about WHICH identity signed. */
export const MIN_SIGNATURE_IDENTITY_LENGTH = 8;

/** Read the explicit opt-in gate without touching any other environment value. */
export function trivySignatureGateEnabled(source: NodeJS.ProcessEnv = process.env): boolean {
  return SIGNATURE_GATE_ON.has(String(source.VMR_TRIVY_VERIFY_SIGNATURES ?? '').trim().toLowerCase());
}

/** Split a PEM document into its `BEGIN CERTIFICATE` blocks. */
function pemCertificateBlocks(pem: string): string[] {
  return String(pem || '')
    .split(/-----BEGIN CERTIFICATE-----/)
    .slice(1)
    .map((rest) => `-----BEGIN CERTIFICATE-----${rest.split(/-----END CERTIFICATE-----/)[0]}-----END CERTIFICATE-----\n`);
}

/** The ONE place the signature gate and its trust configuration are read. */
export function resolveSignatureTrust(source: NodeJS.ProcessEnv = process.env): TrivySignatureTrust {
  const enabled = trivySignatureGateEnabled(source);
  if (!enabled) {
    return { enabled: false, roots: [], identity: '', problems: [] };
  }
  const problems: string[] = [];
  const roots: X509Certificate[] = [];
  const rootsPath = String(source.VMR_TRIVY_SIGSTORE_ROOTS ?? '').trim();
  let rootsSource: string | undefined;
  if (!rootsPath) {
    problems.push('VMR_TRIVY_SIGSTORE_ROOTS is not set');
  } else {
    rootsSource = rootsPath;
    let pem = '';
    try {
      pem = fs.readFileSync(rootsPath, 'utf8');
    } catch (err: any) {
      problems.push(`VMR_TRIVY_SIGSTORE_ROOTS (${rootsPath}) is unreadable: ${String(err?.message || err).slice(0, 120)}`);
    }
    for (const block of pemCertificateBlocks(pem)) {
      let cert: X509Certificate;
      try { cert = new X509Certificate(block); } catch { continue; }
      // A non-CA certificate in the file is not a trust anchor.
      if (cert.ca) roots.push(cert);
    }
    if (roots.length === 0) problems.push(`VMR_TRIVY_SIGSTORE_ROOTS (${rootsPath}) contains no CA certificate`);
  }
  const identity = String(source.VMR_TRIVY_SIGSTORE_IDENTITY ?? '').trim();
  if (!identity) {
    problems.push('VMR_TRIVY_SIGSTORE_IDENTITY is not set');
  } else if (identity.length < MIN_SIGNATURE_IDENTITY_LENGTH) {
    problems.push(`VMR_TRIVY_SIGSTORE_IDENTITY is shorter than ${MIN_SIGNATURE_IDENTITY_LENGTH} characters, so it does not pin an identity`);
  }
  return { enabled: true, roots, identity, rootsSource, problems };
}

export interface TrivySignatureVerdict {
  state: TrivySignatureState;
  detail: string;
  /** The certificate SAN that matched the pin, when one did. */
  identity?: string;
}

/** The DSSE pre-authentication encoding covered by a DSSE signature. */
export function dssePreAuthEncoding(payloadType: string, payload: Buffer): Buffer {
  return Buffer.concat([
    Buffer.from(`DSSEv1 ${Buffer.byteLength(payloadType)} ${payloadType} ${payload.length} `, 'utf8'),
    payload,
  ]);
}

/** The identity URIs in a certificate's subjectAltName, in order, de-duplicated. */
export function certificateIdentityUris(cert: X509Certificate): string[] {
  const out: string[] = [];
  for (const entry of String(cert.subjectAltName || '').split(',')) {
    const v = entry.trim();
    if (!v.toUpperCase().startsWith('URI:')) continue;
    const uri = v.slice(4).trim();
    if (uri && !out.includes(uri)) out.push(uri);
  }
  return out;
}

/** The first base64 field of `obj.path`, or null. Sigstore JSON is camelCase. */
function base64Field(obj: any, ...keys: string[]): string | null {
  for (const k of keys) {
    const v = obj?.[k];
    if (typeof v === 'string' && v.length > 0) return v;
  }
  return null;
}

/** Fold per-asset observations into the run-level provenance answer. */
export function summarizeSignatureRun(assets: TrivySignatureObservation[], enabled: boolean): TrivySignatureRun {
  const first = assets.find((o) => !signatureStatePermitsInstall(o.state));
  if (assets.length === 0) return { gate: enabled ? 'on' : 'off', outcome: 'not-reached', assets: [] };
  return {
    gate: enabled ? 'on' : 'off',
    outcome: first?.state ?? (assets.every((o) => o.state === 'verified') ? 'verified' : 'disabled'),
    assets: assets.map((o) => ({ ...o })),
  };
}

/**
 * THE DECISION. Pure: no clock, filesystem, network or process environment.
 * The caller resolves trust and fetches the body; this decides every state.
 */
export function decideSignature(input: {
  trust: TrivySignatureTrust;
  /** The bundle body, or null when the origin published no bundle. */
  body: string | null;
  /** The digest of the bytes this worker actually downloaded and hashed. */
  expectedSha256: string;
  /**
   * The downloaded asset's BYTES, and only for a `messageSignature` (hashedrekord)
   * bundle, whose signature covers the artifact rather than a DSSE encoding.
   */
  assetBytes?: Buffer;
  /** The asset file name the bundle's statement is expected to be about. */
  expectedAssetName: string;
  /** Set when the fetch/host pin/bound itself refused, so no body exists. */
  fetchFailure?: string;
  /** The origin's status for the bundle URL, when one came back. For the detail. */
  originStatus?: number;
}): TrivySignatureVerdict {
  const { trust, body, expectedSha256 } = input;

  // Checked FIRST and unconditionally, so "the operator did not ask" is answered
  // without looking at anything an origin can influence.
  if (!trust.enabled) {
    return { state: 'disabled', detail: 'VMR_TRIVY_VERIFY_SIGNATURES is not on: the release manifest digest was the only check, and no provenance was claimed' };
  }
  if (input.fetchFailure) {
    return { state: 'bundle-unavailable', detail: `the signature bundle could not be read: ${input.fetchFailure}` };
  }
  // The trust configuration is the operator's, so a mistake in it is named.
  if (trust.problems.some((p) => p.startsWith('VMR_TRIVY_SIGSTORE_ROOTS'))) {
    return { state: 'no-root', detail: `signature verification is required but no usable root of trust is provisioned: ${trust.problems.filter((p) => p.startsWith('VMR_TRIVY_SIGSTORE_ROOTS')).join('; ')}` };
  }
  if (trust.problems.length > 0 || !trust.identity) {
    return { state: 'no-identity', detail: `signature verification is required but no usable identity is pinned: ${trust.problems.join('; ') || 'VMR_TRIVY_SIGSTORE_IDENTITY is not set'}` };
  }
  if (body === null) {
    return {
      state: 'no-bundle',
      detail: input.originStatus !== undefined
        ? `the release answered HTTP ${input.originStatus} for ${input.expectedAssetName}.sigstore.json, and an absent bundle is not a verified one`
        : `the release published no signature bundle for ${input.expectedAssetName}, and an absent bundle is not a verified one`,
    };
  }

  let bundle: any;
  try {
    bundle = JSON.parse(body);
  } catch (err: any) {
    return { state: 'bundle-unparseable', detail: `the signature bundle is not JSON: ${String(err?.message || err).slice(0, 100)}` };
  }
  if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) {
    return { state: 'bundle-unparseable', detail: 'the signature bundle is not a JSON object' };
  }

  // messageSignature is hashedrekord; dsseEnvelope is the in-toto/provenance shape.
  const material = bundle.verificationMaterial ?? bundle.verificationMaterialV02 ?? {};
  const chainB64: string[] = Array.isArray(material?.x509CertificateChain?.certificates)
    ? material.x509CertificateChain.certificates.map((c: any) => base64Field(c, 'rawBytes')).filter((v: string | null): v is string => !!v)
    : [];
  const leafB64 = base64Field(material?.certificate, 'rawBytes') ?? chainB64[0] ?? null;
  if (!leafB64) {
    return { state: 'bundle-incomplete', detail: 'the bundle carries no signing certificate (neither certificate.rawBytes nor x509CertificateChain)' };
  }

  const messageSig = bundle.messageSignature;
  const envelope = bundle.dsseEnvelope;
  const dsseSignatures: any[] = Array.isArray(envelope?.signatures) ? envelope.signatures : [];
  const isMessageShape = !!(messageSig && typeof messageSig === 'object');
  const isDsseShape = !!(envelope && typeof envelope === 'object' && dsseSignatures.length > 0);
  if (!isMessageShape && !isDsseShape) {
    return { state: 'bundle-incomplete', detail: 'the bundle carries neither a messageSignature (hashedrekord) nor a dsseEnvelope, so there is nothing to verify — this is a bundle shape this verifier does not understand' };
  }

  // The digest algorithm is checked BEFORE the signature, never assumed.
  const declaredAlgorithm = String(messageSig?.messageDigest?.algorithm ?? '').toUpperCase();
  if (isMessageShape) {
    if (declaredAlgorithm !== 'SHA2_256') {
      return { state: 'unsupported-digest', detail: `the bundle signs a ${declaredAlgorithm || '(unnamed)'} digest; this verifier checks SHA2_256 only and will not assume a different algorithm` };
    }
  }

  let leafDer: Buffer;
  let signature: Buffer;
  let payload: Buffer | null = null;
  let payloadType: string | null = null;
  try {
    leafDer = Buffer.from(leafB64, 'base64');
    signature = Buffer.from(isMessageShape ? base64Field(messageSig, 'signature') ?? '' : base64Field(dsseSignatures[0], 'sig') ?? '', 'base64');
    if (isDsseShape) {
      payload = Buffer.from(base64Field(envelope, 'payload') ?? '', 'base64');
      payloadType = base64Field(envelope, 'payloadType');
    }
  } catch (err: any) {
    return { state: 'bundle-unparseable', detail: `the bundle's base64 fields do not decode: ${String(err?.message || err).slice(0, 100)}` };
  }
  if (signature.length === 0) {
    return { state: 'bundle-incomplete', detail: 'the bundle carries no signature bytes, so nothing was signed that could be checked' };
  }
  if (isDsseShape && (!payloadType || !payload)) {
    return { state: 'bundle-incomplete', detail: 'the DSSE envelope has no payloadType, so its payload could not be re-encoded for verification' };
  }

  let leaf: X509Certificate;
  try {
    leaf = new X509Certificate(leafDer);
  } catch (err: any) {
    return { state: 'bundle-unparseable', detail: `the bundle's signing certificate is not a readable X.509 certificate: ${String(err?.message || err).slice(0, 100)}` };
  }

  // 1. The chain. `checkIssued` proves issuer name; `verify` proves TBS signature.
  let issuer: string | null = null;
  for (const root of trust.roots) {
    let issued = false;
    try { issued = leaf.checkIssued(root) && leaf.verify(root.publicKey); } catch { issued = false; }
    if (issued) { issuer = root.subject; break; }
  }
  if (issuer === null) {
    const presented = String(leaf.issuer || '').replace(/\n/g, ', ');
    return { state: 'untrusted-chain', detail: `the signing certificate was issued by ${presented}, which is not any root in ${trust.rootsSource || 'the configured trust store'} (${trust.roots.length} root(s) loaded)` };
  }

  // 2. Identity, before trusting the signature.
  const uris = certificateIdentityUris(leaf);
  const identity = uris.find((u) => u.includes(trust.identity));
  if (!identity) {
    return { state: 'identity-mismatch', detail: `the signing certificate's identity ${uris.length ? uris.join(', ') : '(no URI in subjectAltName)'} does not contain the pinned ${JSON.stringify(trust.identity)}` };
  }

  // 3. Signature under the leaf key. A throw is `unsupported-key`, not a mismatch.
  if (isMessageShape && !Buffer.isBuffer(input.assetBytes)) {
    return { state: 'bundle-unavailable', detail: 'a hashedrekord bundle was served but this verifier was not given the asset bytes its signature covers' };
  }
  const signed = isMessageShape ? (input.assetBytes as Buffer) : dssePreAuthEncoding(String(payloadType), payload as Buffer);
  let signatureOk: boolean;
  try {
    signatureOk = cryptoVerify('sha256', signed, { key: leaf.publicKey, dsaEncoding: 'der' }, signature);
  } catch (err: any) {
    return { state: 'unsupported-key', detail: `this verifier cannot check a signature under ${leaf.publicKey?.asymmetricKeyType || 'an unknown'} key: ${String(err?.message || err).slice(0, 100)}` };
  }
  if (!signatureOk) {
    return { state: 'bad-signature', detail: `the ${isMessageShape ? 'hashedrekord' : 'DSSE'} signature does not verify under the signing certificate, so the identity ${identity} did not sign this content` };
  }

  // 4. Bind the signature to THESE bytes.
  if (isMessageShape) {
    const declared = Buffer.from(String(messageSig?.messageDigest?.digest ?? ''), 'base64');
    const actual = Buffer.from(String(expectedSha256), 'hex');
    if (declared.length !== actual.length || !timingSafeEqual(declared, actual)) {
      return { state: 'digest-mismatch', detail: `the bundle's declared digest (${declared.toString('hex') || 'empty'}) is not the ${expectedSha256} this worker downloaded and hashed` };
    }
    return { state: 'verified', detail: `signed by ${identity}, issued by ${issuer.replace(/\n/g, ', ')}, over the ${expectedSha256} digest of the downloaded asset`, identity };
  }

  let statement: any;
  try {
    statement = JSON.parse((payload as Buffer).toString('utf8'));
  } catch (err: any) {
    return { state: 'bundle-unparseable', detail: `the signed payload is not an in-toto statement: ${String(err?.message || err).slice(0, 100)}` };
  }
  const subjects: any[] = Array.isArray(statement?.subject) ? statement.subject : [];
  if (subjects.length === 0) {
    return { state: 'bundle-unparseable', detail: 'the signed statement carries no subject' };
  }
  const named = subjects.filter((s) => s?.name === input.expectedAssetName);
  if (named.length === 0) {
    const names = subjects.map((s) => String(s?.name ?? '(unnamed)')).join(', ');
    return { state: 'subject-name-mismatch', detail: `the signed statement is about ${names}, not about ${input.expectedAssetName}` };
  }
  const match = named.find((s) => String(s?.digest?.sha256 ?? '').toLowerCase() === String(expectedSha256).toLowerCase());
  if (!match) {
    return { state: 'digest-mismatch', detail: `the signed statement's sha256 for ${input.expectedAssetName} does not match the ${expectedSha256} bytes this worker downloaded` };
  }

  return { state: 'verified', detail: `signed by ${identity}, issued by ${issuer.replace(/\n/g, ', ')}, over the ${expectedSha256} digest of the downloaded asset`, identity };
}
