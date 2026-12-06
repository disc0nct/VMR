import { VmrError, type ErrorCode } from '../../lib/errors.js';
import { redactDiagnosticStream } from '../../lib/diagnostic-redaction.js';

export type AiErrorCode = Extract<ErrorCode, `AI_${string}`>;
export const AI_PROVIDER_ERROR_MAX_BYTES = 8 * 1024;

const PROVIDER_TOKEN_PATTERNS = [
  /\b(?:sk|rk|pk)-(?:proj-|svcacct-|ant-)?[A-Za-z0-9_-]{16,}\b/g,
  /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bAIza[0-9A-Za-z_-]{35}\b/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
] as const;

function clampUtf8(value: string, cap: number): string {
  if (Buffer.byteLength(value, 'utf8') <= cap) return value;
  let cut = value.slice(0, cap);
  while (cut && Buffer.byteLength(cut, 'utf8') > cap) cut = cut.slice(0, -1);
  return cut;
}

/** Read one bounded chunk, cancel the rest, and never return raw provider text. */
export async function readSanitizedAiProviderError(
  body: ReadableStream<Uint8Array> | null,
  maxBytes: number = AI_PROVIDER_ERROR_MAX_BYTES,
): Promise<string> {
  if (!body) return '';
  const cap = Number.isSafeInteger(maxBytes) && maxBytes > 0 ? Math.min(maxBytes, AI_PROVIDER_ERROR_MAX_BYTES) : AI_PROVIDER_ERROR_MAX_BYTES;
  const reader = body.getReader();
  try {
    const chunks: Buffer[] = [];
    let total = 0;
    while (total < cap) {
      const next = await reader.read();
      if (next.done || !next.value) break;
      const bounded = Buffer.from(next.value.buffer, next.value.byteOffset, Math.min(next.value.byteLength, cap - total));
      chunks.push(bounded);
      total += bounded.byteLength;
      if (bounded.byteLength < next.value.byteLength) break;
    }
    if (total === 0) return '';
    let text = new TextDecoder().decode(Buffer.concat(chunks, total));
    text = redactDiagnosticStream(text, cap).text;
    for (const pattern of PROVIDER_TOKEN_PATTERNS) text = text.replace(pattern, '[redacted]');
    return clampUtf8(text, cap);
  } finally {
    try { await reader.cancel(); } catch { /* the source may already be closed */ }
  }
}

/** A sanitised, stable AI error; VmrError keeps its code/status through the global funnel. */
export class AiError extends VmrError {
  declare readonly code: AiErrorCode;

  constructor(
    code: AiErrorCode,
    message: string,
    status: number = VmrError.CODE_STATUS[code],
    options?: ErrorOptions,
  ) {
    super(code, message);
    this.name = 'AiError';
    // Egress configuration faults deliberately use a more specific status than
    // the normal bad-request classification; preserve that existing contract.
    this.status = status;
    if (options?.cause !== undefined) this.cause = options.cause;
  }
}
