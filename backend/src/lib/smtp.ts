/**
 * F-16: a small, bounded SMTP submission client.
 *
 * Scope is deliberate: plain TCP or implicit TLS, STARTTLS when offered, and
 * AUTH PLAIN. That covers the on-prem SMTP relays this product targets; OAuth,
 * pipelining and attachment streaming are out of scope (documented in the
 * decision record). Every failure is classified, so a scheduled report can
 * record `not-configured`/`auth-failed`/`connect-failed` instead of "sent".
 */
import crypto from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';

export type SmtpFailure =
  | 'NOT_CONFIGURED'
  | 'CONNECT_FAILED'
  | 'PROTOCOL_ERROR'
  | 'AUTH_FAILED'
  | 'REFUSED';

export interface SmtpConfig {
  host: string;
  port: number;
  secure: boolean;
  user: string;
  pass: string;
  from: string;
}

export interface SmtpResult {
  ok: boolean;
  code: SmtpFailure | null;
  detail?: string;
}

export interface SmtpMail {
  to: string[];
  subject: string;
  text: string;
  html?: string;
}

class SmtpError extends Error {
  constructor(readonly code: SmtpFailure, message: string) {
    super(message);
    this.name = 'SmtpError';
  }
}

/** Null when the host or sender address is not configured; never a guessed relay. */
export function smtpConfigFrom(values: Record<string, string | null>): SmtpConfig | null {
  const host = String(values.host ?? '').trim();
  const from = String(values.from ?? '').trim();
  if (!host || !from) return null;
  const rawPort = Number(String(values.port ?? '').trim() || '587');
  const port = Number.isInteger(rawPort) && rawPort > 0 && rawPort <= 65535 ? rawPort : 587;
  const secureFlag = String(values.secure ?? '').trim().toLowerCase();
  return {
    host,
    port,
    secure: secureFlag === 'true' || secureFlag === 'implicit' || port === 465,
    user: String(values.user ?? '').trim(),
    pass: String(values.pass ?? ''),
    from,
  };
}

class LineReader {
  private buffer = '';
  private queue: string[] = [];
  private pending: { resolve: (line: string) => void; reject: (error: Error) => void } | null = null;
  private failure: Error | null = null;

  constructor(private socket: net.Socket | tls.TLSSocket) {
    socket.setEncoding('utf8');
    socket.on('data', (chunk: string) => this.push(chunk));
    socket.on('error', (error: Error) => this.fail(error));
    socket.on('close', () => this.fail(new Error('connection closed')));
  }

  private push(chunk: string): void {
    this.buffer += chunk;
    let index = this.buffer.indexOf('\r\n');
    while (index >= 0) {
      const line = this.buffer.slice(0, index);
      this.buffer = this.buffer.slice(index + 2);
      if (this.pending) {
        const pending = this.pending;
        this.pending = null;
        pending.resolve(line);
      } else {
        this.queue.push(line);
      }
      index = this.buffer.indexOf('\r\n');
    }
  }

  private fail(error: Error): void {
    this.failure = error;
    if (this.pending) {
      const pending = this.pending;
      this.pending = null;
      pending.reject(error);
    }
  }

  read(): Promise<string> {
    if (this.queue.length) return Promise.resolve(this.queue.shift()!);
    if (this.failure) return Promise.reject(this.failure);
    return new Promise((resolve, reject) => { this.pending = { resolve, reject }; });
  }

  detach(): void {
    this.socket.removeAllListeners('data');
    this.socket.removeAllListeners('error');
    this.socket.removeAllListeners('close');
  }
}

interface Response {
  code: number;
  lines: string[];
}

async function readResponse(reader: LineReader): Promise<Response> {
  const first = await reader.read();
  const code = Number(first.slice(0, 3));
  const lines = [first];
  while (lines[lines.length - 1].length > 3 && lines[lines.length - 1][3] === '-') {
    lines.push(await reader.read());
  }
  if (!Number.isInteger(code)) throw new SmtpError('PROTOCOL_ERROR', `unexpected response: ${first.slice(0, 120)}`);
  return { code, lines };
}

function writeLine(socket: net.Socket | tls.TLSSocket, line: string): void {
  socket.write(`${line}\r\n`);
}

function headerSafe(value: string, what: string): string {
  const text = String(value ?? '');
  if (/[\r\n]/.test(text)) throw new SmtpError('REFUSED', `${what} contains a line break`);
  return text;
}

function normalizeNewlines(value: string): string {
  return String(value ?? '').replace(/\r?\n/g, '\r\n');
}

/** Strict envelope-address shape: one @, no whitespace, a dotted domain. */
export function isEmailAddress(value: string): boolean {
  return /^[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+$/.test(String(value ?? '').trim());
}

function buildMessage(config: SmtpConfig, mail: SmtpMail): string {
  const from = headerSafe(config.from, 'from');
  const to = mail.to.map((address) => headerSafe(address, 'recipient'));
  const subject = headerSafe(mail.subject, 'subject');
  const encodedSubject = /^[\x20-\x7E]*$/.test(subject) ? subject : `=?UTF-8?B?${Buffer.from(subject, 'utf8').toString('base64')}?=`;
  const boundary = `vmr-${crypto.randomBytes(8).toString('hex')}`;
  const text = normalizeNewlines(mail.text);
  const html = normalizeNewlines(mail.html || `<pre>${text.replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]!))}</pre>`);
  const headers = [
    `From: ${from}`,
    `To: ${to.join(', ')}`,
    `Subject: ${encodedSubject}`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: <${crypto.randomBytes(12).toString('hex')}@vmr>`,
    'MIME-Version: 1.0',
    `Content-Type: multipart/alternative; boundary="${boundary}"`,
  ].join('\r\n');
  const body = [
    `--${boundary}`,
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: 8bit',
    '',
    text,
    `--${boundary}`,
    'Content-Type: text/html; charset=utf-8',
    'Content-Transfer-Encoding: 8bit',
    '',
    html,
    `--${boundary}--`,
  ].join('\r\n');
  return `${headers}\r\n\r\n${body}`;
}

async function connect(config: SmtpConfig, timeoutMs: number): Promise<{ socket: net.Socket | tls.TLSSocket; reader: LineReader }> {
  const socket = config.secure
    ? tls.connect({ host: config.host, port: config.port, servername: config.host })
    : net.connect({ host: config.host, port: config.port });
  socket.setTimeout(timeoutMs, () => socket.destroy(new Error('timeout')));
  await new Promise<void>((resolve, reject) => {
    const event = config.secure ? 'secureConnect' : 'connect';
    socket.once(event, () => resolve());
    socket.once('error', (error) => reject(error));
  });
  const reader = new LineReader(socket);
  const greeting = await readResponse(reader);
  if (greeting.code !== 220) throw new SmtpError('PROTOCOL_ERROR', `greeting ${greeting.code}`);
  return { socket, reader };
}

async function ehlo(socket: net.Socket | tls.TLSSocket, reader: LineReader): Promise<Response> {
  writeLine(socket, 'EHLO vmr.local');
  const response = await readResponse(reader);
  if (response.code !== 250) throw new SmtpError('PROTOCOL_ERROR', `EHLO ${response.code}`);
  return response;
}

export async function sendSmtpMail(
  config: SmtpConfig | null,
  mail: SmtpMail,
  options: { timeoutMs?: number } = {},
): Promise<SmtpResult> {
  if (!config) return { ok: false, code: 'NOT_CONFIGURED' };
  const recipients = (mail.to || []).map((address) => String(address).trim()).filter(Boolean);
  if (!recipients.length || recipients.some((address) => !isEmailAddress(address))) {
    return { ok: false, code: 'REFUSED', detail: 'every recipient must be a plain email address' };
  }
  const timeoutMs = Math.max(1000, Math.min(30000, options.timeoutMs ?? 10000));
  let socket: net.Socket | tls.TLSSocket | null = null;
  let reader: LineReader | null = null;
  try {
    const opened = await connect(config, timeoutMs);
    socket = opened.socket;
    reader = opened.reader;

    let capabilities = await ehlo(socket, reader);
    const supportsStartTls = capabilities.lines.some((line) => /STARTTLS/i.test(line));
    if (!config.secure && supportsStartTls) {
      writeLine(socket, 'STARTTLS');
      const start = await readResponse(reader);
      if (start.code !== 220) throw new SmtpError('PROTOCOL_ERROR', `STARTTLS ${start.code}`);
      reader.detach();
      const secured = tls.connect({ socket, servername: config.host, rejectUnauthorized: true });
      secured.setTimeout(timeoutMs, () => secured.destroy(new Error('timeout')));
      await new Promise<void>((resolve, reject) => {
        secured.once('secureConnect', () => resolve());
        secured.once('error', (error) => reject(error));
      });
      socket = secured;
      reader = new LineReader(secured);
      capabilities = await ehlo(socket, reader);
    }

    if (config.user || config.pass) {
      const token = Buffer.from(`\0${config.user}\0${config.pass}`, 'utf8').toString('base64');
      writeLine(socket, `AUTH PLAIN ${token}`);
      const auth = await readResponse(reader);
      if (auth.code !== 235) throw new SmtpError('AUTH_FAILED', `AUTH PLAIN ${auth.code}`);
    }

    writeLine(socket, `MAIL FROM:<${headerSafe(config.from, 'from')}>`);
    const fromResponse = await readResponse(reader);
    if (fromResponse.code !== 250) throw new SmtpError('REFUSED', `MAIL FROM ${fromResponse.code}`);

    for (const recipient of recipients) {
      writeLine(socket, `RCPT TO:<${headerSafe(recipient, 'recipient')}>`);
      const rcpt = await readResponse(reader);
      if (rcpt.code !== 250 && rcpt.code !== 251) throw new SmtpError('REFUSED', `RCPT TO ${rcpt.code}`);
    }

    writeLine(socket, 'DATA');
    const data = await readResponse(reader);
    if (data.code !== 354) throw new SmtpError('REFUSED', `DATA ${data.code}`);
    const message = buildMessage(config, { ...mail, to: recipients });
    // Dot-stuffing: a line of message text beginning with "." must not look
    // like the end-of-data marker.
    socket.write(`${message.replace(/(^|\r\n)\./g, '$1..')}\r\n.\r\n`);
    const accepted = await readResponse(reader);
    if (accepted.code !== 250) throw new SmtpError('REFUSED', `message ${accepted.code}`);

    writeLine(socket, 'QUIT');
    return { ok: true, code: null };
  } catch (error: any) {
    if (error instanceof SmtpError) return { ok: false, code: error.code, detail: error.message.slice(0, 200) };
    const detail = String(error?.message || error).slice(0, 200);
    return { ok: false, code: 'CONNECT_FAILED', detail };
  } finally {
    try { reader?.detach(); } catch { /* ignore */ }
    try { socket?.destroy(); } catch { /* ignore */ }
  }
}
