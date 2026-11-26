/**
 * The access log must not contain replayable credentials.
 *
 * THE DEFECT. `pinoHttp({ logger })` uses pino-http's default `req` serializer,
 * which includes every request header. The F-14 suite's own output showed
 * `"authorization":"Bearer eyJ..."` on every API call. A log reader could
 * replay a live session, and the new integration-credential routes inherited
 * the same leak.
 *
 * WHAT IS ASSERTED. A real pino-http middleware runs against a real request
 * carrying a Bearer token and a session cookie; the captured pino output must
 * contain the redaction marker and neither secret. Removing `redact` makes both
 * secrets appear, so the test fails with the fix absent.
 */
import { describe, expect, it } from 'vitest';
import express from 'express';
import pino from 'pino';
import * as pinoHttpMod from 'pino-http';
import request from 'supertest';
import { Writable } from 'node:stream';
import { httpLoggerOptions } from './http-logging.js';

const pinoHttp: any = (pinoHttpMod as any).default ?? pinoHttpMod;

describe('HTTP access-log redaction', () => {
  it('redacts the Authorization header and session cookie', async () => {
    const lines: string[] = [];
    const sink = new Writable({
      write(chunk, _encoding, callback) {
        lines.push(String(chunk));
        callback();
      },
    });
    const logger = pino({ level: 'info' }, sink);
    const app = express();
    app.use(pinoHttp(httpLoggerOptions(logger)));
    app.get('/probe', (_req, res) => res.json({ ok: true }));

    await request(app)
      .get('/probe')
      .set('Authorization', 'Bearer replayable-token-value')
      .set('Cookie', 'vmr_token=replayable-cookie-value')
      .expect(200);

    const output = lines.join('\n');
    expect(output).toContain('[redacted]');
    expect(output).not.toContain('replayable-token-value');
    expect(output).not.toContain('replayable-cookie-value');
  });
});
