import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { isEmailAddress, sendSmtpMail, smtpConfigFrom } from './smtp.js';
import { startFakeSmtp, type FakeSmtp } from '../../tests/fake-smtp.js';

let fake: FakeSmtp;

beforeAll(async () => { fake = await startFakeSmtp(); });
afterAll(async () => { await fake.close(); });

function config(overrides: Record<string, unknown> = {}) {
  return {
    host: '127.0.0.1',
    port: fake.port,
    secure: false,
    user: '',
    pass: '',
    from: 'vmr@example.test',
    ...overrides,
  };
}

describe('F-16 SMTP submission', () => {
  it('delivers a multipart message with the subject and a dot-stuffed body line', async () => {
    const result = await sendSmtpMail(config(), {
      to: ['soc@example.test'],
      subject: 'VMR scheduled report',
      text: 'line one\n.hidden line\nline three',
      html: '<p>line one</p>',
    });
    expect(result, JSON.stringify(result)).toMatchObject({ ok: true, code: null });
    expect(fake.messages.length).toBe(1);
    const message = fake.messages[0];
    expect(message.to).toEqual(['soc@example.test']);
    expect(message.from).toBe('vmr@example.test');
    expect(message.data).toContain('Subject: VMR scheduled report');
    expect(message.data).toContain('multipart/alternative');
    // Dot-stuffed on the wire; the receiver removes one dot per RFC 5321.
    expect(message.data).toContain('\r\n..hidden line');
  });

  it('classifies a refused AUTH instead of claiming delivery', async () => {
    const authFake = await startFakeSmtp({ failAuth: true });
    try {
      const result = await sendSmtpMail(config({ port: authFake.port, user: 'vmr', pass: 'wrong' }), {
        to: ['soc@example.test'], subject: 'x', text: 'x',
      });
      expect(result).toMatchObject({ ok: false, code: 'AUTH_FAILED' });
      expect(authFake.messages.length).toBe(0);
    } finally {
      await authFake.close();
    }
  });

  it('refuses an unconfigured relay, an invalid recipient and an unreachable host', async () => {
    expect(smtpConfigFrom({ host: '', from: '' })).toBeNull();
    expect(await sendSmtpMail(null, { to: ['soc@example.test'], subject: 'x', text: 'x' }))
      .toMatchObject({ ok: false, code: 'NOT_CONFIGURED' });
    expect(await sendSmtpMail(config(), { to: ['not-an-address'], subject: 'x', text: 'x' }))
      .toMatchObject({ ok: false, code: 'REFUSED' });
    expect(isEmailAddress('soc@example.test')).toBe(true);
    expect(isEmailAddress('soc@example.test\r\nBcc: evil@example.test')).toBe(false);

    const dead = await startFakeSmtp();
    const closedPort = dead.port;
    await dead.close();
    const refused = await sendSmtpMail(config({ port: closedPort }), { to: ['soc@example.test'], subject: 'x', text: 'x' });
    expect(refused.ok).toBe(false);
    expect(['CONNECT_FAILED', 'PROTOCOL_ERROR']).toContain(refused.code);
  });

  it('derives implicit TLS from the port and an explicit flag', () => {
    expect(smtpConfigFrom({ host: 'smtp.example.test', from: 'vmr@example.test' })).toMatchObject({ port: 587, secure: false });
    expect(smtpConfigFrom({ host: 'smtp.example.test', from: 'vmr@example.test', port: '465' })).toMatchObject({ secure: true });
    expect(smtpConfigFrom({ host: 'smtp.example.test', from: 'vmr@example.test', port: '2525', secure: 'true' })).toMatchObject({ secure: true });
  });
});
