/**
 * A deliberately tiny SMTP sink for tests: plain TCP, EHLO, optional
 * AUTH PLAIN failure, MAIL/RCPT/DATA. No TLS, because the client's STARTTLS and
 * implicit-TLS paths are covered by unit assertions on config derivation; this
 * server exists to prove the message bytes and the delivery classification.
 */
import net from 'node:net';

export interface FakeSmtpMessage {
  from: string;
  to: string[];
  data: string;
}

export interface FakeSmtp {
  port: number;
  messages: FakeSmtpMessage[];
  close: () => Promise<void>;
}

export async function startFakeSmtp(options: { failAuth?: boolean } = {}): Promise<FakeSmtp> {
  const messages: FakeSmtpMessage[] = [];
  const server = net.createServer((socket) => {
    let buffer = '';
    let inData = false;
    let data = '';
    let from = '';
    let to: string[] = [];
    socket.write('220 fake-smtp ESMTP\r\n');
    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      if (inData) {
        const end = buffer.indexOf('\r\n.\r\n');
        if (end < 0) return;
        data += buffer.slice(0, end);
        buffer = buffer.slice(end + 5);
        inData = false;
        messages.push({ from, to, data });
        socket.write('250 accepted\r\n');
        return;
      }
      let index = buffer.indexOf('\r\n');
      while (index >= 0) {
        const line = buffer.slice(0, index);
        buffer = buffer.slice(index + 2);
        const upper = line.toUpperCase();
        if (upper.startsWith('EHLO')) {
          socket.write('250-fake-smtp\r\n250 AUTH PLAIN\r\n');
        } else if (upper.startsWith('AUTH PLAIN')) {
          socket.write(options.failAuth ? '535 authentication failed\r\n' : '235 accepted\r\n');
        } else if (upper.startsWith('MAIL FROM:')) {
          from = line.slice('MAIL FROM:'.length).replace(/[<>]/g, '').trim();
          socket.write('250 sender ok\r\n');
        } else if (upper.startsWith('RCPT TO:')) {
          to.push(line.slice('RCPT TO:'.length).replace(/[<>]/g, '').trim());
          socket.write('250 recipient ok\r\n');
        } else if (upper === 'DATA') {
          inData = true;
          data = '';
          socket.write('354 end with <CRLF>.<CRLF>\r\n');
        } else if (upper === 'QUIT') {
          socket.write('221 bye\r\n');
          socket.end();
        } else if (upper === 'RSET') {
          from = '';
          to = [];
          socket.write('250 reset\r\n');
        } else {
          socket.write('250 ok\r\n');
        }
        index = buffer.indexOf('\r\n');
      }
    });
    socket.on('error', () => { /* client aborts are expected in failure tests */ });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const port = (server.address() as net.AddressInfo).port;
  return {
    port,
    messages,
    close: () => new Promise<void>((resolve) => { server.close(() => resolve()); }),
  };
}
