/**
 * A development installer must not bake the CONSOLE's loopback address.
 *
 * THE DEFECT. `resolveServerUrl()` returned a configured origin before it ever
 * looked at the request, and `run-windows.ps1` pins
 * `VMR_PUBLIC_URL=http://localhost:3001` when the operator has not set one (so
 * installer origin pinning is deterministic). Every downloaded `install.sh`
 * therefore carried `"serverUrl":"http://localhost:3001"`, and an agent
 * installed on a DIFFERENT host pointed at itself and could never enroll -
 * while the console had been reached at a perfectly good LAN address.
 *
 * WHAT IS ASSERTED. In development, a loopback configured origin loses to the
 * non-loopback Host the request actually arrived on.
 *
 * THE POSITIVE CONTROLS: a NON-loopback configured origin still wins (the
 * operator's choice is not overridden), and an explicit `?serverUrl=` still
 * wins over everything (the documented dev escape hatch).
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { resolveServerUrl } from './net.js';

const SAVED = { publicUrl: process.env.VMR_PUBLIC_URL, serverUrl: process.env.SERVER_URL };

function req(host: string, query: any = {}) {
  return { protocol: 'http', get: (h: string) => (h.toLowerCase() === 'host' ? host : undefined), query };
}

beforeEach(() => {
  delete process.env.VMR_PUBLIC_URL;
  delete process.env.SERVER_URL;
});

afterEach(() => {
  if (SAVED.publicUrl === undefined) delete process.env.VMR_PUBLIC_URL;
  else process.env.VMR_PUBLIC_URL = SAVED.publicUrl;
  if (SAVED.serverUrl === undefined) delete process.env.SERVER_URL;
  else process.env.SERVER_URL = SAVED.serverUrl;
});

describe('resolveServerUrl in development', () => {
  it('does not bake a loopback configured origin when the console was reached on a LAN address', () => {
    process.env.VMR_PUBLIC_URL = 'http://localhost:3001';
    expect(resolveServerUrl(req('192.168.1.50:3001'), 3001)).toBe('http://192.168.1.50:3001');
  }, 15_000);

  it('POSITIVE CONTROL: a non-loopback configured origin still wins over the Host', () => {
    process.env.VMR_PUBLIC_URL = 'http://vmr.example.internal:3001';
    expect(resolveServerUrl(req('192.168.1.50:3001'), 3001)).toBe('http://vmr.example.internal:3001');
  }, 15_000);

  it('POSITIVE CONTROL: an explicit ?serverUrl= still wins', () => {
    process.env.VMR_PUBLIC_URL = 'http://localhost:3001';
    expect(resolveServerUrl(req('192.168.1.50:3001', { serverUrl: 'http://10.9.9.9:3001' }), 3001)).toBe('http://10.9.9.9:3001');
  }, 15_000);
});
