import { describe, expect, it } from 'vitest';
import { deriveAssetExposure } from './asset-exposure.js';

const NOW = new Date('2026-11-29T12:00:00.000Z');
const FRESH = new Date('2026-11-29T11:00:00.000Z');
const listeners = (...ports: number[]) => ports.map((port) => ({ port, protocol: 'tcp', state: 'LISTEN', local: `0.0.0.0:${port}` }));
const observed = (ports: unknown[] = [], services: unknown[] = [], portsAt: Date | string | null = FRESH) => ({
  internetFacing: null,
  portsJson: JSON.stringify(ports),
  servicesJson: JSON.stringify(services),
  portsAt,
});

describe('deriveAssetExposure', () => {
  it('lets the operator internet-facing decision win and still reports fresh observed counts', () => {
    expect(deriveAssetExposure({
      ...observed(listeners(22, 443), [{ name: 'sshd', status: 'RUNNING' }]),
      internetFacing: true,
    }, NOW)).toEqual({
      exposure: 8,
      internetFacing: true,
      source: 'operator',
      listeningPorts: 2,
      runningServices: 1,
    });
  });

  it('treats malformed and non-array snapshots as empty instead of throwing', () => {
    expect(deriveAssetExposure({ portsJson: '{broken', servicesJson: '{"name":"not-an-array"}', portsAt: FRESH }, NOW)).toEqual({
      exposure: 2,
      internetFacing: false,
      source: 'observed',
      listeningPorts: 0,
      runningServices: 0,
    });
    expect(deriveAssetExposure({ portsJson: [null, 7, 'bad'], servicesJson: [null, false], portsAt: FRESH }, NOW)).toEqual({
      exposure: 2,
      internetFacing: false,
      source: 'observed',
      listeningPorts: 0,
      runningServices: 0,
    });
  });

  it.each([
    ['missing', null],
    ['stale', new Date('2026-11-21T12:00:00.000Z')],
    ['future', new Date('2026-11-30T12:00:00.000Z')],
    ['malformed', 'not-a-date'],
  ])('gives no observed uplift for a %s ports timestamp', (_name, portsAt) => {
    expect(deriveAssetExposure(observed(listeners(443), [], portsAt), NOW)).toEqual({
      exposure: 2,
      internetFacing: false,
      source: 'observed',
      listeningPorts: 0,
      runningServices: 0,
    });
  });

  it('counts only fresh TCP listeners in LISTEN/listening or absent state', () => {
    expect(deriveAssetExposure(observed([
      { port: 8080, local: '0.0.0.0:8080' },
      { port: 8081, protocol: 'TCP', state: 'listening', local: '[::]:8081' },
      { port: 8082, protocol: 'tcp', state: 'ESTABLISHED', local: '10.0.0.5:8082' },
      { port: 8083, protocol: 'tcp', state: 'TIME_WAIT', local: '10.0.0.5:8083' },
      { port: 53, protocol: 'udp', state: 'UNCONN', local: '0.0.0.0:53' },
      { port: 5353, protocol: 'UDP', state: 'LISTEN', local: '0.0.0.0:5353' },
    ]), NOW)).toEqual({
      exposure: 3,
      internetFacing: false,
      source: 'observed',
      listeningPorts: 2,
      runningServices: 0,
    });
  });

  it('ignores loopback-only and unknown-bind listeners for exposure', () => {
    expect(deriveAssetExposure(observed([
      { port: 80, protocol: 'tcp', state: 'LISTEN', local: '127.0.0.1:80' },
      { port: 443, protocol: 'tcp', state: 'LISTEN', local: '[::1]:443' },
      { port: 22, protocol: 'tcp', state: 'LISTEN' },
    ]), NOW)).toEqual({
      exposure: 2,
      internetFacing: false,
      source: 'observed',
      listeningPorts: 0,
      runningServices: 0,
    });
  });

  it.each([
    { name: 'no listeners', ports: [], services: [], exposure: 2, listeningPorts: 0, runningServices: 0 },
    { name: 'running service is reported but not scored', ports: [], services: [{ name: 'cron', status: 'running' }], exposure: 2, listeningPorts: 0, runningServices: 1 },
    { name: 'one listener', ports: listeners(8080), services: [], exposure: 3, listeningPorts: 1, runningServices: 0 },
    { name: 'two listeners', ports: listeners(8080, 8081), services: [], exposure: 3, listeningPorts: 2, runningServices: 0 },
    { name: 'three listeners', ports: listeners(8080, 8081, 8082), services: [], exposure: 4, listeningPorts: 3, runningServices: 0 },
    { name: 'five listeners', ports: listeners(8080, 8081, 8082, 8083, 8084), services: [], exposure: 4, listeningPorts: 5, runningServices: 0 },
    { name: 'six listeners', ports: listeners(8080, 8081, 8082, 8083, 8084, 8085), services: [], exposure: 5, listeningPorts: 6, runningServices: 0 },
    { name: 'six listeners plus a service', ports: listeners(8080, 8081, 8082, 8083, 8084, 8085), services: [{ name: 'cron', status: 'running' }], exposure: 5, listeningPorts: 6, runningServices: 1 },
    { name: 'common port bonus', ports: listeners(443), services: [], exposure: 4, listeningPorts: 1, runningServices: 0 },
    { name: 'six listeners plus common ports capped', ports: listeners(80, 443, 22, 3389, 8080, 8081), services: [], exposure: 6, listeningPorts: 6, runningServices: 0 },
  ])('$name', ({ ports, services, exposure, listeningPorts, runningServices }) => {
    expect(deriveAssetExposure(observed(ports, services), NOW)).toEqual({
      exposure,
      internetFacing: false,
      source: 'observed',
      listeningPorts,
      runningServices,
    });
  });

  it('does not count stopped services or invalid port numbers as attack-surface evidence', () => {
    expect(deriveAssetExposure(observed([
      { port: 'not-a-port', state: 'LISTEN', local: '0.0.0.0:1' },
      { port: 0, state: 'LISTEN', local: '0.0.0.0:0' },
      { port: 65536, state: 'LISTEN', local: '0.0.0.0:65536' },
    ], [{ name: 'svc', status: 'stopped' }, { name: 'paused', state: 'PAUSED' }]), NOW)).toEqual({
      exposure: 2,
      internetFacing: false,
      source: 'observed',
      listeningPorts: 0,
      runningServices: 0,
    });
  });
});
