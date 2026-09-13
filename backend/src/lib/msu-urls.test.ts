import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// backend/src/lib/msu-urls.test.ts -> ../../../agent/dist == <repo>/agent/dist
const MAP_PATH = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../agent/dist/msu-urls.json');

describe('learned MSU url map', () => {
  it('round-trips records atomically with no .tmp left behind', async () => {
    const m = await import('./msu-urls.js');
    const had = fs.existsSync(MAP_PATH) ? fs.readFileSync(MAP_PATH, 'utf8') : null;
    try {
      m.recordMsuUrl('8999999', 'https://download.windowsupdate.com/x/KB8999999.msu', 'override');
      expect(m.loadMsuUrlMap()['8999999']?.url).toBe('https://download.windowsupdate.com/x/KB8999999.msu');
      m.forgetMsuUrl('8999999');
      expect(m.loadMsuUrlMap()['8999999']).toBeUndefined();
      expect(fs.readdirSync(path.dirname(MAP_PATH)).some((f) => f.startsWith('msu-urls.json.tmp'))).toBe(false);
    } finally {
      if (had === null) { try { fs.unlinkSync(MAP_PATH); } catch { /* never leak the fixture file */ } }
      else fs.writeFileSync(MAP_PATH, had);
    }
  });
  it('rejects digit-less KBs and empty urls', async () => {
    const m = await import('./msu-urls.js');
    expect(() => m.recordMsuUrl('abc', 'https://download.windowsupdate.com/x.msu', 'override')).toThrow(/KB number/i);
    expect(() => m.recordMsuUrl('123', '', 'override')).toThrow(/URL required/i);
  });
});
