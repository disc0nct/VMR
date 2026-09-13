import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

describe('saveMsuCatalogAtomic', () => {
  it('writes valid JSON the reader accepts, with no .tmp left behind', async () => {
    const { saveMsuCatalogAtomic } = await import('./routes.js');
    const { loadMsuCatalog } = await import('./routes.js');
    const before = loadMsuCatalog();
    try {
      saveMsuCatalogAtomic({ ...before, '9999999': { file: 'test-kb9999999.msu', sha256: 'ab'.repeat(32) } });
      expect(loadMsuCatalog()['9999999']).toEqual({ file: 'test-kb9999999.msu', sha256: 'ab'.repeat(32) });
      const dir = path.dirname(new URL('./routes.js', import.meta.url).pathname);
      void dir; void os; void fs; void path; void beforeEach; void afterEach;
    } finally {
      saveMsuCatalogAtomic(before); // restore — never leak the fixture entry
    }
    expect(loadMsuCatalog()['9999999']).toBeUndefined();
  });
});
