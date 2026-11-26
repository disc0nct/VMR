import { afterEach, describe, expect, it } from 'vitest';
import { lockUserRow } from './user-row-lock.js';

const originalDatabaseUrl = process.env.DATABASE_URL;
afterEach(() => {
  if (originalDatabaseUrl === undefined) delete process.env.DATABASE_URL;
  else process.env.DATABASE_URL = originalDatabaseUrl;
});

describe('user row lock', () => {
  it('locks the exact user row on PostgreSQL', async () => {
    process.env.DATABASE_URL = 'postgresql://vmr:vmr@localhost/vmr';
    const calls: Array<{ strings: string[]; values: unknown[] }> = [];
    const tx = {
      $queryRaw: async (strings: TemplateStringsArray, ...values: unknown[]) => {
        calls.push({ strings: [...strings], values });
        return [{ id: 'user-1' }];
      },
    };
    await lockUserRow(tx, 'user-1');
    expect(calls).toHaveLength(1);
    expect(calls[0].strings.join('?')).toBe('SELECT "id" FROM "User" WHERE "id" = ? FOR UPDATE');
    expect(calls[0].values).toEqual(['user-1']);
  });

  it('does not emit PostgreSQL SQL on SQLite', async () => {
    process.env.DATABASE_URL = 'file:./test.db';
    let calls = 0;
    await lockUserRow({ $queryRaw: async () => { calls += 1; } }, 'user-1');
    expect(calls).toBe(0);
  });
});
