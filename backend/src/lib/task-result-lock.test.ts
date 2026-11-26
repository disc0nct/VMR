import { describe, expect, it } from 'vitest';
import { withTaskResultLock } from './task-result-lock.js';

const uid = () => Math.random().toString(36).slice(2);

describe('task result lock', () => {
  it('serializes one task without blocking a different task', async () => {
    const taskId = 'task-' + uid();
    let release!: () => void;
    let started!: () => void;
    const gate = new Promise<void>((resolve) => { release = resolve; });
    const entered = new Promise<void>((resolve) => { started = resolve; });
    const order: string[] = [];

    const first = withTaskResultLock(taskId, async () => {
      order.push('first-start');
      started();
      await gate;
      order.push('first-end');
    });
    await entered;
    const second = withTaskResultLock(taskId, async () => { order.push('second'); });
    const other = withTaskResultLock('other-' + uid(), async () => { order.push('other'); });
    await other;
    expect(order).toEqual(['first-start', 'other']);
    release();
    await Promise.all([first, second]);
    expect(order).toEqual(['first-start', 'other', 'first-end', 'second']);
  });

  it('releases the lock after a rejection', async () => {
    const taskId = 'task-' + uid();
    await expect(withTaskResultLock(taskId, async () => { throw new Error('boom'); })).rejects.toThrow('boom');
    await expect(withTaskResultLock(taskId, async () => 'ok')).resolves.toBe('ok');
  });
});
