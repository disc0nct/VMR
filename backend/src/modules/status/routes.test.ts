import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import express from 'express';
import request from 'supertest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { app } from '../../main.js';
import { metricsRouter, statusRouter } from './routes.js';
import { testBearer } from '../../../tests/jwt-test-helper.js';

const WRITE_ROLES = ['SuperAdmin', 'TenantAdmin', 'Analyst', 'Operator'] as const;
let previousToken: string | undefined;
let previousQueue: string | undefined;
let queueDir = '';

const bare = express();
bare.use('/metrics', metricsRouter);
bare.use('/api/v1/status', statusRouter);

beforeEach(() => {
  previousToken = process.env.METRICS_TOKEN;
  previousQueue = process.env.VMR_INGEST_QUEUE_DIR;
  queueDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vmr-status-routes-'));
  process.env.VMR_INGEST_QUEUE_DIR = queueDir;
  delete process.env.METRICS_TOKEN;
});

afterEach(() => {
  fs.rmSync(queueDir, { recursive: true, force: true });
  if (previousToken === undefined) delete process.env.METRICS_TOKEN;
  else process.env.METRICS_TOKEN = previousToken;
  if (previousQueue === undefined) delete process.env.VMR_INGEST_QUEUE_DIR;
  else process.env.VMR_INGEST_QUEUE_DIR = previousQueue;
});

describe('GET /metrics', () => {
  it('fails closed with 503 when METRICS_TOKEN is unset, even if a query token is supplied', async () => {
    for (const server of [bare, app]) {
      const response = await request(server).get('/metrics?token=query-secret');
      expect(response.status).toBe(503);
      expect(response.body).toEqual({ error: 'Metrics are disabled', code: 'METRICS_DISABLED' });
      expect(JSON.stringify(response.body)).not.toContain('query-secret');
    }
  });

  it('requires a constant-time bearer match and never accepts a query-string token', async () => {
    process.env.METRICS_TOKEN = 'correct-metrics-token';
    const missing = await request(bare).get('/metrics');
    const wrong = await request(bare).get('/metrics').set('Authorization', 'Bearer wrong-metrics-token');
    const queryOnly = await request(bare).get('/metrics?token=correct-metrics-token');
    expect(missing.status).toBe(401);
    expect(wrong.status).toBe(401);
    expect(queryOnly.status).toBe(401);
    expect(missing.body.code).toBe('METRICS_UNAUTHORIZED');
    expect(wrong.body.code).toBe('METRICS_UNAUTHORIZED');
    expect(queryOnly.body.code).toBe('METRICS_UNAUTHORIZED');

    const ok = await request(bare).get('/metrics').set('Authorization', 'Bearer correct-metrics-token');
    expect(ok.status).toBe(200);
    expect(ok.headers['content-type']).toContain('text/plain');
    expect(ok.headers['content-type']).toContain('version=0.0.4');
    expect(ok.text).toContain('vmr_process_uptime_seconds');
    expect(ok.text).toContain('vmr_worker_runs_total');
    expect(ok.text).not.toContain('correct-metrics-token');
  });
});

describe('GET /api/v1/status', () => {
  it('requires authentication and admits exactly the write roles on the router itself', async () => {
    const anonymous = await request(bare).get('/api/v1/status');
    expect(anonymous.status).toBe(401);
    expect(anonymous.body.code).toBe('AUTH_REQUIRED');

    for (const role of WRITE_ROLES) {
      const response = await request(bare).get('/api/v1/status').set('Authorization', testBearer(role));
      expect(response.status, `${role}: ${JSON.stringify(response.body)}`).toBe(200);
      expect(response.body).toMatchObject({
        database: { status: 'up' },
        metrics: { enabled: false },
        workers: expect.any(Array),
        queues: expect.any(Object),
      });
    }
    for (const role of ['Auditor', 'Viewer']) {
      const response = await request(bare).get('/api/v1/status').set('Authorization', testBearer(role));
      expect(response.status).toBe(403);
      expect(response.body.code).toBe('FORBIDDEN');
    }
  }, 30_000);

  it('is mounted behind the same role gate in main.ts', async () => {
    const allowed = await request(app).get('/api/v1/status').set('Authorization', testBearer('SuperAdmin'));
    expect(allowed.status).toBe(200);
    const denied = await request(app).get('/api/v1/status').set('Authorization', testBearer('Viewer'));
    expect(denied.status).toBe(403);
  }, 30_000);
});
