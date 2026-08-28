# VMR — Vulnerability Management & Remediation Platform (On-Prem)

**Single-tenant, air-gapped capable, mTLS + RBAC + hash-chained audit. Hybrid design docs in `docs/superpowers/specs/`.**

## Quick start (on-prem docker-compose)
```bash
docker compose up --build
# backend http://localhost:3001/health
# frontend http://localhost:3000
# minio http://localhost:9001 (vmr / vmrminio123)
# nats http://localhost:8222
```

Default logins (seed):
- admin@vmr.local / Admin123! (SuperAdmin)
- analyst@vmr.local / Analyst123! (Analyst)
- operator@vmr.local / Operator123! (Operator)

## API (on-prem)
- POST /api/v1/auth/login
- POST /api/v1/enroll-token (generate OTK) → POST /api/v1/enroll {otk, csr}
- POST /api/v1/agents/:id/heartbeat → commands[]
- POST /api/v1/agents/:id/inventory
- GET /api/v1/findings?kev=true&risk_min=90
- POST /api/v1/remediations {deviceId, action, params} → approve → schedule → result → verify
- POST /api/v1/intel/import (multipart bundle) — offline CVE bundle

## Agent
See `agent/README.md`. Collector: `python3 agent/collector/collect.py` . Supervisor: `go run ./agent/supervisor --config config.json`

## Docs
- Spec: `docs/superpowers/specs/2026-08-28-vmr-platform-design.md`
- Plan: `docs/superpowers/plans/` (next)
