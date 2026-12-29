# EOSA Dashboard

See [Dashboard v0.1 architecture and runbook](../docs/architecture/dashboard-v1.md).

Quick start from the repository root:

```bash
pip install -r dashboard/requirements.txt
uvicorn dashboard.app:app --reload
```

Open http://127.0.0.1:8000. Import a run's `vulnerability-findings.json` from the NiFi assessment artifact. Dashboard state is stored in `./data/eosa.sqlite3` by default.


## Current platform role — 2026-12-29

The dashboard is the reviewer and control surface for assessment, dependency graph, remediation intelligence and compatibility evidence. It does not execute application builds. The active API/dashboard is deployed on K3s and uses PostgreSQL in `eosa-postgres`; compatibility validation is dispatched to central GitHub Actions. See [`../docs/architecture/eosa-architecture.md`](../docs/architecture/eosa-architecture.md) for current architecture and [`../docs/STATUS.md`](../docs/STATUS.md) for implementation status. The local SQLite quick start remains for development only.