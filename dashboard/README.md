# EOSA Dashboard

See [Dashboard v0.1 architecture and runbook](../docs/architecture/dashboard-v1.md).

Quick start from the repository root:

```bash
pip install -r dashboard/requirements.txt
uvicorn dashboard.app:app --reload
```

Open http://127.0.0.1:8000. Import a run's `vulnerability-findings.json` from the NiFi assessment artifact. Dashboard state is stored in `./data/eosa.sqlite3` by default.
