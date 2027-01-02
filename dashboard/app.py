"""EOSA private dashboard: OIDC login, PostgreSQL persistence, and finding workflows."""
from __future__ import annotations
import json, os, hashlib, hmac, time, zlib, tempfile, uuid, secrets, ssl, urllib.request, urllib.error
from contextlib import contextmanager
from pathlib import Path
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse
from authlib.integrations.starlette_client import OAuth
from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile, Depends
from fastapi.responses import FileResponse, PlainTextResponse, RedirectResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, text
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from scripts.finding_register import new_register, ingest_observations, stable_finding_id, record_decision, record_remediation, render_report, DISPOSITIONS, REMEDIATION_STATES
from dashboard.inventory_read_model import inventory_page, advisory_page
from scripts.remediation.compatibility import evaluate_compatibility, attach_remediation_patch
from scripts.osv_severity import severity_from_advisory
from scripts.remediation.github_actions import dispatch_compatibility_workflow
from dashboard.release_management import build_release_router, _validated_patch_eligibility

STATIC_DIR=Path(__file__).parent/"static"
DATABASE_URL=os.environ.get("DATABASE_URL","")
# K3s deployments can provide PostgreSQL fields from Kubernetes Secret keys
# without assembling a credential-bearing URL in a manifest.
if not DATABASE_URL and os.environ.get("DB_HOST") and os.environ.get("DB_NAME") and os.environ.get("DB_USER"):
    from sqlalchemy.engine import URL
    DATABASE_URL = URL.create(
        "postgresql+psycopg",
        username=os.environ["DB_USER"],
        password=os.environ.get("DB_PASSWORD", ""),
        host=os.environ["DB_HOST"],
        port=int(os.environ.get("DB_PORT", "5432")),
        database=os.environ["DB_NAME"],
    ).render_as_string(hide_password=False)
AUTH_DISABLED=os.environ.get("AUTH_DISABLED","false").lower()=="true"
SESSION_SECRET=os.environ.get("SESSION_SECRET","")
OIDC_CLIENT_ID=os.environ.get("OIDC_CLIENT_ID","")
OIDC_CLIENT_SECRET=os.environ.get("OIDC_CLIENT_SECRET","")
OIDC_REDIRECT_URI=os.environ.get("OIDC_REDIRECT_URI","")
EOSA_INGEST_TOKEN=os.environ.get("EOSA_INGEST_TOKEN","")
EOSA_WORKFLOW_CALLBACK_TOKEN=os.environ.get("EOSA_WORKFLOW_CALLBACK_TOKEN","")
ALLOWED_EMAILS={x.strip().lower() for x in os.environ.get("ALLOWED_EMAILS","").split(",") if x.strip()}
if not AUTH_DISABLED and not all((SESSION_SECRET,OIDC_CLIENT_ID,OIDC_CLIENT_SECRET,OIDC_REDIRECT_URI,ALLOWED_EMAILS)):
    raise RuntimeError("Private deployment requires SESSION_SECRET, Google OIDC credentials, OIDC_REDIRECT_URI and ALLOWED_EMAILS. Set AUTH_DISABLED=true only for localhost development.")
if DATABASE_URL.startswith("postgres://"): DATABASE_URL=DATABASE_URL.replace("postgres://","postgresql+psycopg://",1)
elif DATABASE_URL.startswith("postgresql://"): DATABASE_URL=DATABASE_URL.replace("postgresql://","postgresql+psycopg://",1)
if DATABASE_URL:
    engine=create_engine(DATABASE_URL,pool_pre_ping=True,pool_recycle=300,pool_size=3,max_overflow=2)
else:
    data_dir=Path(os.environ.get("EOSA_DATA_DIR","./data")); data_dir.mkdir(parents=True,exist_ok=True)
    engine=create_engine(f"sqlite:///{(data_dir/'eosa.sqlite3').resolve()}",connect_args={"check_same_thread":False},pool_pre_ping=True)
IS_POSTGRES=engine.dialect.name=="postgresql"
app=FastAPI(title="EOSA Dashboard",version="0.2.0")


@app.middleware("http")
async def add_server_timing(request: Request, call_next):
    started = time.perf_counter()
    response = await call_next(request)
    elapsed_ms = (time.perf_counter() - started) * 1000
    response.headers["Server-Timing"] = f"app;dur={elapsed_ms:.1f}"
    response.headers["X-Process-Time-Ms"] = f"{elapsed_ms:.1f}"
    return response
app.add_middleware(SessionMiddleware,secret_key=SESSION_SECRET or "local-development-only-change-me",same_site="lax",https_only=not AUTH_DISABLED,max_age=8*60*60)
app.mount("/static",StaticFiles(directory=STATIC_DIR),name="static")
oauth=OAuth()
if OIDC_CLIENT_ID and OIDC_CLIENT_SECRET:
    oauth.register(name="google",server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",client_id=OIDC_CLIENT_ID,client_secret=OIDC_CLIENT_SECRET,client_kwargs={"scope":"openid email profile"})
class SameOriginWrites(BaseHTTPMiddleware):
    async def dispatch(self,request,call_next):
        machine_ingest_paths = {
            "/api/assessments/ingest/github",
            "/api/assessments/ingest/github/chunk",
            "/api/assessments/ingest/github/finalize",
            "/api/assessments/ingest/evidence/github",
            "/api/graphs/ingest/github",
            "/api/graphs/ingest/github/chunk",
            "/api/graphs/ingest/github/finalize",
            "/api/graphs/normalized/ingest/chunk",
            "/api/graphs/normalized/ingest/finalize",
            "/api/graphs/normalized/ingest/backfill",
        }
        if request.method in {"POST","PUT","PATCH","DELETE"} and not AUTH_DISABLED and request.url.path not in machine_ingest_paths and not (request.url.path.startswith("/api/internal/compatibility/") or request.url.path.startswith("/api/internal/dependency-path/")):
            origin=request.headers.get("origin"); host=request.headers.get("host","").split(":")[0].lower()
            origin_host=urlparse(origin).hostname.lower() if origin else ""
            if not origin_host or origin_host!=host: return PlainTextResponse("Cross-origin request rejected",status_code=403)
        return await call_next(request)
app.add_middleware(SameOriginWrites)

@contextmanager
def database():
    with engine.begin() as conn: yield conn

def read_state(conn,lock=False):
    suffix=" FOR UPDATE" if lock and IS_POSTGRES else ""
    row=conn.execute(text("SELECT document FROM register_state WHERE id=1"+suffix)).fetchone()
    if row is None: raise RuntimeError("EOSA register row is missing")
    return json.loads(row[0])

def write_state(conn,state,sync_findings=True):
    document = json.dumps(state, separators=(",", ":"))
    conn.execute(text("UPDATE register_state SET document=:document,updated_at=CURRENT_TIMESTAMP WHERE id=1"),
                 {"document": document})
    if IS_POSTGRES:
        conn.execute(text("""
            INSERT INTO register_metadata(id, product, updated_at, assessment_history)
            VALUES (1, :product, :updated_at, CAST(:history AS jsonb))
            ON CONFLICT (id) DO UPDATE SET product=EXCLUDED.product,
                updated_at=EXCLUDED.updated_at, assessment_history=EXCLUDED.assessment_history
        """), {"product": state.get("product", "unknown"),
               "updated_at": state.get("updated_at"),
               "history": json.dumps(state.get("assessment_history", []))})
        if sync_findings:
            # Synchronise current finding projections without deleting rows.  A
            # DELETE/INSERT refresh cascades into release_remediations because
            # that table references finding_records with ON DELETE CASCADE.
            # Findings are historical identities, so refresh them in place.
            conn.execute(text("""
                INSERT INTO finding_records
                    (finding_id, document, severity, disposition, remediation_status,
                     impact_status, latest_observation_status, package_name, advisory_id, package_version)
                SELECT item.key, item.value,
                       upper(COALESCE(item.value->'observation_history' -> -1 ->>'severity', '')),
                       COALESCE(item.value->>'disposition', ''),
                       COALESCE(item.value->>'remediation_status', ''),
                       COALESCE(item.value->'latest_module_impact'->>'status', ''),
                       COALESCE(item.value->>'latest_observation_status', ''),
                       COALESCE(item.value->>'package_name', ''),
                       COALESCE(item.value->>'advisory_id', ''),
                       COALESCE(item.value->>'package_version', '')
                FROM register_state state
                CROSS JOIN LATERAL jsonb_each(CAST(state.document AS jsonb)->'findings') AS item
                WHERE state.id=1
                ON CONFLICT (finding_id) DO UPDATE SET
                    document=EXCLUDED.document,
                    severity=EXCLUDED.severity,
                    disposition=EXCLUDED.disposition,
                    remediation_status=EXCLUDED.remediation_status,
                    impact_status=EXCLUDED.impact_status,
                    latest_observation_status=EXCLUDED.latest_observation_status,
                    package_name=EXCLUDED.package_name,
                    advisory_id=EXCLUDED.advisory_id,
                    package_version=EXCLUDED.package_version
            """))

def sync_finding_record(conn, item):
    if not IS_POSTGRES:
        return
    observation = _latest_observation(item)
    impact = item.get("latest_module_impact") or {}
    conn.execute(text("""
        INSERT INTO finding_records
            (finding_id, document, severity, disposition, remediation_status,
             impact_status, latest_observation_status, package_name, advisory_id, package_version)
        VALUES (:id, CAST(:document AS jsonb), :severity, :disposition, :remediation,
                :impact, :observation_status, :package, :advisory, :version)
        ON CONFLICT (finding_id) DO UPDATE SET
            document=EXCLUDED.document, severity=EXCLUDED.severity,
            disposition=EXCLUDED.disposition, remediation_status=EXCLUDED.remediation_status,
            impact_status=EXCLUDED.impact_status,
            latest_observation_status=EXCLUDED.latest_observation_status,
            package_name=EXCLUDED.package_name, advisory_id=EXCLUDED.advisory_id,
            package_version=EXCLUDED.package_version
    """), {
        "id": item["finding_id"], "document": json.dumps(item, separators=(",", ":")),
        "severity": str(observation.get("severity") or "").upper(),
        "disposition": item.get("disposition") or "",
        "remediation": item.get("remediation_status") or "",
        "impact": impact.get("status") or "",
        "observation_status": item.get("latest_observation_status") or "",
        "package": item.get("package_name") or "",
        "advisory": item.get("advisory_id") or "",
        "version": item.get("package_version") or "",
    })


with database() as conn:
    conn.execute(text("CREATE TABLE IF NOT EXISTS register_state(id INTEGER PRIMARY KEY,document TEXT NOT NULL,updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)"))
    if conn.execute(text("SELECT 1 FROM register_state WHERE id=1")).fetchone() is None:
        conn.execute(text("INSERT INTO register_state(id,document) VALUES(1,:document)"),{"document":json.dumps(new_register("Apache NiFi"))})
    conn.execute(text("""CREATE TABLE IF NOT EXISTS graph_snapshots (assessment_id VARCHAR(120) PRIMARY KEY, source_commit VARCHAR(64) NOT NULL, product VARCHAR(200) NOT NULL, schema_version VARCHAR(100) NOT NULL, graph_document TEXT NOT NULL, node_count INTEGER NOT NULL, edge_count INTEGER NOT NULL, module_count INTEGER NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)"""))
    conn.execute(text("""CREATE TABLE IF NOT EXISTS normalized_graph_snapshots (assessment_id VARCHAR(120) NOT NULL, ecosystem VARCHAR(40) NOT NULL, source_commit VARCHAR(64) NOT NULL, product VARCHAR(200) NOT NULL, graph_document TEXT NOT NULL, module_count INTEGER NOT NULL, node_count INTEGER NOT NULL, edge_count INTEGER NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (assessment_id, ecosystem))"""))
    conn.execute(text("""CREATE TABLE IF NOT EXISTS normalized_graph_upload_chunks (assessment_id VARCHAR(120) NOT NULL, ecosystem VARCHAR(40) NOT NULL, chunk_index INTEGER NOT NULL, total_chunks INTEGER NOT NULL, metadata TEXT NOT NULL, payload TEXT NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (assessment_id, ecosystem, chunk_index))"""))
    conn.execute(text("""CREATE TABLE IF NOT EXISTS assessment_evidence (
        assessment_id VARCHAR(120) PRIMARY KEY, source_commit VARCHAR(64) NOT NULL,
        product VARCHAR(200) NOT NULL, evidence_document TEXT NOT NULL,
        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    )"""))
    conn.execute(text("""CREATE TABLE IF NOT EXISTS assessment_inventory (
        assessment_id VARCHAR(120) PRIMARY KEY, source_commit VARCHAR(64) NOT NULL,
        product VARCHAR(200) NOT NULL, inventory_document TEXT NOT NULL,
        vulnerability_document TEXT NOT NULL,
        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    )"""))
    conn.execute(text("""CREATE TABLE IF NOT EXISTS assessment_upload_chunks (
        assessment_id VARCHAR(120) NOT NULL, chunk_index INTEGER NOT NULL,
        total_chunks INTEGER NOT NULL, source_commit VARCHAR(64) NOT NULL,
        product VARCHAR(200) NOT NULL, metadata TEXT NOT NULL, records TEXT NOT NULL,
        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (assessment_id, chunk_index)
    )"""))
    conn.execute(text("""CREATE TABLE IF NOT EXISTS graph_upload_chunks (assessment_id VARCHAR(120) NOT NULL, chunk_index INTEGER NOT NULL, total_chunks INTEGER NOT NULL, metadata TEXT NOT NULL, modules TEXT NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (assessment_id, chunk_index))"""))
    conn.execute(text("""CREATE TABLE IF NOT EXISTS graph_module_snapshots (
        assessment_id VARCHAR(120) NOT NULL, module_selector VARCHAR(500) NOT NULL,
        module_order INTEGER NOT NULL, module JSONB NOT NULL,
        node_count INTEGER NOT NULL, edge_count INTEGER NOT NULL,
        PRIMARY KEY (assessment_id, module_selector)
    )"""))
    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_graph_module_order ON graph_module_snapshots(assessment_id, module_order)"))
    if IS_POSTGRES:
        conn.execute(text("""CREATE TABLE IF NOT EXISTS dependency_path_read_model (
            assessment_id VARCHAR(120) NOT NULL, package_id TEXT NOT NULL,
            source_commit VARCHAR(64) NOT NULL, graph_generation TEXT NOT NULL,
            payload JSONB NOT NULL, built_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (assessment_id, package_id)
        )"""))
    if IS_POSTGRES:
        conn.execute(text("""CREATE TABLE IF NOT EXISTS dependency_path_builds (
            assessment_id VARCHAR(120) PRIMARY KEY, source_commit VARCHAR(64) NOT NULL,
            graph_generation TEXT NOT NULL, status VARCHAR(24) NOT NULL,
            job_name VARCHAR(63) NOT NULL, progress JSONB NOT NULL DEFAULT '{}'::jsonb,
            result JSONB, error TEXT, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
        )"""))

    conn.execute(text("""CREATE TABLE IF NOT EXISTS register_metadata (
        id INTEGER PRIMARY KEY, product VARCHAR(200) NOT NULL,
        updated_at VARCHAR(80), assessment_history JSONB NOT NULL
    )"""))
    conn.execute(text("""CREATE TABLE IF NOT EXISTS finding_records (
        finding_id VARCHAR(128) PRIMARY KEY, document JSONB NOT NULL,
        severity VARCHAR(20) NOT NULL DEFAULT '', disposition VARCHAR(40) NOT NULL DEFAULT '',
        remediation_status VARCHAR(40) NOT NULL DEFAULT '', impact_status VARCHAR(80) NOT NULL DEFAULT '',
        latest_observation_status VARCHAR(80) NOT NULL DEFAULT '',
        package_name TEXT NOT NULL DEFAULT '', advisory_id TEXT NOT NULL DEFAULT '', package_version TEXT NOT NULL DEFAULT ''
    )"""))
    if IS_POSTGRES:
        conn.execute(text("""CREATE TABLE IF NOT EXISTS dashboard_inventory_packages (
            assessment_id VARCHAR(120) NOT NULL, package_id TEXT NOT NULL,
            package_name TEXT NOT NULL DEFAULT '', package_namespace TEXT NOT NULL DEFAULT '',
            package_version TEXT NOT NULL DEFAULT '', package_purl TEXT NOT NULL DEFAULT '',
            package_ecosystem TEXT NOT NULL DEFAULT '', package_document JSONB NOT NULL,
            PRIMARY KEY (assessment_id,package_id))"""))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_dashboard_inventory_packages_name ON dashboard_inventory_packages (assessment_id, lower(package_name))"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_dashboard_inventory_packages_purl ON dashboard_inventory_packages (assessment_id, package_purl)"))
        conn.execute(text("""CREATE TABLE IF NOT EXISTS dashboard_inventory_associations (
            assessment_id VARCHAR(120) NOT NULL, package_id TEXT NOT NULL,
            module_selector TEXT NOT NULL DEFAULT '', record_document JSONB NOT NULL)"""))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_dashboard_inventory_associations_package ON dashboard_inventory_associations (assessment_id,package_id)"))
        conn.execute(text("""CREATE TABLE IF NOT EXISTS dashboard_inventory_observations (
            assessment_id VARCHAR(120) NOT NULL, package_id TEXT NOT NULL, record_document JSONB NOT NULL)"""))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_dashboard_inventory_observations_package ON dashboard_inventory_observations (assessment_id,package_id)"))
        conn.execute(text("""CREATE TABLE IF NOT EXISTS dashboard_inventory_findings (
            assessment_id VARCHAR(120) NOT NULL, package_id TEXT NOT NULL,
            advisory_id TEXT NOT NULL DEFAULT '', record_document JSONB NOT NULL)"""))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_dashboard_inventory_findings_package ON dashboard_inventory_findings (assessment_id,package_id)"))
        conn.execute(text("""CREATE TABLE IF NOT EXISTS dashboard_inventory_outcomes (
            assessment_id VARCHAR(120) NOT NULL, package_id TEXT NOT NULL,
            query_status TEXT NOT NULL DEFAULT '', record_document JSONB NOT NULL,
            PRIMARY KEY (assessment_id,package_id))"""))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_dashboard_inventory_outcomes_status ON dashboard_inventory_outcomes (assessment_id,query_status)"))
        conn.execute(text("""CREATE TABLE IF NOT EXISTS dashboard_inventory_meta (
            assessment_id VARCHAR(120) PRIMARY KEY, generation JSONB NOT NULL DEFAULT '{}'::jsonb,
            inventory_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
            vulnerability_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
            semantics JSONB NOT NULL DEFAULT '{}'::jsonb,
            package_total INTEGER NOT NULL DEFAULT 0,
            unmatched_observations JSONB NOT NULL DEFAULT '[]'::jsonb
        )"""))
    
    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_finding_records_severity ON finding_records(severity)"))
    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_finding_records_disposition ON finding_records(disposition)"))
    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_finding_records_remediation ON finding_records(remediation_status)"))
    conn.execute(text("""CREATE TABLE IF NOT EXISTS compatibility_jobs (
        job_id VARCHAR(36) PRIMARY KEY, assessment_id VARCHAR(120) NOT NULL,
        package_id VARCHAR(500) NOT NULL, candidate_version VARCHAR(200) NOT NULL,
        source_commit VARCHAR(64) NOT NULL, status VARCHAR(40) NOT NULL,
        result_document TEXT NOT NULL, created_by VARCHAR(320) NOT NULL,
        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    )"""))
    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_compatibility_jobs_package ON compatibility_jobs(assessment_id, package_id, created_at)"))
    if IS_POSTGRES:
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_finding_records_document_gin ON finding_records USING GIN (document jsonb_path_ops)"))
    if IS_POSTGRES:
        if conn.execute(text("SELECT 1 FROM register_metadata WHERE id=1")).fetchone() is None:
            conn.execute(text("""
                INSERT INTO register_metadata(id,product,updated_at,assessment_history)
                SELECT 1, document::jsonb->>'product', document::jsonb->>'updated_at',
                       COALESCE(document::jsonb->'assessment_history','[]'::jsonb)
                FROM register_state WHERE id=1
            """))
        if conn.execute(text("SELECT 1 FROM finding_records LIMIT 1")).fetchone() is None:
            conn.execute(text("""
                INSERT INTO finding_records
                    (finding_id,document,severity,disposition,remediation_status,impact_status,
                     latest_observation_status,package_name,advisory_id,package_version)
                SELECT item.key,item.value,
                       upper(COALESCE(item.value->'observation_history' -> -1 ->>'severity','')),
                       COALESCE(item.value->>'disposition',''),
                       COALESCE(item.value->>'remediation_status',''),
                       COALESCE(item.value->'latest_module_impact'->>'status',''),
                       COALESCE(item.value->>'latest_observation_status',''),
                       COALESCE(item.value->>'package_name',''),
                       COALESCE(item.value->>'advisory_id',''),
                       COALESCE(item.value->>'package_version','')
                FROM register_state state
                CROSS JOIN LATERAL jsonb_each(CAST(state.document AS jsonb)->'findings') AS item
                WHERE state.id=1
                ON CONFLICT (finding_id) DO NOTHING
            """))

def refresh_dashboard_inventory_read_model(conn, assessment_id: str, array_fields: dict, inv_meta: dict, assess_meta: dict):
    """Populate indexed rows from staged JSON fragments without casting whole TEXT documents to JSONB."""
    if not IS_POSTGRES:
        return
    tables = ("dashboard_inventory_packages", "dashboard_inventory_associations",
              "dashboard_inventory_observations", "dashboard_inventory_findings",
              "dashboard_inventory_outcomes")
    for table in tables:
        conn.execute(text("DELETE FROM " + table + " WHERE assessment_id=:id"), {"id": assessment_id})

    package_sql = text("""INSERT INTO dashboard_inventory_packages
        (assessment_id,package_id,package_name,package_namespace,package_version,package_purl,package_ecosystem,package_document)
        VALUES (:assessment_id,:package_id,:name,:namespace,:version,:purl,:ecosystem,CAST(:document AS jsonb))
        ON CONFLICT (assessment_id,package_id) DO UPDATE SET
          package_name=EXCLUDED.package_name,package_namespace=EXCLUDED.package_namespace,
          package_version=EXCLUDED.package_version,package_purl=EXCLUDED.package_purl,
          package_ecosystem=EXCLUDED.package_ecosystem,package_document=EXCLUDED.package_document""")
    association_sql = text("""INSERT INTO dashboard_inventory_associations
        (assessment_id,package_id,module_selector,record_document)
        VALUES (:assessment_id,:package_id,:module_selector,CAST(:document AS jsonb))""")
    observation_sql = text("""INSERT INTO dashboard_inventory_observations
        (assessment_id,package_id,record_document)
        VALUES (:assessment_id,:package_id,CAST(:document AS jsonb))""")
    finding_sql = text("""INSERT INTO dashboard_inventory_findings
        (assessment_id,package_id,advisory_id,record_document)
        VALUES (:assessment_id,:package_id,:advisory_id,CAST(:document AS jsonb))""")
    outcome_sql = text("""INSERT INTO dashboard_inventory_outcomes
        (assessment_id,package_id,query_status,record_document)
        VALUES (:assessment_id,:package_id,:query_status,CAST(:document AS jsonb))
        ON CONFLICT (assessment_id,package_id) DO UPDATE SET
          query_status=EXCLUDED.query_status,record_document=EXCLUDED.record_document""")

    def batches(field, mapper, statement):
        pending = []
        for raw in array_fields.get(field, []):
            item = json.loads(raw)
            pending.append(mapper(item))
            if len(pending) >= 500:
                conn.execute(statement, pending)
                pending.clear()
        if pending:
            conn.execute(statement, pending)

    batches("canonical_packages", lambda x: {
        "assessment_id": assessment_id, "package_id": x["package_id"],
        "name": str(x.get("name") or ""), "namespace": str(x.get("namespace") or ""),
        "version": str(x.get("version") or ""), "purl": str(x.get("purl") or ""),
        "ecosystem": str(x.get("ecosystem") or ""),
        "document": json.dumps(x, separators=(",", ":"), ensure_ascii=False)}, package_sql)
    batches("package_module_associations", lambda x: {
        "assessment_id": assessment_id, "package_id": x["package_id"],
        "module_selector": str(x.get("module_selector") or x.get("module_path") or ""),
        "document": json.dumps(x, separators=(",", ":"), ensure_ascii=False)}, association_sql)
    batches("package_observations", lambda x: {
        "assessment_id": assessment_id, "package_id": x["package_id"],
        "document": json.dumps(x, separators=(",", ":"), ensure_ascii=False)}, observation_sql)
    batches("findings", lambda x: {
        "assessment_id": assessment_id, "package_id": x["package_id"],
        "advisory_id": str(x.get("advisory_id") or ""),
        "document": json.dumps(x, separators=(",", ":"), ensure_ascii=False)}, finding_sql)
    batches("package_query_outcomes", lambda x: {
        "assessment_id": assessment_id, "package_id": x["package_id"],
        "query_status": str(x.get("query_status") or ""),
        "document": json.dumps(x, separators=(",", ":"), ensure_ascii=False)}, outcome_sql)

    conn.execute(text("""INSERT INTO dashboard_inventory_meta
        (assessment_id,generation,inventory_summary,vulnerability_summary,semantics,package_total,unmatched_observations)
        VALUES (:id,CAST(:generation AS jsonb),CAST(:inventory_summary AS jsonb),
                CAST(:vulnerability_summary AS jsonb),CAST(:semantics AS jsonb),:package_total,
                CAST(:unmatched AS jsonb))
        ON CONFLICT (assessment_id) DO UPDATE SET generation=EXCLUDED.generation,
          inventory_summary=EXCLUDED.inventory_summary,vulnerability_summary=EXCLUDED.vulnerability_summary,
          semantics=EXCLUDED.semantics,package_total=EXCLUDED.package_total,
          unmatched_observations=EXCLUDED.unmatched_observations"""), {
        "id": assessment_id,
        "generation": json.dumps(inv_meta.get("generation") or {}),
        "inventory_summary": json.dumps(inv_meta.get("summary") or {}),
        "vulnerability_summary": json.dumps(assess_meta.get("summary") or {}),
        "semantics": json.dumps(assess_meta.get("semantics") or {}),
        "package_total": len(array_fields.get("canonical_packages", [])),
        "unmatched": "[" + ",".join(array_fields.get("unmatched_observations", [])) + "]",
    })





def rebuild_dependency_path_read_model(
    conn, assessment_id: str, progress_callback=None
) -> dict:
    """Atomically rebuild package paths from all currently published graph ecosystems.

    An optional callback receives structured progress events. The API ingestion
    path leaves it unset; the backfill CLI uses it for operational logging.
    """
    if not IS_POSTGRES:
        return {"packages": 0, "graphs": 0}
    inventory = conn.execute(text(
        "SELECT source_commit FROM assessment_inventory WHERE assessment_id=:id"
    ), {"id": assessment_id}).first()
    if inventory is None:
        return {"packages": 0, "graphs": 0}
    source_commit = str(inventory[0] or "")
    graph_rows = conn.execute(text("""
        SELECT ecosystem,source_commit,graph_document FROM normalized_graph_snapshots
        WHERE assessment_id=:id ORDER BY ecosystem
    """), {"id": assessment_id}).all()
    graphs = [(str(eco), str(commit), raw if isinstance(raw, dict) else json.loads(raw))
              for eco, commit, raw in graph_rows]
    generation = hashlib.sha256("|".join(
        f"{eco}:{commit}:{graph.get('schema_version','')}" for eco, commit, graph in graphs
    ).encode()).hexdigest()
    packages = conn.execute(text("""
        SELECT package_id,package_document FROM dashboard_inventory_packages
        WHERE assessment_id=:id ORDER BY package_id
    """), {"id": assessment_id}).all()
    from collections import defaultdict
    from scripts.remediation.dependency_paths import (
        build_occurrence_enumeration_index, enumerate_all_package_occurrences, expand_occurrence_descendants,
    )
    association_rows = conn.execute(text("""
        SELECT package_id,module_selector,record_document
        FROM dashboard_inventory_associations
        WHERE assessment_id=:assessment
        ORDER BY package_id,module_selector
    """), {"assessment": assessment_id}).all()
    associations_by_package = defaultdict(list)
    for associated_package_id, selector, raw_record in association_rows:
        record = raw_record if isinstance(raw_record, dict) else json.loads(raw_record)
        associations_by_package[str(associated_package_id)].append({
            "module_selector": str(selector or ""), "record": record,
        })

    graph_nodes = sum(len(graph.get("nodes", [])) for _, _, graph in graphs)
    graph_edges = sum(len(graph.get("edges", [])) for _, _, graph in graphs)
    occurrence_index = build_occurrence_enumeration_index(graphs, source_commit) if graphs else []
    package_total = len(packages)
    if progress_callback:
        progress_callback({
            "event": "start", "assessment_id": assessment_id,
            "packages_total": package_total, "associations": len(association_rows),
            "graphs": len(graphs), "graph_nodes": graph_nodes, "graph_edges": graph_edges,
        })

    conn.execute(text("DELETE FROM dependency_path_read_model WHERE assessment_id=:id"),
                 {"id": assessment_id})
    started = time.perf_counter()
    enumeration_seconds = 0.0
    descendant_seconds = 0.0
    persistence_seconds = 0.0
    total_occurrences = 0
    total_descendants = 0

    for package_number, (package_id, raw_package) in enumerate(packages, start=1):
        if progress_callback and (package_number == 1 or package_number % 25 == 0):
            progress_callback({
                "event": "package_started", "package_number": package_number,
                "packages_total": package_total, "package_id": str(package_id),
            })
        package_started = time.perf_counter()
        package = raw_package if isinstance(raw_package, dict) else json.loads(raw_package)
        purl = str(package.get("purl") or "").strip()
        associations = associations_by_package.get(str(package_id), [])
        if graphs:
            stage_started = time.perf_counter()
            enum = enumerate_all_package_occurrences(str(package_id), purl, associations,
                                                      graphs, source_commit, occurrence_index)
            enumeration_elapsed = time.perf_counter() - stage_started
            enumeration_seconds += enumeration_elapsed

            stage_started = time.perf_counter()
            descendants = expand_occurrence_descendants(enum["occurrences"], graphs, source_commit)
            descendant_elapsed = time.perf_counter() - stage_started
            descendant_seconds += descendant_elapsed
        else:
            enumeration_elapsed = 0.0
            descendant_elapsed = 0.0
            enum = {"occurrences": [], "graph_sources": [], "reconciliation": {
                "complete": False, "truncated": False, "occurrence_count": 0,
                "direct_count": 0, "transitive_count": 0, "matched_associations": 0,
                "unmatched_associations": len(associations),
                "unmatched_association_indexes": list(range(len(associations))),
                "max_occurrences": 500, "max_paths_per_occurrence": 25}}
            descendants = {}

        module_map = {}
        for occurrence in enum["occurrences"]:
            selector = str(occurrence.get("module_selector") or "")
            if not selector:
                continue
            module = module_map.setdefault(selector, {
                "module_selector": selector, "module": str(occurrence.get("module_name") or selector),
                "paths": [], "status": "resolved", "occurrence_count": 0, "_ids": set()})
            labels = []
            for node in occurrence.get("nodes", []):
                name = str(node.get("package_name") or node.get("node_id") or "unknown")
                version = str(node.get("version") or "")
                labels.append(name + ("@" + version if version else ""))
            status = str(occurrence.get("resolution_status") or "unknown").lower()
            occurrence_id = str(occurrence.get("occurrence_id") or "")
            module["paths"].append({
                "occurrence_id": occurrence_id, "nodes": labels,
                "occurrence_type": occurrence.get("occurrence_type") or "unknown",
                "resolution_status": status, "scope": occurrence.get("scope"),
                "parent_dependency": occurrence.get("parent_dependency"),
                "omission_reason": occurrence.get("omission_reason"),
                "occurrence_index": occurrence.get("occurrence_index"),
                "path_complete": bool(occurrence.get("path_complete", True)),
                "association_match": bool(occurrence.get("association_match")),
                "descendants": descendants.get(occurrence_id, [])})
            if status == "omitted":
                module["status"] = "omitted"
            module["_ids"].add(occurrence_id)
            module["occurrence_count"] = len(module["_ids"])
        modules = sorted(module_map.values(), key=lambda x: x["module_selector"].casefold())
        for module in modules:
            module.pop("_ids", None)
            module["paths"].sort(key=lambda x: (str(x.get("occurrence_index") or ""),
                str(x.get("occurrence_id") or ""), " -> ".join(x.get("nodes") or [])))
        reconciliation = enum.get("reconciliation", {})
        payload = {"assessment_id": assessment_id, "package_id": str(package_id), "purl": purl,
                   "complete": bool(reconciliation.get("complete")),
                   "occurrence_reconciliation": reconciliation,
                   "graph_sources": enum.get("graph_sources", []), "modules": modules}

        stage_started = time.perf_counter()
        conn.execute(text("""INSERT INTO dependency_path_read_model
            (assessment_id,package_id,source_commit,graph_generation,payload,built_at)
            VALUES (:assessment,:package,:commit,:generation,CAST(:payload AS jsonb),CURRENT_TIMESTAMP)
            ON CONFLICT (assessment_id,package_id) DO UPDATE SET
              source_commit=EXCLUDED.source_commit, graph_generation=EXCLUDED.graph_generation,
              payload=EXCLUDED.payload, built_at=CURRENT_TIMESTAMP"""), {
            "assessment": assessment_id, "package": str(package_id), "commit": source_commit,
            "generation": generation, "payload": json.dumps(payload, separators=(",", ":"))})
        persistence_elapsed = time.perf_counter() - stage_started
        persistence_seconds += persistence_elapsed

        occurrence_count = len(enum["occurrences"])
        descendant_count = sum(len(item.get("descendants", []))
                               for module in modules for item in module["paths"])
        total_occurrences += occurrence_count
        total_descendants += descendant_count
        package_elapsed = time.perf_counter() - package_started
        if progress_callback and package_elapsed >= 2.0:
            progress_callback({
                "event": "slow_package", "package_number": package_number,
                "packages_total": package_total, "package_id": str(package_id),
                "elapsed_seconds": round(package_elapsed, 3),
                "enumeration_seconds": round(enumeration_elapsed, 3),
                "descendant_seconds": round(descendant_elapsed, 3),
                "persistence_seconds": round(persistence_elapsed, 3),
            })
        if progress_callback and (package_number % 25 == 0 or package_number == package_total):
            elapsed = time.perf_counter() - started
            progress_callback({
                "event": "progress", "packages_processed": package_number,
                "packages_total": package_total, "elapsed_seconds": round(elapsed, 2),
                "packages_per_second": round(package_number / elapsed, 2) if elapsed else 0,
                "occurrences": total_occurrences, "descendants": total_descendants,
            })

    result = {
        "packages": package_total, "graphs": len(graphs), "generation": generation,
        "associations": len(association_rows), "graph_nodes": graph_nodes,
        "graph_edges": graph_edges, "occurrences": total_occurrences,
        "descendants": total_descendants,
        "enumeration_seconds": round(enumeration_seconds, 3),
        "descendant_seconds": round(descendant_seconds, 3),
        "persistence_seconds": round(persistence_seconds, 3),
        "elapsed_seconds": round(time.perf_counter() - started, 3),
    }
    if progress_callback:
        progress_callback({"event": "complete", **result})
    return result


def current_user(request:Request):
    if AUTH_DISABLED: return "local-development"
    email=request.session.get("user_email")
    if not email: raise HTTPException(401,"Authentication required")
    return str(email)

app.include_router(build_release_router(database, current_user))

@app.get("/login",response_class=HTMLResponse)
async def login():
    if AUTH_DISABLED: return RedirectResponse("/",status_code=303)
    if not oauth.create_client("google") or not OIDC_REDIRECT_URI: raise HTTPException(503,"OIDC is not configured")
    return HTMLResponse("""<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>EOSA sign in</title><style>body{font:16px system-ui;background:#f3f5f9;display:grid;place-items:center;min-height:100vh;margin:0}.card{background:white;padding:36px;border:1px solid #e2e7ef;border-radius:14px;max-width:390px;text-align:center}a{display:inline-block;background:#2456a6;color:white;text-decoration:none;padding:12px 18px;border-radius:8px;font-weight:650}.muted{color:#64748b;font-size:13px}</style></head><body><div class="card"><h1>EOSA</h1><p>Sign in to the Enterprise Open-Source Assurance dashboard.</p><a href="/auth/google">Continue with Google</a><p class="muted">Access is restricted to authorised email addresses.</p></div></body></html>""")

@app.get("/auth/google")
async def auth_google(request:Request):
    if AUTH_DISABLED: return RedirectResponse("/",status_code=303)
    if not oauth.create_client("google") or not OIDC_REDIRECT_URI: raise HTTPException(503,"OIDC is not configured")
    return await oauth.google.authorize_redirect(request,OIDC_REDIRECT_URI,prompt="select_account")

@app.get("/auth/callback")
async def auth_callback(request:Request):
    if AUTH_DISABLED: return RedirectResponse("/",status_code=303)
    try:
        token=await oauth.google.authorize_access_token(request)
        user=token.get("userinfo") or await oauth.google.parse_id_token(request,token)
    except Exception as exc: raise HTTPException(401,"Google sign-in failed") from exc
    email=str(user.get("email","")).lower()
    if not email or not user.get("email_verified") or email not in ALLOWED_EMAILS:
        request.session.clear(); raise HTTPException(403,"This Google account is not authorised for EOSA")
    request.session.clear(); request.session["user_email"]=email
    return RedirectResponse("/",status_code=303)

@app.post("/logout")
async def logout(request:Request):
    request.session.clear(); return RedirectResponse("/login",status_code=303)

@app.get("/")
def home(request:Request):
    if not AUTH_DISABLED and not request.session.get("user_email"): return RedirectResponse("/login",status_code=303)
    return FileResponse(STATIC_DIR/"index.html")

@app.get("/api/health")
def health(): return {"status":"ok","version":app.version,"database":engine.dialect.name}

@app.get("/api/me")
def me(user:str=Depends(current_user)): return {"email":user,"auth_disabled":AUTH_DISABLED}

def counts(items,field):
    out={}
    for item in items:
        key=str(item.get(field) or "unknown"); out[key]=out.get(key,0)+1
    return out

def _latest_observation(item):
    history = item.get("observation_history") or []
    return history[-1] if history else {}


def _finding_summary(item):
    return {
        "finding_id": item.get("finding_id"), "advisory_id": item.get("advisory_id"),
        "package_name": item.get("package_name"), "package_version": item.get("package_version"),
        "disposition": item.get("disposition"), "remediation_status": item.get("remediation_status"),
        "latest_observation_status": item.get("latest_observation_status"),
        "exposure_status": (
            _latest_observation(item).get("exposure_status", "inventory_only")
            if _latest_observation(item) and item.get("latest_observation_status") == "observed"
            else "not_observed_in_latest_assessment"
        ),
        "latest_module_impact": ({
            key: item.get("latest_module_impact", {}).get(key)
            for key in ("status", "applicability_status", "impacted_module_count", "identity_resolution")
            if item.get("latest_module_impact", {}).get(key) is not None
        } if item.get("latest_module_impact") else None),
        "observation_history": ([{"severity": _latest_observation(item).get("severity")}]
                                if _latest_observation(item) else []),
    }


def _finding_sort_key(item):
    severity = str(_latest_observation(item).get("severity") or "").lower()
    return ({"critical": 0, "high": 1, "moderate": 2, "low": 3}.get(severity, 4),
            item.get("package_name") or "", item.get("finding_id") or "")


@app.get("/api/dashboard")
def dashboard(user: str = Depends(current_user)):
    if IS_POSTGRES:
        with database() as conn:
            meta = conn.execute(text("""
                SELECT product, updated_at, assessment_history FROM register_metadata WHERE id=1
            """)).mappings().one()
            total = conn.execute(text("SELECT COUNT(*) FROM finding_records")).scalar_one()
            grouped = conn.execute(text("""
                SELECT disposition, remediation_status, latest_observation_status,
                       severity, impact_status, COUNT(*) AS n
                FROM finding_records GROUP BY disposition, remediation_status,
                     latest_observation_status, severity, impact_status
            """)).mappings().all()
            priority_rows = conn.execute(text("""
                SELECT document FROM finding_records
                ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1
                     WHEN 'MODERATE' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END,
                     package_name, finding_id LIMIT 8
            """)).all()
        dispositions, remediation, latest_observation = {}, {}, {}
        critical_high = mapped_count = unresolved_count = 0
        unresolved = {"unresolved_package_version", "ambiguous_sbom_version",
                      "unmatchable_package_identity"}
        for row in grouped:
            n = row["n"]
            for target, key in ((dispositions, row["disposition"]),
                                (remediation, row["remediation_status"]),
                                (latest_observation, row["latest_observation_status"])):
                label = key or "unknown"
                target[label] = target.get(label, 0) + n
            if row["severity"] in {"CRITICAL", "HIGH"}:
                critical_high += n
            if row["impact_status"] == "resolved_dependency_match":
                mapped_count += n
            if row["impact_status"] in unresolved:
                unresolved_count += n
        priority = [_finding_summary(row[0]) for row in priority_rows]
        return {
            "product": meta["product"], "updated_at": meta["updated_at"],
            "assessment_history": meta["assessment_history"], "total": total,
            "dispositions": dispositions, "remediation": remediation,
            "latest_observation": latest_observation, "critical_high": critical_high,
            "mapped_count": mapped_count, "unresolved_count": unresolved_count,
            "priority_findings": priority,
        }
    with database() as conn:
        state = read_state(conn)
    findings = list(state["findings"].values())
    impacts = [item.get("latest_module_impact") for item in findings if item.get("latest_module_impact")]
    unresolved = {"unresolved_package_version", "ambiguous_sbom_version", "unmatchable_package_identity"}
    priority = sorted(findings, key=_finding_sort_key)[:8]
    return {
        "product": state.get("product", "unknown"), "updated_at": state.get("updated_at"),
        "assessment_history": state.get("assessment_history", []), "total": len(findings),
        "dispositions": counts(findings, "disposition"), "remediation": counts(findings, "remediation_status"),
        "latest_observation": counts(findings, "latest_observation_status"),
        "critical_high": sum(str(_latest_observation(item).get("severity") or "").upper()
                             in {"CRITICAL", "HIGH"} for item in findings),
        "mapped_count": sum(item.get("status") == "resolved_dependency_match" for item in impacts),
        "unresolved_count": sum(item.get("status") in unresolved for item in impacts),
        "priority_findings": [_finding_summary(item) for item in priority],
    }


@app.get("/api/assessments")
def list_assessments(limit: int = 100, user: str = Depends(current_user)):
    """List immutable assessment snapshots with the evidence surfaces available for each run."""
    if limit < 1 or limit > 200:
        raise HTTPException(400, "Use a limit between 1 and 200")
    with database() as conn:
        state = read_state(conn)
        history = list(state.get("assessment_history") or [])
        items = []
        for record in history[-limit:]:
            assessment_id = str(record.get("assessment_id") or "")
            inventory = conn.execute(text(
                "SELECT 1 FROM assessment_inventory WHERE assessment_id=:id"
            ), {"id": assessment_id}).first()
            evidence = conn.execute(text(
                "SELECT 1 FROM assessment_evidence WHERE assessment_id=:id"
            ), {"id": assessment_id}).first()
            items.append({
                **record,
                "has_inventory": bool(inventory),
                "has_evidence": bool(evidence),
            })
    items.reverse()
    return {"total": len(history), "assessments": items}


@app.get("/api/assessments/compare")
def compare_assessments(baseline: str, candidate: str, user: str = Depends(current_user)):
    """Compare finding observations without changing finding or remediation lifecycle state.

    Finding IDs are version-specific. The comparison therefore groups version changes
    by package/advisory identity and never treats absence as proof of remediation.
    """
    if not baseline or not candidate or baseline == candidate:
        raise HTTPException(400, "Select two different assessment IDs")
    with database() as conn:
        state = read_state(conn)
    history = {str(item.get("assessment_id")): item for item in state.get("assessment_history", [])}
    if baseline not in history or candidate not in history:
        raise HTTPException(404, "One or both assessments were not found")
    findings = list((state.get("findings") or {}).values())

    def observed_in(assessment_id):
        found = {}
        for item in findings:
            observations = [obs for obs in item.get("observation_history", [])
                            if str(obs.get("assessment_id") or "") == assessment_id]
            if observations:
                found[str(item.get("finding_id"))] = {
                    "finding_id": item.get("finding_id"),
                    "advisory_id": item.get("advisory_id"),
                    "ecosystem": item.get("ecosystem"),
                    "package_name": item.get("package_name"),
                    "package_version": item.get("package_version"),
                    "purl": observations[-1].get("purl"),
                    "severity": observations[-1].get("severity"),
                    "disposition": item.get("disposition"),
                    "remediation_status": item.get("remediation_status"),
                }
        return found

    before = observed_in(baseline)
    after = observed_in(candidate)
    before_only = {key: value for key, value in before.items() if key not in after}
    after_only = {key: value for key, value in after.items() if key not in before}

    def logical_key(item):
        return (
            str(item.get("ecosystem") or "").strip().lower(),
            str(item.get("package_name") or "").strip().lower(),
            str(item.get("advisory_id") or "").strip().upper(),
        )

    old_by_identity = {}
    new_by_identity = {}
    for item in before_only.values():
        old_by_identity.setdefault(logical_key(item), []).append(item)
    for item in after_only.values():
        new_by_identity.setdefault(logical_key(item), []).append(item)

    version_changes = []
    consumed_old, consumed_new = set(), set()
    for identity, old_items in old_by_identity.items():
        new_items = new_by_identity.get(identity, [])
        if not new_items:
            continue
        for old_item in old_items:
            match = next((item for item in new_items
                          if item.get("package_version") != old_item.get("package_version")
                          and item["finding_id"] not in consumed_new), None)
            if match:
                consumed_old.add(old_item["finding_id"])
                consumed_new.add(match["finding_id"])
                version_changes.append({"previous": old_item, "current": match})

    new_findings = [item for key, item in after_only.items() if key not in consumed_new]

    # A finding can disappear from the candidate scan because its package is now
    # omitted in every Maven module. Keep that distinct from an unexplained
    # disappearance; neither outcome is proof that the advisory was fixed.
    candidate_omitted_by_purl = {}
    with database() as conn:
        inventory_row = conn.execute(text("""
            SELECT inventory_document, vulnerability_document
            FROM assessment_inventory WHERE assessment_id=:id
        """), {"id": candidate}).first()
    if inventory_row:
        inventory_doc = inventory_row[0]
        vulnerability_doc = inventory_row[1]
        if isinstance(inventory_doc, str):
            inventory_doc = json.loads(inventory_doc)
        if isinstance(vulnerability_doc, str):
            vulnerability_doc = json.loads(vulnerability_doc)
        packages_by_id = {
            item.get("package_id"): item
            for item in (inventory_doc or {}).get("canonical_packages", [])
            if item.get("package_id")
        }
        for outcome in (vulnerability_doc or {}).get("package_query_outcomes", []):
            if outcome.get("query_status") != "omitted_dependency":
                continue
            package = packages_by_id.get(outcome.get("package_id"))
            if package and package.get("purl"):
                candidate_omitted_by_purl[package["purl"]] = {
                    "dependency_presence": package.get("dependency_presence", "omitted_only"),
                    "exposure_status": package.get("exposure_status", "omitted_dependency"),
                    "omission_reason": outcome.get("query_reason") or outcome.get("reason") or (
                        "Package has only omitted Maven occurrences in the candidate assessment."
                    ),
                    "omitted_modules": package.get("omitted_modules", []),
                }

    omitted_findings = []
    no_longer_observed = []
    for key, item in before_only.items():
        if key in consumed_old:
            continue
        omission = candidate_omitted_by_purl.get(item.get("purl"))
        if omission:
            omitted_findings.append({**item, **{
                "candidate_dependency_presence": omission["dependency_presence"],
                "candidate_exposure_status": omission["exposure_status"],
                "omission_reason": omission["omission_reason"],
                "candidate_omitted_modules": omission["omitted_modules"],
            }})
        else:
            no_longer_observed.append(item)

    return {
        "baseline": history[baseline],
        "candidate": history[candidate],
        "counts": {
            "baseline": len(before), "candidate": len(after),
            "new": len(new_findings), "continuing": len(set(before) & set(after)),
            "omitted_in_candidate": len(omitted_findings),
            "no_longer_observed": len(no_longer_observed),
            "version_changes": len(version_changes),
        },
        "new_findings": new_findings,
        "continuing_findings": [after[key] for key in before.keys() & after.keys()],
        "omitted_findings": omitted_findings,
        "no_longer_observed": no_longer_observed,
        "version_changes": version_changes,
        "verification_warning": (
            "This comparison reflects scanner observations only. An absent observation does not prove "
            "a dependency upgrade, advisory fix, or successful release integration; use release provenance "
            "and a subsequent assessment of the integrated release to verify remediation."
        ),
        "comparison_safe_for_verification": False,
    }


@app.get("/api/findings")
def list_findings(q: str = "", disposition: str = "", severity: str = "",
                  impact: str = "", offset: int = 0, limit: int = 100,
                  user: str = Depends(current_user)):
    if offset < 0 or limit < 1 or limit > 200:
        raise HTTPException(400, "Use offset >= 0 and limit between 1 and 200")
    if IS_POSTGRES:
        clauses, params = [], {"offset": offset, "limit": limit}
        if disposition:
            clauses.append("disposition=:disposition"); params["disposition"] = disposition
        if severity:
            clauses.append("severity=:severity"); params["severity"] = severity.upper()
        if impact:
            clauses.append("impact_status=:impact"); params["impact"] = impact
        if q.strip():
            clauses.append("(lower(finding_id || ' ' || advisory_id || ' ' || package_name || ' ' || package_version) LIKE :query)")
            params["query"] = "%" + q.strip().lower() + "%"
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with database() as conn:
            total = conn.execute(text("SELECT COUNT(*) FROM finding_records" + where), params).scalar_one()
            rows = conn.execute(text("""
                SELECT document FROM finding_records
            """ + where + """ ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1
                WHEN 'MODERATE' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END, package_name, finding_id
                OFFSET :offset LIMIT :limit"""), params).all()
        return {"total": total, "offset": offset, "limit": limit,
                "findings": [_finding_summary(row[0]) for row in rows]}
    with database() as conn:
        state = read_state(conn)
    query = q.strip().lower()
    selected = []
    for item in state["findings"].values():
        observation = _latest_observation(item)
        if disposition and item.get("disposition") != disposition:
            continue
        if severity and str(observation.get("severity") or "").upper() != severity.upper():
            continue
        if impact and (item.get("latest_module_impact") or {}).get("status") != impact:
            continue
        if query:
            haystack = " ".join(str(item.get(key) or "") for key in
                                ("finding_id", "advisory_id", "package_name", "package_version")).lower()
            if query not in haystack:
                continue
        selected.append(item)
    selected.sort(key=_finding_sort_key)
    total = len(selected)
    return {"total": total, "offset": offset, "limit": limit,
            "findings": [_finding_summary(item) for item in selected[offset:offset + limit]]}


@app.get("/api/findings/{finding_id}")
def finding_detail(finding_id:str,user:str=Depends(current_user)):
    with database() as conn:
        if IS_POSTGRES:
            row = conn.execute(text("SELECT document FROM finding_records WHERE finding_id=:id"),
                               {"id": finding_id}).first()
            item = row[0] if row else None
        else:
            item = read_state(conn)["findings"].get(finding_id)
    if item is None: raise HTTPException(404,"Finding not found")
    return item


def attach_module_impact(state, impact_document, assessment_id, source_commit):
    """Append graph correlation evidence to the same persistent finding records."""
    buckets = ("impacted_findings", "unmatched_findings", "out_of_scope_findings")
    attached = 0
    ignored = 0
    for bucket in buckets:
        items = impact_document.get(bucket, [])
        if not isinstance(items, list):
            raise ValueError(f"impact_document.{bucket} must be an array")
        for item in items:
            if not isinstance(item, dict):
                raise ValueError(f"impact_document.{bucket} entries must be objects")
            identity = {
                "ecosystem": item.get("ecosystem"),
                "package_name": item.get("package_name"),
                "package_version": item.get("package_version"),
                "primary_advisory_id": item.get("advisory_id"),
                "purl": item.get("purl"),
            }
            try:
                finding_id = stable_finding_id(identity)
            except ValueError:
                ignored += 1
                continue
            record = state["findings"].get(finding_id)
            if record is None:
                ignored += 1
                continue
            impact = {
                "assessment_id": assessment_id,
                "source_commit": source_commit,
                "status": item.get("status") or bucket,
                "maven_identity": item.get("maven_identity"),
                "identity_resolution": item.get("identity_resolution"),
                "applicability_status": item.get("applicability_status", "unknown"),
                "applicability_reason": item.get("applicability_reason"),
                "affected_versions": item.get("affected_versions", []),
                "affected_ranges": item.get("affected_ranges", []),
                "impacted_module_count": item.get("impacted_module_count", 0),
                "module_matches": item.get("module_matches", []),
                "reason": item.get("reason"),
                "sbom_candidate_versions": item.get("sbom_candidate_versions", []),
            }
            record.setdefault("module_impact_history", []).append(impact)
            record["latest_module_impact"] = impact
            attached += 1
    return {"impact_records_attached": attached, "impact_records_unmatched": ignored}


def _validated_assessment_provenance(payload: dict) -> dict:
    """Validate source identity supplied by the pinned assessment workflow."""
    keys = ("source_repository", "source_ref", "source_ref_type", "source_branch")
    values = {key: str(payload.get(key) or "").strip() for key in keys}
    if not any(values.values()):
        return {}
    if not values["source_repository"] or not values["source_ref"] or values["source_ref_type"] not in {"branch", "tag", "commit"}:
        raise HTTPException(400, "Assessment provenance requires source_repository, source_ref and a valid source_ref_type")
    if values["source_ref_type"] == "branch":
        if not values["source_branch"] or values["source_branch"] != values["source_ref"]:
            raise HTTPException(400, "Branch assessments require source_branch to match source_ref")
    elif values["source_branch"]:
        raise HTTPException(400, "Only branch assessments may set source_branch")
    return {"source_repository": values["source_repository"], "source_ref": values["source_ref"], "source_ref_type": values["source_ref_type"], "source_branch": values["source_branch"] or None}


def _attach_assessment_provenance(state: dict, assessment_id: str, provenance: dict) -> None:
    if not provenance:
        return
    record = next((item for item in state.get("assessment_history", []) if str(item.get("assessment_id")) == assessment_id), None)
    if record is None:
        raise ValueError("Assessment history record not found: " + assessment_id)
    record.update(provenance)


@app.post("/api/assessments/ingest/github")
async def ingest_from_github(request:Request):
    """Authenticated machine ingestion; independent of browser OIDC sessions."""
    if not EOSA_INGEST_TOKEN: raise HTTPException(503,"Machine ingestion is not configured")
    supplied=request.headers.get("authorization","")
    scheme, _, credential=supplied.partition(" ")
    if scheme.lower() != "bearer" or not credential or not hmac.compare_digest(credential.encode("utf-8"),EOSA_INGEST_TOKEN.encode("utf-8")):
        raise HTTPException(401,"Invalid ingestion credentials")
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > 25 * 1024 * 1024:
                raise HTTPException(413, "Assessment payload exceeds 25 MiB")
        except ValueError:
            raise HTTPException(400, "Invalid Content-Length")
    raw_body = await request.body()
    if len(raw_body) > 25 * 1024 * 1024:
        raise HTTPException(413, "Compressed assessment payload exceeds 25 MiB")
    if request.headers.get("content-encoding", "").lower() == "gzip":
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            decoded = decompressor.decompress(raw_body, 64 * 1024 * 1024 + 1)
            if len(decoded) > 64 * 1024 * 1024 or decompressor.unconsumed_tail:
                raise HTTPException(413, "Decompressed assessment payload exceeds 64 MiB")
            decoded += decompressor.flush()
            if len(decoded) > 64 * 1024 * 1024:
                raise HTTPException(413, "Decompressed assessment payload exceeds 64 MiB")
            if not decompressor.eof:
                raise HTTPException(400, "Compressed assessment payload is incomplete")
            raw_body = decoded
        except zlib.error as exc:
            raise HTTPException(400, "Assessment payload is not valid gzip data") from exc
    elif request.headers.get("content-encoding"):
        raise HTTPException(415, "Unsupported Content-Encoding")
    if len(raw_body) > 64 * 1024 * 1024:
        raise HTTPException(413, "Assessment payload exceeds 64 MiB")
    fingerprint = hashlib.sha256(raw_body).hexdigest()
    try:
        envelope = json.loads(raw_body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(400, "Request body must be valid UTF-8 JSON") from exc
    request._body = b""
    del raw_body
    if not isinstance(envelope,dict): raise HTTPException(400,"Expected a JSON object")
    assessment_id=str(envelope.get("assessment_id") or "").strip()
    source_commit=str(envelope.get("source_commit") or "").strip()
    product=str(envelope.get("product") or "").strip()
    provenance = _validated_assessment_provenance(envelope)
    findings_document=envelope.get("findings_document")
    impact_document=envelope.get("impact_document")
    evidence_document=envelope.get("evidence_document")
    inventory_document=envelope.get("canonical_inventory_document")
    vulnerability_document=envelope.get("vulnerability_assessment_document")
    if not assessment_id or len(assessment_id)>120: raise HTTPException(400,"assessment_id is required and must be at most 120 characters")
    if len(source_commit) not in (40,64) or any(c not in "0123456789abcdefABCDEF" for c in source_commit): raise HTTPException(400,"source_commit must be a 40- or 64-character hexadecimal commit")
    if not product or len(product)>200: raise HTTPException(400,"product is required and must be at most 200 characters")
    if not isinstance(findings_document,dict) or not isinstance(findings_document.get("findings"),list): raise HTTPException(400,"findings_document must contain a findings array")
    if evidence_document is not None:
        if not isinstance(evidence_document,dict):
            raise HTTPException(400,"evidence_document must be a JSON object")
        for key in ("sbom","reconciliation","normalisation"):
            if not isinstance(evidence_document.get(key),dict):
                raise HTTPException(400,f"evidence_document.{key} must be an object")
        components=evidence_document["sbom"].get("components",[])
        if not isinstance(components,list) or len(components)>250000:
            raise HTTPException(400,"SBOM components must be an array of at most 250000 entries")
    if inventory_document is not None:
        if not isinstance(inventory_document, dict):
            raise HTTPException(400, "canonical_inventory_document must be a JSON object")
        if inventory_document.get("assessment_id") != assessment_id or str(inventory_document.get("source_commit") or "").lower() != source_commit.lower():
            raise HTTPException(409, "Canonical inventory assessment ID or source commit mismatch")
        if inventory_document.get("schema_version") != "1.0":
            raise HTTPException(422, "Unsupported canonical inventory schema")
        for key in ("canonical_packages", "package_observations", "package_module_associations"):
            if not isinstance(inventory_document.get(key), list):
                raise HTTPException(400, f"canonical_inventory_document.{key} must be an array")
            if len(inventory_document[key]) > 500000:
                raise HTTPException(413, "Canonical inventory exceeds the 500000-record safety limit")
    if vulnerability_document is not None:
        if not isinstance(vulnerability_document, dict):
            raise HTTPException(400, "vulnerability_assessment_document must be a JSON object")
        if vulnerability_document.get("assessment_id") != assessment_id or str(vulnerability_document.get("source_commit") or "").lower() != source_commit.lower():
            raise HTTPException(409, "Vulnerability assessment ID or source commit mismatch")
        if not isinstance(vulnerability_document.get("findings"), list) or not isinstance(vulnerability_document.get("unmatched_observations"), list):
            raise HTTPException(400, "Vulnerability assessment must contain findings and unmatched_observations arrays")
        if len(vulnerability_document["findings"]) > 100000 or len(vulnerability_document["unmatched_observations"]) > 100000:
            raise HTTPException(413, "Vulnerability assessment exceeds the 100000-record safety limit")
    if (inventory_document is None) != (vulnerability_document is None):
        raise HTTPException(400, "Canonical inventory and vulnerability assessment must be submitted together")
    findings=findings_document["findings"]
    if len(findings)>100000 or any(not isinstance(item,dict) for item in findings): raise HTTPException(400,"findings must be an array of at most 100000 objects")
    if impact_document is not None:
        if not isinstance(impact_document,dict): raise HTTPException(400,"impact_document must be a JSON object")
        if any(not isinstance(impact_document.get(key, []),list) for key in ("impacted_findings","unmatched_findings","out_of_scope_findings")):
            raise HTTPException(400,"impact_document finding collections must be arrays")
        if sum(len(impact_document.get(key, [])) for key in ("impacted_findings","unmatched_findings","out_of_scope_findings"))>100000:
            raise HTTPException(400,"impact_document exceeds 100000 records")
    with database() as conn:
        state=read_state(conn,lock=True)
        existing=next((item for item in state["assessment_history"] if item["assessment_id"]==assessment_id),None)
        if existing:
            if existing.get("payload_sha256") == fingerprint:
                return {"assessment_id": assessment_id, "findings_ingested": existing["findings_observed"],
                        "duplicate": True, "status": "already_ingested"}
            legacy_payload = json.dumps({
                "assessment_id": assessment_id, "source_commit": source_commit,
                "product": product, "findings_document": findings_document,
                "impact_document": impact_document,
            }, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            if existing.get("payload_sha256") == hashlib.sha256(legacy_payload).hexdigest():
                return {"assessment_id": assessment_id, "findings_ingested": existing["findings_observed"],
                        "duplicate": True, "status": "already_ingested"}
            raise HTTPException(409, "Assessment ID already exists with a different payload")
        try:
            ingest_observations(state,findings_document,assessment_id,source_commit)
            impact_stats=attach_module_impact(state,impact_document,assessment_id,source_commit) if impact_document is not None else {"impact_records_attached":0,"impact_records_unmatched":0}
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc
        state["assessment_history"][-1]["payload_sha256"]=fingerprint
        state["assessment_history"][-1]["product"]=product
        state["assessment_history"][-1]["module_impact_records_attached"]=impact_stats["impact_records_attached"]
        _attach_assessment_provenance(state, assessment_id, provenance)
        write_state(conn,state)
        if evidence_document is not None:
            conn.execute(text("""
                INSERT INTO assessment_evidence(assessment_id,source_commit,product,evidence_document)
                VALUES (:id,:commit,:product,:document)
                ON CONFLICT (assessment_id) DO UPDATE SET
                    source_commit=EXCLUDED.source_commit, product=EXCLUDED.product,
                    evidence_document=EXCLUDED.evidence_document
            """),{"id":assessment_id,"commit":source_commit,"product":product,
                  "document":json.dumps(evidence_document,separators=(",",":"),ensure_ascii=False)})
        if inventory_document is not None:
            conn.execute(text("""
                INSERT INTO assessment_inventory
                    (assessment_id,source_commit,product,inventory_document,vulnerability_document)
                VALUES (:id,:commit,:product,:inventory,:vulnerabilities)
                ON CONFLICT (assessment_id) DO UPDATE SET
                    source_commit=EXCLUDED.source_commit, product=EXCLUDED.product,
                    inventory_document=EXCLUDED.inventory_document,
                    vulnerability_document=EXCLUDED.vulnerability_document
            """), {
                "id": assessment_id, "commit": source_commit, "product": product,
                "inventory": json.dumps(inventory_document, separators=(",", ":"), ensure_ascii=False),
                "vulnerabilities": json.dumps(vulnerability_document, separators=(",", ":"), ensure_ascii=False),
            })
            read_model_arrays = {
                "canonical_packages": [json.dumps(item, separators=(",", ":"), ensure_ascii=False) for item in inventory_document.get("canonical_packages", [])],
                "package_module_associations": [json.dumps(item, separators=(",", ":"), ensure_ascii=False) for item in inventory_document.get("package_module_associations", [])],
                "package_observations": [json.dumps(item, separators=(",", ":"), ensure_ascii=False) for item in inventory_document.get("package_observations", [])],
                "findings": [json.dumps(item, separators=(",", ":"), ensure_ascii=False) for item in vulnerability_document.get("findings", [])],
                "package_query_outcomes": [json.dumps(item, separators=(",", ":"), ensure_ascii=False) for item in vulnerability_document.get("package_query_outcomes", [])],
                "unmatched_observations": [json.dumps(item, separators=(",", ":"), ensure_ascii=False) for item in vulnerability_document.get("unmatched_observations", [])],
            }
            refresh_dashboard_inventory_read_model(conn, assessment_id, read_model_arrays, inventory_document, vulnerability_document)
    return {"assessment_id":assessment_id,"findings_ingested":len(findings),
            "canonical_packages": len(inventory_document["canonical_packages"]) if inventory_document else 0,
            "vulnerability_matches": len(vulnerability_document["findings"]) if vulnerability_document else 0,
            **impact_stats,"duplicate":False,"status":"ingested"}



@app.post("/api/assessments/ingest/github/chunk")
async def ingest_assessment_chunk(request: Request):
    """Stage a bounded package/finding slice for a unified assessment."""
    _verify_graph_ingest_token(request)
    envelope = await _read_bounded_json(request, 8 * 1024 * 1024)
    assessment_id = str(envelope.get("assessment_id") or "").strip()
    source_commit = str(envelope.get("source_commit") or "").strip()
    product = str(envelope.get("product") or "").strip()
    index, total = envelope.get("chunk_index"), envelope.get("total_chunks")
    metadata, records = envelope.get("metadata"), envelope.get("records")
    if not assessment_id or len(assessment_id) > 120:
        raise HTTPException(400, "assessment_id is required")
    if len(source_commit) not in (40, 64) or any(x not in "0123456789abcdefABCDEF" for x in source_commit):
        raise HTTPException(400, "source_commit must be a hexadecimal commit")
    if not product or not isinstance(metadata, dict) or not isinstance(records, dict):
        raise HTTPException(400, "product, metadata and records are required")
    if not isinstance(index, int) or not isinstance(total, int) or total < 1 or total > 2000 or index < 0 or index >= total:
        raise HTTPException(400, "Invalid chunk_index or total_chunks")
    for key in ("canonical_packages", "package_observations", "package_module_associations",
                "findings", "package_query_outcomes", "unmatched_observations"):
        if not isinstance(records.get(key, []), list):
            raise HTTPException(400, f"records.{key} must be an array")
    if index == 0:
        for key in ("inventory_metadata", "assessment_metadata"):
            if not isinstance(metadata.get(key), dict):
                raise HTTPException(400, f"metadata.{key} is required in chunk zero")
    provenance = metadata.get("source_provenance") or {}
    if provenance:
        _validated_assessment_provenance(provenance)
    packed_metadata = json.dumps(metadata, separators=(",", ":"), sort_keys=True)
    packed_records = json.dumps(records, separators=(",", ":"), ensure_ascii=False)
    with database() as conn:
        prior = conn.execute(text("""SELECT total_chunks,source_commit,product,metadata,records
            FROM assessment_upload_chunks WHERE assessment_id=:id AND chunk_index=:idx"""),
            {"id": assessment_id, "idx": index}).fetchone()
        if prior:
            if prior[0] == total and prior[1] == source_commit and prior[2] == product and prior[3] == packed_metadata and prior[4] == packed_records:
                return {"assessment_id": assessment_id, "chunk_index": index, "duplicate": True, "status": "staged"}
            raise HTTPException(409, "Chunk index already exists with different content")
        existing = conn.execute(text("""SELECT total_chunks,source_commit,product,metadata
            FROM assessment_upload_chunks WHERE assessment_id=:id LIMIT 1"""), {"id": assessment_id}).fetchone()
        if existing and (existing[0] != total or existing[1] != source_commit or existing[2] != product):
            raise HTTPException(409, "Chunk metadata does not match this assessment upload")
        conn.execute(text("""INSERT INTO assessment_upload_chunks
            (assessment_id,chunk_index,total_chunks,source_commit,product,metadata,records)
            VALUES (:id,:idx,:total,:commit,:product,:metadata,:records)"""),
            {"id": assessment_id, "idx": index, "total": total, "commit": source_commit,
             "product": product, "metadata": packed_metadata, "records": packed_records})
        received = conn.execute(text("SELECT COUNT(*) FROM assessment_upload_chunks WHERE assessment_id=:id"),
                                {"id": assessment_id}).scalar_one()
    return {"assessment_id": assessment_id, "chunk_index": index, "received_chunks": received,
            "total_chunks": total, "status": "staged"}


@app.post("/api/assessments/ingest/github/finalize")
async def finalize_assessment_upload(request: Request):
    """Validate staged records and atomically publish inventory and vulnerability assessment.

    Decode one staged chunk at a time. Keep the large inventory collections as
    compact JSON fragments rather than retaining every record as a Python dict.
    The transaction keeps staged chunks available if validation or publication
    fails; successful publication and staging cleanup commit together.
    """
    _verify_graph_ingest_token(request)
    envelope = await _read_bounded_json(request, 1024 * 1024)
    assessment_id = str(envelope.get("assessment_id") or "").strip()
    expected_chunks = envelope.get("expected_chunks")
    expected_packages = envelope.get("expected_packages")
    expected_outcomes = envelope.get("expected_outcomes")
    if not assessment_id or not isinstance(expected_chunks, int) or expected_chunks < 1:
        raise HTTPException(400, "assessment_id and positive expected_chunks are required")
    if not isinstance(expected_packages, int) or not isinstance(expected_outcomes, int) or expected_packages != expected_outcomes:
        raise HTTPException(400, "expected package and outcome counts must match")

    array_fields = {
        "canonical_packages": [],
        "package_observations": [],
        "package_module_associations": [],
        "findings": [],
        "package_query_outcomes": [],
        "unmatched_observations": [],
    }
    package_ids, outcome_ids = set(), set()
    referenced_package_ids = set()
    counts = {key: 0 for key in array_fields}
    source_commit = product = metadata_json = None

    with database() as conn:
        published = conn.execute(text("""SELECT source_commit,product FROM assessment_inventory
            WHERE assessment_id=:id"""), {"id": assessment_id}).first()
        if published:
            return {"assessment_id": assessment_id, "status": "already_ingested",
                    "duplicate": True, "source_commit": published[0], "product": published[1]}
        # Stream rows from the database instead of fetchall(), which retained all
        # 22+ JSON payload strings while the decoded Python collections grew.
        chunk_query = text("""SELECT chunk_index,total_chunks,source_commit,product,metadata,records
            FROM assessment_upload_chunks WHERE assessment_id=:id ORDER BY chunk_index""").execution_options(
                stream_results=True, yield_per=1
            )
        # Keep streaming options on this SELECT only. Applying them to the
        # Connection also affects later UPDATE/INSERT statements and makes
        # psycopg try to declare a server-side cursor for those writes.
        rows = conn.execute(chunk_query, {"id": assessment_id})
        received = 0
        for row in rows:
            if received == 0:
                source_commit, product, metadata_json = row[2], row[3], row[4]
            if (row[0] != received or row[1] != expected_chunks or row[2] != source_commit
                    or row[3] != product or row[4] != metadata_json):
                raise HTTPException(409, "Assessment chunks have inconsistent indexes or metadata")
            try:
                part = json.loads(row[5])
            except (TypeError, json.JSONDecodeError) as exc:
                raise HTTPException(422, f"Assessment chunk {row[0]} contains invalid records JSON") from exc
            if not isinstance(part, dict):
                raise HTTPException(422, f"Assessment chunk {row[0]} records must be an object")
            for key, fragments in array_fields.items():
                items = part.get(key, [])
                if not isinstance(items, list):
                    raise HTTPException(422, f"Staged records.{key} must be an array")
                for item in items:
                    if not isinstance(item, dict):
                        raise HTTPException(422, f"Staged records.{key} entries must be objects")
                    fragments.append(json.dumps(item, separators=(",", ":"), ensure_ascii=False))
                    counts[key] += 1
                    package_id = item.get("package_id")
                    if key in {"canonical_packages", "package_query_outcomes",
                               "package_observations", "package_module_associations", "findings"}:
                        if not isinstance(package_id, str) or not package_id:
                            raise HTTPException(422, f"Staged records.{key} entries require a string package_id")
                    if key == "canonical_packages":
                        if package_id in package_ids:
                            raise HTTPException(422, "Canonical package IDs must be present and unique")
                        package_ids.add(package_id)
                    elif key == "package_query_outcomes":
                        if not package_id or package_id in outcome_ids:
                            raise HTTPException(422, "OSV outcome package IDs must be present and unique")
                        outcome_ids.add(package_id)
                    elif key in {"package_observations", "package_module_associations", "findings"}:
                        referenced_package_ids.add(package_id)
            received += 1

        # Release the server-side cursor before issuing any writes on this
        # connection (register_state update, assessment publication, cleanup).
        rows.close()

        if received != expected_chunks:
            raise HTTPException(409, f"Assessment upload incomplete: received {received} of {expected_chunks} chunks")
        if source_commit is None or metadata_json is None:
            raise HTTPException(409, "Assessment upload contains no staged chunks")
        if counts["canonical_packages"] != expected_packages or counts["package_query_outcomes"] != expected_outcomes:
            raise HTTPException(409, "Staged package/outcome counts do not match expected totals")
        if package_ids != outcome_ids:
            raise HTTPException(422, "Canonical packages and OSV outcomes must have identical unique package IDs")
        if not referenced_package_ids.issubset(package_ids):
            raise HTTPException(422, "An observation, association or finding references an unknown package")

        try:
            metadata = json.loads(metadata_json)
            inv_meta = metadata["inventory_metadata"]
            assess_meta = metadata["assessment_metadata"]
            if not isinstance(inv_meta, dict) or not isinstance(assess_meta, dict):
                raise ValueError("inventory_metadata and assessment_metadata must be objects")
        except (TypeError, KeyError, json.JSONDecodeError, ValueError) as exc:
            raise HTTPException(422, "Assessment chunk metadata is invalid") from exc

        # Parse only the findings collection needed by the existing finding
        # lifecycle engine. The other five collections remain compact JSON.
        findings = json.loads("[" + ",".join(array_fields["findings"]) + "]")
        assessment = {
            **assess_meta,
            "assessment_id": assessment_id,
            "source_commit": source_commit,
            "findings": findings,
            "package_query_outcomes": None,
            "unmatched_observations": None,
        }
        inventory = {
            **inv_meta,
            "assessment_id": assessment_id,
            "source_commit": source_commit,
            "canonical_packages": None,
            "package_observations": None,
            "package_module_associations": None,
        }

        def encode_document(base: dict, raw_arrays: dict[str, list[str]]) -> str:
            # Compose JSON with already-encoded array members. This avoids
            # materializing a second object graph for the complete documents.
            fields = [
                json.dumps(key, ensure_ascii=False) + ":" +
                json.dumps(value, separators=(",", ":"), ensure_ascii=False)
                for key, value in base.items()
                if key not in raw_arrays
            ]
            for key, fragments in raw_arrays.items():
                fields.append(json.dumps(key) + ":[" + ",".join(fragments) + "]")
            return "{" + ",".join(fields) + "}"

        inventory_json = encode_document(inventory, {
            "canonical_packages": array_fields["canonical_packages"],
            "package_observations": array_fields["package_observations"],
            "package_module_associations": array_fields["package_module_associations"],
        })
        assessment_json = encode_document(assessment, {
            "findings": array_fields["findings"],
            "package_query_outcomes": array_fields["package_query_outcomes"],
            "unmatched_observations": array_fields["unmatched_observations"],
        })
        findings_document = {
            "normalisation_method": "canonical-inventory-direct-osv-version-assessment",
            "summary": assess_meta.get("summary", {}),
            "findings": findings,
        }

        state = read_state(conn, lock=True)
        if any(item.get("assessment_id") == assessment_id for item in state["assessment_history"]):
            raise HTTPException(409, "Assessment ID has already been finalized")
        try:
            ingest_observations(state, findings_document, assessment_id, source_commit)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        state["assessment_history"][-1]["product"] = product
        try:
            _attach_assessment_provenance(state, assessment_id, metadata.get("source_provenance") or {})
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        write_state(conn, state)
        conn.execute(text("""INSERT INTO assessment_inventory
            (assessment_id,source_commit,product,inventory_document,vulnerability_document)
            VALUES (:id,:commit,:product,:inventory,:vulnerabilities)"""),
            {"id": assessment_id, "commit": source_commit, "product": product,
             "inventory": inventory_json, "vulnerabilities": assessment_json})
        refresh_dashboard_inventory_read_model(conn, assessment_id, array_fields, inv_meta, assess_meta)
        conn.execute(text("DELETE FROM assessment_upload_chunks WHERE assessment_id=:id"), {"id": assessment_id})

    return {
        "assessment_id": assessment_id, "status": "ingested",
        "canonical_packages": counts["canonical_packages"],
        "query_outcomes": counts["package_query_outcomes"],
        "findings": counts["findings"],
        "observations": counts["package_observations"],
        "module_associations": counts["package_module_associations"],
    }


@app.get("/api/assessments/{assessment_id}/inventory/summary")
def assessment_inventory_summary(assessment_id: str, user: str = Depends(current_user)):
    """Return overview counts without loading package arrays or dependency graphs."""
    with database() as conn:
        if not IS_POSTGRES:
            # SQLite is retained for lightweight development/test fixtures.
            row = conn.execute(text("SELECT source_commit,product,inventory_document,vulnerability_document,created_at FROM assessment_inventory WHERE assessment_id=:id"), {"id": assessment_id}).first()
            if row is None:
                raise HTTPException(404, "Canonical inventory is unavailable for this assessment.")
            inventory, vulnerabilities = json.loads(row[2]), json.loads(row[3])
            packages = inventory.get("canonical_packages", [])
            vsummary = vulnerabilities.get("summary", {})
            counts = vsummary.get("query_status_counts", {})
            matched = vsummary.get("packages_with_matches", 0)
            summary = {"no_matching_advisories": max(0, counts.get("queried", 0)-matched), "advisory_matches": matched, "omitted_dependency": counts.get("omitted_dependency", 0), "identity_unresolved": counts.get("identity_unresolved", 0), "unsupported": counts.get("not_supported", 0), "query_failed": counts.get("query_failed", 0), "assessment_unavailable": max(0, len(packages)-sum(counts.values())), "matched_package_advisory_pairs": vsummary.get("matched_package_advisory_pairs", 0), "version_assessment_counts": vsummary.get("version_assessment_counts", {})}
            return {
                "assessment_id": assessment_id, "source_commit": row[0], "product": row[1],
                "created_at": str(row[4]), "summary": inventory.get("summary", {}),
                "vulnerability_summary": vsummary, "semantics": vulnerabilities.get("semantics", {}),
                "package_total": len(packages),
                "unmatched_observation_total": len(vulnerabilities.get("unmatched_observations", [])),
                "outcome_summary": summary,
            }
        row = conn.execute(text("""
            SELECT a.source_commit,a.product,a.created_at,m.inventory_summary,
                   m.vulnerability_summary,m.semantics,m.package_total,
                   jsonb_array_length(m.unmatched_observations)
            FROM assessment_inventory a
            JOIN dashboard_inventory_meta m USING (assessment_id)
            WHERE a.assessment_id=:id
        """), {"id": assessment_id}).first()
        if row is None:
            exists = conn.execute(text("SELECT 1 FROM assessment_inventory WHERE assessment_id=:id"),
                                  {"id": assessment_id}).first()
            if exists:
                raise HTTPException(503, "Inventory read model has not been backfilled for this assessment.")
            raise HTTPException(404, "Canonical inventory is unavailable for this assessment.")
    inventory_summary = row[3] if isinstance(row[3], dict) else json.loads(row[3] or "{}")
    vulnerability_summary = row[4] if isinstance(row[4], dict) else json.loads(row[4] or "{}")
    semantics = row[5] if isinstance(row[5], dict) else json.loads(row[5] or "{}")
    counts = vulnerability_summary.get("query_status_counts", {})
    matched = vulnerability_summary.get("packages_with_matches", 0)
    outcome_summary = {"no_matching_advisories": max(0, counts.get("queried", 0)-matched), "advisory_matches": matched, "omitted_dependency": counts.get("omitted_dependency", 0), "identity_unresolved": counts.get("identity_unresolved", 0), "unsupported": counts.get("not_supported", 0), "query_failed": counts.get("query_failed", 0), "assessment_unavailable": max(0, row[7] and row[6]-sum(counts.values()) or row[6]-sum(counts.values())), "matched_package_advisory_pairs": vulnerability_summary.get("matched_package_advisory_pairs", 0), "version_assessment_counts": vulnerability_summary.get("version_assessment_counts", {})}
    return {"assessment_id": assessment_id, "source_commit": row[0], "product": row[1], "created_at": str(row[2]), "summary": inventory_summary, "vulnerability_summary": vulnerability_summary, "semantics": semantics, "package_total": row[6], "unmatched_observation_total": row[7], "outcome_summary": outcome_summary}

@app.get("/api/assessments/{assessment_id}/inventory")
def assessment_inventory(assessment_id: str, q: str = "", outcome: str = "", offset: int = 0, limit: int = 100,
                         user: str = Depends(current_user)):
    """Return a bounded canonical package page with attached OSV and Maven evidence."""
    if offset < 0 or limit < 1 or limit > 250:
        raise HTTPException(400, "Use offset >= 0 and limit between 1 and 250")
    if IS_POSTGRES:
        with database() as conn:
            return inventory_page(conn, assessment_id, q, outcome, offset, limit)
    with database() as conn:
        row = conn.execute(text("""
            SELECT source_commit, product, inventory_document, vulnerability_document, created_at
            FROM assessment_inventory WHERE assessment_id=:id
        """), {"id": assessment_id}).first()
    if row is None:
        raise HTTPException(404, "Canonical inventory is unavailable for this assessment. Run a new unified assessment.")
    inventory = json.loads(row[2])
    vulnerabilities = json.loads(row[3])
    packages = inventory.get("canonical_packages", [])
    observations = inventory.get("package_observations", [])
    associations = inventory.get("package_module_associations", [])
    findings = vulnerabilities.get("findings", [])
    query_outcomes = vulnerabilities.get("package_query_outcomes", [])
    findings_by_package = {}
    for finding in findings:
        findings_by_package.setdefault(finding.get("package_id"), []).append(finding)
    outcomes_by_package = {
        item.get("package_id"): item for item in query_outcomes
        if isinstance(item, dict) and item.get("package_id")
    }

    def package_outcome(package):
        package_id = package.get("package_id")
        query_result = outcomes_by_package.get(package_id, {})
        query_status = query_result.get("query_status")
        if query_status == "omitted_dependency":
            return "omitted_dependency"
        if query_status == "identity_unresolved":
            return "identity_unresolved"
        if query_status == "not_supported":
            return "unsupported"
        if query_status == "query_failed":
            return "query_failed"
        if query_status == "queried":
            return "advisory_matches" if findings_by_package.get(package_id) else "no_matching_advisories"
        return "assessment_unavailable"

    query = q.strip().lower()
    selected = [p for p in packages if (
        (not query or query in " ".join(
            str(p.get(k) or "") for k in ("name", "namespace", "version", "purl", "ecosystem")
        ).lower())
        and (not outcome or package_outcome(p) == outcome)
    )]
    selected.sort(key=lambda p: (str(p.get("name") or "").lower(),
                                 str(p.get("version") or ""), str(p.get("purl") or "")))
    page = selected[offset:offset + limit]
    page_ids = {p.get("package_id") for p in page}
    def group_by_package(collection):
        grouped = {}
        for item in collection:
            package_id = item.get("package_id")
            if package_id in page_ids:
                grouped.setdefault(package_id, []).append(item)
        return grouped
    with database() as conn:
        normalized_rows = conn.execute(text("SELECT ecosystem,graph_document FROM normalized_graph_snapshots WHERE assessment_id=:id"), {"id": assessment_id}).all()
    normalized_by_package = {}
    from collections import deque
    for ecosystem, raw_graph in normalized_rows:
        graph = json.loads(raw_graph)
        graph_nodes = {node["node_id"]: node for node in graph.get("nodes", [])}
        package_nodes = {}
        for node in graph.get("nodes", []):
            if node.get("canonical_package_id") in page_ids:
                package_nodes.setdefault(node["canonical_package_id"], set()).add(node["node_id"])
        for module in graph.get("modules", []):
            adjacency = {}
            for edge in graph.get("edges", []):
                if edge.get("resolution_status") != "selected":
                    continue
                selector = (edge.get("attributes") or {}).get("module_selector")
                if selector is not None and selector != module.get("module_path"):
                    continue
                adjacency.setdefault(edge["from_node_id"], []).append(edge["to_node_id"])
            for package_id, targets in package_nodes.items():
                queue = deque((root, [root]) for root in module.get("root_node_ids", []))
                paths, visited_depth = [], {}
                while queue and len(paths) < 5:
                    current, path = queue.popleft()
                    if current in visited_depth and visited_depth[current] < len(path):
                        continue
                    visited_depth[current] = len(path)
                    if current in targets:
                        paths.append([graph_nodes[nid].get("package_name") + "@" + str(graph_nodes[nid].get("version") or "") for nid in path])
                        continue
                    for nxt in sorted(set(adjacency.get(current, []))):
                        if nxt not in path:
                            queue.append((nxt, path + [nxt]))
                if paths:
                    normalized_by_package.setdefault(package_id, []).append({"ecosystem": ecosystem, "module_name": module.get("module_name"), "module_path": module.get("module_path"), "paths": paths})
    observation_map = group_by_package(observations)
    association_map = group_by_package(associations)
    finding_map = group_by_package(findings)
    enriched = []
    for package in page:
        item = dict(package)
        pid = package.get("package_id")
        item["observations"] = observation_map.get(pid, [])
        item["module_associations"] = association_map.get(pid, [])
        item["vulnerabilities"] = finding_map.get(pid, [])
        item["vulnerability_count"] = len(item["vulnerabilities"])
        item["module_count"] = len({x.get("module_selector") for x in item["module_associations"]})
        item["normalized_module_associations"] = normalized_by_package.get(pid, [])
        item["module_count"] = len({x.get("module_selector") for x in item["module_associations"]} | {x.get("module_path") for x in item["normalized_module_associations"]})
        query_result = outcomes_by_package.get(pid, {})
        item["assessment_status"] = package_outcome(package)
        item["query_status"] = query_result.get("query_status")
        item["query_reason"] = query_result.get("query_reason")
        item["advisory_ids"] = query_result.get("advisory_ids", [])
        item["advisory_retrieval_status"] = query_result.get("advisory_retrieval_status")
        enriched.append(item)

    query_counts = vulnerabilities.get("summary", {}).get("query_status_counts", {})
    packages_with_matches = vulnerabilities.get("summary", {}).get("packages_with_matches", 0)
    outcome_summary = {
        "no_matching_advisories": max(0, query_counts.get("queried", 0) - packages_with_matches),
        "advisory_matches": packages_with_matches,
        "identity_unresolved": query_counts.get("identity_unresolved", 0),
        "unsupported": query_counts.get("not_supported", 0),
        "query_failed": query_counts.get("query_failed", 0),
        "assessment_unavailable": max(0, len(packages) - sum(query_counts.values())),
        "matched_package_advisory_pairs": vulnerabilities.get("summary", {}).get("matched_package_advisory_pairs", 0),
        "version_assessment_counts": vulnerabilities.get("summary", {}).get("version_assessment_counts", {}),
    }
    return {
        "assessment_id": assessment_id, "source_commit": row[0], "product": row[1],
        "created_at": str(row[4]), "generation": inventory.get("generation", {}),
        "summary": inventory.get("summary", {}),
        "vulnerability_summary": vulnerabilities.get("summary", {}),
        "outcome_summary": outcome_summary,
        "semantics": vulnerabilities.get("semantics", {}),
        "package_total": len(packages), "filtered_total": len(selected),
        "offset": offset, "limit": limit, "packages": enriched,
        "unmatched_observations": vulnerabilities.get("unmatched_observations", []),
    }


@app.post("/api/assessments/ingest/evidence/github")
async def ingest_historical_evidence_from_github(request: Request):
    """Attach evidence from a retained workflow artifact to an existing assessment."""
    if not EOSA_INGEST_TOKEN:
        raise HTTPException(503, "Machine ingestion is not configured")
    scheme, _, credential = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not credential or not hmac.compare_digest(
        credential.encode("utf-8"), EOSA_INGEST_TOKEN.encode("utf-8")
    ):
        raise HTTPException(401, "Invalid ingestion credentials")
    limit = 25 * 1024 * 1024
    chunks, total = [], 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            raise HTTPException(413, "Assessment evidence payload exceeds 25 MiB")
        chunks.append(chunk)
    try:
        envelope = json.loads(b"".join(chunks).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(400, "Request body must be valid UTF-8 JSON") from exc
    if not isinstance(envelope, dict):
        raise HTTPException(400, "Expected a JSON object")
    assessment_id = str(envelope.get("assessment_id") or "").strip()
    source_commit = str(envelope.get("source_commit") or "").strip()
    product = str(envelope.get("product") or "").strip()
    evidence_document = envelope.get("evidence_document")
    if not assessment_id or len(assessment_id) > 120:
        raise HTTPException(400, "assessment_id is required")
    if len(source_commit) not in (40, 64) or any(c not in "0123456789abcdefABCDEF" for c in source_commit):
        raise HTTPException(400, "source_commit must be a 40- or 64-character hexadecimal commit")
    if not product or len(product) > 200 or not isinstance(evidence_document, dict):
        raise HTTPException(400, "product and evidence_document are required")
    for key in ("sbom", "reconciliation", "normalisation"):
        if not isinstance(evidence_document.get(key), dict):
            raise HTTPException(400, f"evidence_document.{key} must be an object")
    components = evidence_document["sbom"].get("components", [])
    if not isinstance(components, list) or len(components) > 250000:
        raise HTTPException(400, "SBOM components must be an array of at most 250000 entries")
    if any(not isinstance(item, dict) for item in components):
        raise HTTPException(400, "SBOM components must contain JSON objects")
    with database() as conn:
        # The canonical inventory row is written by assessment finalization.
        # Avoid loading/locking the legacy register_state JSON document (which
        # can be large) just to verify this assessment before attaching evidence.
        existing = conn.execute(text("""
            SELECT source_commit FROM assessment_inventory WHERE assessment_id=:id
        """), {"id": assessment_id}).first()
        if existing is None:
            raise HTTPException(404, "Assessment ID does not exist; historical evidence cannot create an assessment")
        if str(existing[0] or "").lower() != source_commit.lower():
            raise HTTPException(409, "Evidence source commit does not match the existing assessment")
        prior = conn.execute(text(
            "SELECT source_commit, evidence_document FROM assessment_evidence WHERE assessment_id=:id"
        ), {"id": assessment_id}).first()
        document = json.dumps(evidence_document, separators=(",", ":"), ensure_ascii=False)
        if prior and prior[0] != source_commit:
            raise HTTPException(409, "Stored evidence belongs to a different source commit")
        conn.execute(text("""
            INSERT INTO assessment_evidence(assessment_id,source_commit,product,evidence_document)
            VALUES (:id,:commit,:product,:document)
            ON CONFLICT (assessment_id) DO UPDATE SET
                source_commit=EXCLUDED.source_commit, product=EXCLUDED.product,
                evidence_document=EXCLUDED.evidence_document
        """), {"id": assessment_id, "commit": source_commit, "product": product, "document": document})
    return {"assessment_id": assessment_id, "source_commit": source_commit,
            "component_count": len(components), "status": "evidence_attached",
            "replaced_existing_evidence": bool(prior)}


@app.get("/api/assessments/{assessment_id}/evidence")
def assessment_evidence(assessment_id: str, q: str = "", offset: int = 0, limit: int = 100,
                        user: str = Depends(current_user)):
    """Return assessment evidence summary and a paginated Syft component inventory."""
    if offset < 0 or limit < 1 or limit > 250:
        raise HTTPException(400,"Use offset >= 0 and limit between 1 and 250")
    with database() as conn:
        row=conn.execute(text("SELECT source_commit,product,evidence_document,created_at FROM assessment_evidence WHERE assessment_id=:id"),{"id":assessment_id}).first()
    if row is None:
        raise HTTPException(404,"Assessment evidence is unavailable for this assessment. Run a new assessment after deploying evidence ingestion.")
    document=json.loads(row[2])
    sbom=document.get("sbom",{})
    components=sbom.get("components",[]) if isinstance(sbom,dict) else []
    query=q.strip().lower()
    selected=[item for item in components if isinstance(item,dict) and (not query or query in " ".join(str(item.get(k) or "") for k in ("name","version","purl","type","group")).lower())]
    selected.sort(key=lambda item:(str(item.get("name") or "").lower(),str(item.get("version") or "")))
    reconciliation=document.get("reconciliation",{})
    normalisation=document.get("normalisation",{})
    normalised_findings=normalisation.get("findings",[]) if isinstance(normalisation,dict) else []
    return {"assessment_id":assessment_id,"source_commit":row[0],"product":row[1],"created_at":str(row[3]),
            "sbom_metadata":{k:sbom.get(k) for k in ("bomFormat","specVersion","serialNumber","version") if k in sbom},
            "component_total":len(components),"component_offset":offset,"component_limit":limit,
            "components":selected[offset:offset+limit],
            "reconciliation":{"summary":reconciliation.get("summary",{}),"by_ecosystem":reconciliation.get("by_ecosystem",{})},
            "normalisation":{"normalisation_method":normalisation.get("normalisation_method"),
                "summary":normalisation.get("summary",{}),"findings":normalised_findings[:200]},
            "scanner_summary":document.get("scanner_summary",{})}


@app.get("/api/assessments/{assessment_id}/advisories")
def assessment_advisory_packages(assessment_id: str, q: str = "", outcome_filter: str = "all", offset: int = 0, limit: int = 100,
                                 user: str = Depends(current_user)):
    """List canonical packages with their retained raw OSV advisory counts."""
    if offset < 0 or limit < 1 or limit > 250:
        raise HTTPException(400, "Use offset >= 0 and limit between 1 and 250")
    if IS_POSTGRES:
        with database() as conn:
            return advisory_page(conn, assessment_id, q, outcome_filter, offset, limit)
    with database() as conn:
        inventory_row = conn.execute(text("""
            SELECT inventory_document FROM assessment_inventory WHERE assessment_id=:id
        """), {"id": assessment_id}).first()
        evidence_row = conn.execute(text("""
            SELECT source_commit, evidence_document FROM assessment_evidence WHERE assessment_id=:id
        """), {"id": assessment_id}).first()
    if inventory_row is None:
        raise HTTPException(404, "Canonical inventory is unavailable for this assessment")
    if evidence_row is None:
        raise HTTPException(404, "Raw OSV evidence is unavailable for this assessment")
    inventory = json.loads(inventory_row[0])
    evidence = json.loads(evidence_row[1])
    osv = evidence.get("osv_advisory_evidence") or {}
    results = osv.get("package_results") if isinstance(osv, dict) else None
    if not isinstance(results, list):
        raise HTTPException(404, "This assessment does not contain retained raw OSV package results")
    packages = {item.get("package_id"): item for item in inventory.get("canonical_packages", [])
                if isinstance(item, dict) and item.get("package_id")}
    outcomes = {item.get("package_id"): item for item in results
                if isinstance(item, dict) and item.get("package_id")}
    allowed_outcomes = {"all", "no_matching", "advisory_matches", "identity_unresolved", "unsupported", "query_failed"}
    if outcome_filter not in allowed_outcomes:
        raise HTTPException(400, "Unsupported assessment outcome filter")
    query = q.strip().lower()
    selected = []
    outcome_summary = {"no_matching": 0, "advisory_matches": 0, "identity_unresolved": 0, "unsupported": 0, "query_failed": 0}
    for package_id, package in packages.items():
        outcome = outcomes.get(package_id, {})
        raw_ids = outcome.get("advisory_ids") or []
        advisory_ids = list(dict.fromkeys(
            str(item.get("id")) if isinstance(item, dict) else str(item)
            for item in raw_ids
            if (item.get("id") if isinstance(item, dict) else item)
        )) or list(dict.fromkeys(
            str(item.get("id")) for item in (outcome.get("advisories") or [])
            if isinstance(item, dict) and item.get("id")
        ))
        query_status = outcome.get("query_status", "missing")
        if advisory_ids:
            category = "advisory_matches"
        elif query_status == "queried":
            category = "no_matching"
        elif query_status == "identity_unresolved":
            category = "identity_unresolved"
        elif query_status == "not_supported":
            category = "unsupported"
        else:
            category = "query_failed"
        outcome_summary[category] += 1
        searchable = " ".join(str(package.get(key) or "") for key in
                              ("name", "namespace", "version", "purl", "ecosystem"))
        if query and query not in searchable.lower():
            continue
        if outcome_filter != "all" and category != outcome_filter:
            continue
        selected.append({
            "package_id": package_id, "name": package.get("name"),
            "namespace": package.get("namespace"), "version": package.get("version"),
            "ecosystem": package.get("ecosystem"), "purl": package.get("purl"),
            "query_status": outcome.get("query_status", "missing"),
            "query_reason": outcome.get("reason"),
            "advisory_retrieval_status": outcome.get("advisory_retrieval_status"),
            # Count OSV matches independently from successful document retrieval.
            "advisory_ids": advisory_ids,
            "advisory_count": len(advisory_ids),
            "retrieved_advisory_count": len({
                str(item.get("id")) for item in (outcome.get("advisories") or [])
                if isinstance(item, dict) and item.get("id")
            }),
        })
    selected.sort(key=lambda item: (str(item.get("name") or "").lower(),
                                    str(item.get("version") or ""), item["package_id"]))
    return {
        "assessment_id": assessment_id, "source_commit": evidence_row[0],
        "package_total": len(packages), "filtered_total": len(selected),
        "outcome_summary": outcome_summary, "outcome_filter": outcome_filter,
        "offset": offset, "limit": limit, "packages": selected[offset:offset + limit],
    }


def _assessment_advisory_detail_payload(assessment_id: str, package_id: str, inventory: dict, vulnerabilities: dict, evidence: dict, source_commit: str):
    """Build one package's advisory detail from already-loaded assessment documents."""
    osv = evidence.get("osv_advisory_evidence") or {}
    results = osv.get("package_results") if isinstance(osv, dict) else None
    if not isinstance(results, list):
        raise HTTPException(404, "This assessment does not contain retained raw OSV package results")
    package = next((item for item in inventory.get("canonical_packages", [])
                    if isinstance(item, dict) and item.get("package_id") == package_id), None)
    if package is None:
        raise HTTPException(404, "Package does not belong to this assessment")
    outcome = next((item for item in results
                    if isinstance(item, dict) and item.get("package_id") == package_id), None)
    if outcome is None:
        raise HTTPException(404, "Raw OSV outcome is unavailable for this package")
    findings = [item for item in vulnerabilities.get("findings", [])
                if isinstance(item, dict) and item.get("package_id") == package_id]
    upgrade_guidance = {
        "status": "not_applicable", "installed_version": package.get("version"),
        "candidate_version": None, "reason": "No advisory version assessment requires an upgrade.",
    }
    affected_findings = [item for item in findings if item.get("version_status") == "affected"]
    uncertain_findings = [item for item in findings if item.get("version_status") in
                          {"range_undetermined", "identity_unresolved"}]
    if (outcome.get("query_status") != "queried"
            or outcome.get("advisory_retrieval_status") in {"partial", "failed"}):
        upgrade_guidance.update({
            "status": "requires_validation", "reason":
            "OSV query or advisory retrieval was incomplete; a reliable upgrade target cannot be derived.",
        })
    elif uncertain_findings:
        upgrade_guidance.update({
            "status": "requires_validation", "reason":
            "At least one matched advisory has an undetermined or unresolved version assessment.",
        })
    elif affected_findings:
        ecosystem = str(package.get("ecosystem") or "").lower()
        if ecosystem != "maven":
            upgrade_guidance.update({
                "status": "requires_validation", "reason":
                "Registry-backed candidate discovery is available for Maven and npm; use Version Intelligence to validate published releases and compare all affected advisory ranges.",
            })
        else:
            from scripts.vulnerability_applicability import maven_compare
            fixed_candidates = []
            missing_fix = []
            for finding in affected_findings:
                advisory = next((item for item in outcome.get("advisories", [])
                                 if isinstance(item, dict) and item.get("id") == finding.get("advisory_id")), None)
                full_name = ":".join(part for part in
                                     (str(package.get("namespace") or ""), str(package.get("name") or "")) if part)
                matching_records = []
                for affected_record in (advisory or {}).get("affected", []):
                    affected_package = affected_record.get("package") or {}
                    affected_name = str(affected_package.get("name") or "")
                    if (str(affected_package.get("ecosystem") or "").lower() == ecosystem
                            and affected_name in {str(package.get("name") or ""), full_name}):
                        matching_records.append(affected_record)
                fixed = [str(event["fixed"]) for record in matching_records
                         for version_range in (record.get("ranges") or [])
                         for event in (version_range.get("events") or [])
                         if isinstance(event, dict) and isinstance(event.get("fixed"), str) and event["fixed"]]
                if fixed:
                    fixed_candidates.extend(fixed)
                else:
                    missing_fix.append(finding.get("advisory_id"))
            if missing_fix or not fixed_candidates:
                upgrade_guidance.update({
                    "status": "no_fixed_version", "reason":
                    "OSV did not provide a fixed event for every advisory affecting this installed version.",
                    "advisories_without_fixed_event": missing_fix,
                })
            else:
                candidate = fixed_candidates[0]
                comparable = True
                for version in fixed_candidates[1:]:
                    comparison = maven_compare(version, candidate)
                    if comparison is None:
                        comparable = False
                        break
                    if comparison > 0:
                        candidate = version
                if comparable:
                    upgrade_guidance.update({
                        "status": "candidate_identified", "candidate_version": candidate,
                        "reason": "Highest OSV fixed-event boundary across the matched advisories assessed as affected. Validate compatibility and rerun assessment after upgrading.",
                        "advisory_count": len(affected_findings),
                    })
                else:
                    upgrade_guidance.update({
                        "status": "requires_validation", "reason":
                        "OSV fixed-event versions could not all be compared reliably.",
                    })
    normalized_advisories = []
    for advisory in outcome.get("advisories", []):
        if not isinstance(advisory, dict):
            continue
        normalized_advisories.append({**advisory, **severity_from_advisory(advisory)})
    return {
        "assessment_id": assessment_id, "source_commit": source_commit,
        "package": package, "query_status": outcome.get("query_status"),
        "query_reason": outcome.get("reason"),
        "advisory_retrieval_status": outcome.get("advisory_retrieval_status"),
        "advisory_fetch_failures": outcome.get("advisory_fetch_failures", []),
        "advisory_ids": list(dict.fromkeys(
            str(item.get("id")) if isinstance(item, dict) else str(item)
            for item in (outcome.get("advisory_ids") or [])
            if (item.get("id") if isinstance(item, dict) else item)
        )) or list(dict.fromkeys(
            str(item.get("id")) for item in (outcome.get("advisories") or [])
            if isinstance(item, dict) and item.get("id")
        )),
        "upgrade_guidance": upgrade_guidance,
        "advisories": normalized_advisories,
        "version_assessments": findings,
    }



@app.get("/api/assessments/{assessment_id}/advisories/detail")
def assessment_advisory_detail(assessment_id: str, package_id: str,
                               user: str = Depends(current_user)):
    """Return original OSV advisory JSON for one canonical package."""
    with database() as conn:
        inventory_row = conn.execute(text("""
            SELECT inventory_document, vulnerability_document
            FROM assessment_inventory WHERE assessment_id=:id
        """), {"id": assessment_id}).first()
        evidence_row = conn.execute(text("""
            SELECT source_commit, evidence_document FROM assessment_evidence WHERE assessment_id=:id
        """), {"id": assessment_id}).first()
    if inventory_row is None or evidence_row is None:
        raise HTTPException(404, "Assessment inventory or raw OSV evidence is unavailable")
    return _assessment_advisory_detail_payload(
        assessment_id, package_id, json.loads(inventory_row[0]),
        json.loads(inventory_row[1]), json.loads(evidence_row[1]), evidence_row[0]
    )


@app.get("/api/assessments/{assessment_id}/advisories/details")
def assessment_advisory_details(assessment_id: str, package_ids: str,
                                user: str = Depends(current_user)):
    """Return multiple package advisory details while loading large evidence documents only once."""
    ids = list(dict.fromkeys(item.strip() for item in package_ids.split(",") if item.strip()))
    if not ids or len(ids) > 100:
        raise HTTPException(400, "Provide between 1 and 100 package_ids")
    with database() as conn:
        inventory_row = conn.execute(text("""
            SELECT inventory_document, vulnerability_document
            FROM assessment_inventory WHERE assessment_id=:id
        """), {"id": assessment_id}).first()
        evidence_row = conn.execute(text("""
            SELECT source_commit, evidence_document FROM assessment_evidence WHERE assessment_id=:id
        """), {"id": assessment_id}).first()
    if inventory_row is None or evidence_row is None:
        raise HTTPException(404, "Assessment inventory or raw OSV evidence is unavailable")
    inventory = json.loads(inventory_row[0])
    vulnerabilities = json.loads(inventory_row[1])
    evidence = json.loads(evidence_row[1])
    details = {}
    for package_id in ids:
        try:
            details[package_id] = _assessment_advisory_detail_payload(
                assessment_id, package_id, inventory, vulnerabilities, evidence, evidence_row[0]
            )
        except HTTPException as exc:
            details[package_id] = {"detail_error": exc.detail}
    return {"assessment_id": assessment_id, "details": details}


@app.get("/api/assessments/{assessment_id}/packages/{package_id}/dependency-paths")
def assessment_package_dependency_paths(assessment_id: str, package_id: str,
                                        user: str = Depends(current_user)):
    """Return precomputed, commit-pinned dependency-path evidence."""
    if not IS_POSTGRES:
        raise HTTPException(503, "Dependency-path read model requires PostgreSQL.")
    with database() as conn:
        row = conn.execute(text("""
            SELECT p.source_commit,p.payload,a.source_commit
            FROM dependency_path_read_model p
            JOIN assessment_inventory a USING (assessment_id)
            WHERE p.assessment_id=:assessment AND p.package_id=:package
        """), {"assessment": assessment_id, "package": package_id}).first()
        if row is None:
            exists = conn.execute(text("""
                SELECT 1 FROM dashboard_inventory_packages
                WHERE assessment_id=:assessment AND package_id=:package
            """), {"assessment": assessment_id, "package": package_id}).first()
            if not exists:
                assessment = conn.execute(text(
                    "SELECT 1 FROM assessment_inventory WHERE assessment_id=:id"
                ), {"id": assessment_id}).first()
                if not assessment:
                    raise HTTPException(404, "Canonical inventory is unavailable for this assessment")
                raise HTTPException(404, "Package identity was not found in this assessment inventory")
            raise HTTPException(503, "Dependency-path read model is not ready; graph publication may still be in progress.")
        if str(row[0]).lower() != str(row[2]).lower():
            raise HTTPException(409, "Dependency-path read model source commit differs from assessment inventory")
        return row[1] if isinstance(row[1], dict) else json.loads(row[1])


@app.get("/api/assessments/{assessment_id}/packages/{package_id}/version-intelligence")
def assessment_package_version_intelligence(assessment_id: str, package_id: str,
                                            user: str = Depends(current_user)):
    """Discover registry-published upgrade candidates for an affected canonical package."""
    with database() as conn:
        inventory_row = conn.execute(text("""
            SELECT inventory_document, vulnerability_document
            FROM assessment_inventory WHERE assessment_id=:id
        """), {"id": assessment_id}).first()
        evidence_row = conn.execute(text("""
            SELECT source_commit, evidence_document FROM assessment_evidence WHERE assessment_id=:id
        """), {"id": assessment_id}).first()
    if inventory_row is None or evidence_row is None:
        raise HTTPException(404, "Assessment inventory or raw OSV evidence is unavailable")

    inventory = json.loads(inventory_row[0])
    vulnerabilities = json.loads(inventory_row[1])
    evidence = json.loads(evidence_row[1])
    detail = _assessment_advisory_detail_payload(
        assessment_id, package_id, inventory, vulnerabilities, evidence, evidence_row[0]
    )
    findings = detail.get("version_assessments") or []
    affected_ids = {
        str(item.get("advisory_id")) for item in findings
        if item.get("version_status") == "affected" and item.get("advisory_id")
    }
    uncertain = [
        item for item in findings
        if item.get("version_status") in {"range_undetermined", "identity_unresolved"}
    ]
    if detail.get("query_status") != "queried" or detail.get("advisory_retrieval_status") in {"partial", "failed"}:
        return {
            "assessment_id": assessment_id, "source_commit": evidence_row[0],
            "package_id": package_id, "status": "requires_complete_assessment",
            "candidates": [], "package": detail.get("package"), "ecosystem": detail.get("package", {}).get("ecosystem"),
            "version_assessments": findings, "advisory_ids": sorted(affected_ids),
            "registry_status": "not_queried", "reason": "OSV query or advisory retrieval is incomplete.",
        }
    if uncertain:
        return {
            "assessment_id": assessment_id, "source_commit": evidence_row[0],
            "package_id": package_id, "status": "requires_version_assessment",
            "candidates": [], "package": detail.get("package"), "ecosystem": detail.get("package", {}).get("ecosystem"),
            "version_assessments": findings, "advisory_ids": sorted(affected_ids),
            "registry_status": "not_queried", "reason": "At least one matching advisory has an undetermined or unresolved version assessment. Candidate comparison is held until every matched advisory can be evaluated.",
        }
    if not affected_ids:
        return {
            "assessment_id": assessment_id, "source_commit": evidence_row[0],
            "package_id": package_id, "status": "no_affected_advisories",
            "candidates": [], "package": detail.get("package"), "ecosystem": detail.get("package", {}).get("ecosystem"),
            "version_assessments": findings, "advisory_ids": sorted(affected_ids),
            "registry_status": "not_queried", "reason": "No advisory is currently assessed as affecting the installed version.",
        }

    advisories = [
        item for item in detail.get("advisories") or []
        if isinstance(item, dict) and str(item.get("id")) in affected_ids
    ]
    from scripts.remediation.version_intelligence import analyze_version_candidates
    result = analyze_version_candidates(detail["package"], advisories)
    result.update({
        "assessment_id": assessment_id,
        "source_commit": evidence_row[0],
        "package_id": package_id,
        "advisory_ids": sorted(affected_ids),
    })
    return result




class CompatibilityJobRequest(BaseModel):
    candidate_version: str = Field(min_length=1, max_length=200)


class CompatibilityResultRequest(BaseModel):
    candidate_version: str = Field(min_length=1, max_length=200)
    source_commit: str = Field(min_length=40, max_length=64)
    checks: dict[str, Any]
    evidence: dict[str, Any] = Field(default_factory=dict)
    remediation_patch: str = Field(default="", max_length=4 * 1024 * 1024)


class CompatibilityWorkflowStartRequest(BaseModel):
    run_id: str = Field(pattern=r"^[0-9]{1,20}$")
    run_attempt: str = Field(default="1", pattern=r"^[0-9]{1,5}$")
    run_url: str = Field(min_length=20, max_length=500)


def _build_graph_explorer_dependency_context(
    assessment_id: str, package_id: str, package_purl: str,
    module_associations: list[dict], source_commit: str, conn,
    related_version_associations: list[dict] | None = None,
) -> dict:
    """Build remediation evidence from canonical inventory, enriched by Graph Explorer paths."""
    graph_row = conn.execute(text(
        "SELECT source_commit FROM graph_snapshots WHERE assessment_id=:id"
    ), {"id": assessment_id}).first()
    if graph_row is None:
        raise LookupError("Graph Explorer snapshot is unavailable")
    graph_commit = str(graph_row[0] or "")
    if graph_commit.lower() != source_commit.lower():
        raise HTTPException(409, "Graph Explorer snapshot commit differs from assessment source commit")

    context = {
        "assessment_id": assessment_id, "package_id": package_id, "purl": package_purl,
        "module_associations": module_associations,
        "selected_paths": [], "associated_occurrences": [],
        "related_version_occurrences": [],
        "graph_sources": [{"source": "dependency_graph_explorer", "source_commit": graph_commit}],
        "path_enumeration": {
            "complete": True, "truncated": False, "missing_occurrences": 0,
            "occurrences_seen": 0, "max_paths_per_occurrence": 100,
            "max_total_occurrences": 500,
        },
    }
    metadata = context["path_enumeration"]
    for association in module_associations:
        record = association.get("record") or {}
        selector = str(association.get("module_selector") or record.get("module_selector") or "").strip()
        if not selector:
            metadata["missing_occurrences"] += 1
            metadata["complete"] = False
            continue
        module = _dependency_module(assessment_id, selector, conn)
        # Capture the assessment's immutable resolved graph as the worker baseline.
        # The worker must not rerun Maven against the original source merely to
        # reconstruct evidence that already belongs to this assessment.
        baseline_nodes = []
        baseline_unmapped = 0
        for baseline_node in module.get("nodes", []):
            if not isinstance(baseline_node, dict):
                continue
            baseline_purl = str(baseline_node.get("purl") or "")
            baseline_version = str(baseline_node.get("version") or "")
            if baseline_purl and baseline_version:
                if "@" not in baseline_purl:
                    baseline_purl += "@" + baseline_version
                baseline_nodes.append({"purl": baseline_purl, "version": baseline_version})
            else:
                coordinate = str(baseline_node.get("coordinate") or "")
                parts = coordinate.split(":")
                if len(parts) in (5, 6):
                    group, artifact = parts[0], parts[1]
                    version_value = parts[-2]
                    if group and artifact and version_value:
                        from urllib.parse import quote
                        baseline_nodes.append({
                            "purl": "pkg:maven/" + quote(group, safe="") + "/" + quote(artifact, safe="") + "@" + quote(version_value, safe=""),
                            "version": version_value,
                        })
                    else:
                        baseline_unmapped += 1
                elif baseline_node.get("purl") or baseline_node.get("package_name"):
                    baseline_unmapped += 1
        context.setdefault("baseline_graphs", {})[selector] = {
            "components": sorted({(item["purl"], item["version"]) for item in baseline_nodes}),
            "node_count": len(module.get("nodes", [])),
            "mapped_component_count": len(baseline_nodes),
            "unmapped_dependency_count": baseline_unmapped,
            "source_commit": graph_commit,
        }
        nodes = {str(node.get("coordinate")): node for node in module.get("nodes", [])
                 if isinstance(node, dict) and node.get("coordinate")}
        targets = [
            coordinate for coordinate, node in nodes.items()
            if str(node.get("canonical_package_id") or "") == package_id
            or str(node.get("purl") or "") == package_purl
        ]
        if not targets and record.get("edge_to"):
            edge_target = str(record.get("edge_to"))
            if edge_target in nodes:
                targets = [edge_target]
        if not targets:
            metadata["missing_occurrences"] += 1
            metadata["complete"] = False
            continue

        matched_occurrences = []
        for coordinate in sorted(set(targets)):
            result = _dependency_occurrence_paths(module, coordinate, 100)
            if result.get("truncated"):
                metadata["truncated"] = True
                metadata["complete"] = False
            for occurrence in result.get("occurrences", []):
                expected_index = record.get("occurrence_index")
                if expected_index is not None and occurrence.get("occurrence_index") is not None:
                    if str(expected_index) != str(occurrence.get("occurrence_index")):
                        continue
                expected_from = str(record.get("edge_from") or "")
                expected_to = str(record.get("edge_to") or "")
                if expected_from and str(occurrence.get("from") or "") != expected_from:
                    continue
                if expected_to and str(occurrence.get("to") or "") != expected_to:
                    continue
                matched_occurrences.append((coordinate, occurrence))
        if not matched_occurrences:
            metadata["missing_occurrences"] += 1
            metadata["complete"] = False
            continue

        for coordinate, occurrence in matched_occurrences:
            status = str(occurrence.get("resolution_status") or record.get("resolution_status") or "unknown")
            paths = occurrence.get("paths") or []
            if not paths:
                metadata["missing_occurrences"] += 1
                metadata["complete"] = False
                continue
            for path_coordinates in paths:
                path_nodes = []
                for path_coordinate in path_coordinates:
                    node = nodes.get(str(path_coordinate))
                    if node is None:
                        metadata["missing_occurrences"] += 1
                        metadata["complete"] = False
                        path_nodes = []
                        break
                    is_target = str(path_coordinate) == coordinate
                    path_nodes.append({
                        "node_id": node.get("node_id"),
                        "purl": node.get("purl") or (package_purl if is_target else None),
                        "canonical_package_id": node.get("canonical_package_id") or (package_id if is_target else None),
                        "package_name": node.get("package_name") or node.get("artifact_id") or node.get("coordinate"),
                        "version": node.get("version"),
                        "attributes": node.get("attributes") or {},
                        "coordinate": node.get("coordinate"),
                    })
                if not path_nodes:
                    continue
                item = {
                    "ecosystem": str(record.get("ecosystem") or "maven").lower(),
                    "association": record, "module_selector": selector,
                    "module_id": association.get("module_id"),
                    "module_name": module.get("module") or association.get("module_name"),
                    "module_path": selector,
                    "occurrence_index": occurrence.get("occurrence_index"),
                    "dependency_path_reference": record.get("dependency_path_reference"),
                    "resolution_status": status,
                    "omission_reason": occurrence.get("omission_reason") or record.get("omission_reason"),
                    "edge_id": occurrence.get("edge_id"),
                    "edge_from": occurrence.get("from"), "edge_to": occurrence.get("to"),
                    "scope": occurrence.get("scope") or related_record.get("scope") or (related_record.get("attributes") or {}).get("scope"),
                    "nodes": path_nodes,
                }
                context["associated_occurrences"].append(item)
                metadata["occurrences_seen"] += 1
                if status == "selected":
                    context["selected_paths"].append({
                        "ecosystem": item["ecosystem"], "module_id": item["module_id"],
                        "module_name": item["module_name"], "module_path": selector,
                        "nodes": path_nodes,
                    })
                if metadata["occurrences_seen"] >= metadata["max_total_occurrences"]:
                    metadata["truncated"] = True
                    metadata["complete"] = False
                    break
    # Canonical inventory defines related package identities and their module associations.
    # The graph is used only to enrich those canonical associations with paths and resolution.
    related_seen = set()
    for related_association in related_version_associations or []:
        related_record = related_association.get("record") or {}
        selector = str(
            related_association.get("module_selector")
            or related_record.get("module_selector") or ""
        ).strip()
        related_package_id = str(related_association.get("package_id") or "")
        related_purl = str(related_association.get("purl") or "")
        if not selector or not related_package_id or not related_purl:
            metadata["missing_occurrences"] += 1
            metadata["complete"] = False
            continue

        module = _dependency_module(assessment_id, selector, conn)
        nodes = {
            str(node.get("coordinate")): node
            for node in module.get("nodes", [])
            if isinstance(node, dict) and node.get("coordinate")
        }
        related_coordinates = [
            coordinate for coordinate, node in nodes.items()
            if str(node.get("canonical_package_id") or "") == related_package_id
            or str(node.get("purl") or "") == related_purl
        ]
        # Canonical association records may retain the exact graph edge even when
        # graph node identity fields are absent or were not backfilled. Match that
        # canonical edge reference just as the target-occurrence resolver does.
        if not related_coordinates and related_record.get("edge_to"):
            edge_target = str(related_record.get("edge_to"))
            if edge_target in nodes:
                related_coordinates = [edge_target]
        matched = []
        for coordinate in related_coordinates:
            result = _dependency_occurrence_paths(module, coordinate, 100)
            if result.get("truncated"):
                metadata["truncated"] = True
                metadata["complete"] = False
            for occurrence in result.get("occurrences", []):
                expected_index = related_record.get("occurrence_index")
                if expected_index is not None and occurrence.get("occurrence_index") is not None:
                    if str(expected_index) != str(occurrence.get("occurrence_index")):
                        continue
                expected_from = str(related_record.get("edge_from") or "")
                expected_to = str(related_record.get("edge_to") or "")
                if expected_from and str(occurrence.get("from") or "") != expected_from:
                    continue
                if expected_to and str(occurrence.get("to") or "") != expected_to:
                    continue
                matched.append((coordinate, occurrence))

        if not matched:
            metadata["missing_occurrences"] += 1
            metadata["complete"] = False
            continue
        for coordinate, occurrence in matched:
            paths = occurrence.get("paths") or []
            if not paths:
                metadata["missing_occurrences"] += 1
                metadata["complete"] = False
                continue
            for path_coordinates in paths:
                path_nodes = []
                for path_coordinate in path_coordinates:
                    node = nodes.get(str(path_coordinate))
                    if node is None:
                        path_nodes = []
                        break
                    path_nodes.append({
                        "node_id": node.get("node_id"),
                        "purl": node.get("purl"),
                        "canonical_package_id": node.get("canonical_package_id"),
                        "package_name": node.get("package_name") or node.get("artifact_id") or node.get("coordinate"),
                        "version": node.get("version"),
                        "attributes": node.get("attributes") or {},
                        "coordinate": node.get("coordinate"),
                    })
                if not path_nodes:
                    metadata["missing_occurrences"] += 1
                    metadata["complete"] = False
                    continue
                key = (
                    related_package_id, selector, str(occurrence.get("occurrence_index")),
                    str(occurrence.get("edge_id")), tuple(path_coordinates),
                )
                if key in related_seen:
                    continue
                related_seen.add(key)
                context["related_version_occurrences"].append({
                    "ecosystem": str(related_record.get("ecosystem") or "maven").lower(),
                    "package_id": related_package_id,
                    "purl": related_purl,
                    "module_selector": selector,
                    "module_name": module.get("module") or selector,
                    "module_path": selector,
                    "occurrence_index": occurrence.get("occurrence_index"),
                    "resolution_status": str(occurrence.get("resolution_status") or related_record.get("resolution_status") or "unknown"),
                    "omission_reason": occurrence.get("omission_reason") or related_record.get("omission_reason"),
                    "edge_id": occurrence.get("edge_id"),
                    "edge_from": occurrence.get("from"),
                    "edge_to": occurrence.get("to"),
                    "scope": occurrence.get("scope"),
                    "nodes": path_nodes,
                    "remediation_target": False,
                    "context_reason": "Different canonical package version of the same package identity; included only to explain dependency mediation.",
                })
    metadata["related_version_occurrences"] = len(context["related_version_occurrences"])
    if metadata["missing_occurrences"]:
        metadata["complete"] = False
    return context


def _selected_module_worker_context(dependency_context: dict) -> dict:
    """Project full assessment evidence to only explicitly selected remediation modules."""
    if not isinstance(dependency_context, dict):
        raise ValueError("Dependency context is missing")
    selected_paths = dependency_context.get("selected_paths") or []
    selected_modules = {
        str(item.get("module_path") or "").strip()
        for item in selected_paths if str(item.get("module_path") or "").strip()
    }
    if not selected_modules:
        raise ValueError("No selected module paths are available for worker execution")
    enumeration = dependency_context.get("path_enumeration") or {}
    if not enumeration.get("complete", False) or enumeration.get("truncated"):
        raise ValueError("Selected-module worker context requires complete occurrence enumeration")

    selected_occurrences = [
        item for item in (dependency_context.get("associated_occurrences") or [])
        if str(item.get("module_path") or item.get("module_selector") or "").strip() in selected_modules
        and str(item.get("resolution_status") or "").lower() == "selected"
    ]
    selected_occurrence_modules = {
        str(item.get("module_path") or item.get("module_selector") or "").strip()
        for item in selected_occurrences
    }
    if selected_occurrence_modules != selected_modules:
        raise ValueError("Every selected module must have selected occurrence evidence")

    baselines = dependency_context.get("baseline_graphs") or {}
    selected_baselines = {}
    for module_path in sorted(selected_modules):
        baseline = baselines.get(module_path)
        if not isinstance(baseline, dict):
            raise ValueError("Assessment graph baseline is missing for selected module " + module_path)
        selected_baselines[module_path] = baseline

    associations = [
        item for item in (dependency_context.get("module_associations") or [])
        if str(item.get("module_selector") or (item.get("record") or {}).get("module_selector") or "").strip() in selected_modules
    ]
    return {
        "schema": "eosa.selected-module-remediation-context.v1",
        "assessment_id": dependency_context.get("assessment_id"),
        "package_id": dependency_context.get("package_id"),
        "purl": dependency_context.get("purl"),
        "module_associations": associations,
        "selected_paths": [
            item for item in selected_paths
            if str(item.get("module_path") or "").strip() in selected_modules
        ],
        "associated_occurrences": selected_occurrences,
        "baseline_graphs": selected_baselines,
        "path_enumeration": {
            "complete": True,
            "truncated": False,
            "missing_occurrences": 0,
            "occurrences_seen": len(selected_occurrences),
        },
        "scope": {
            "mode": "selected_modules_only",
            "selected_module_paths": sorted(selected_modules),
            "worker_may_edit_only_selected_modules": True,
        },
        "graph_sources": dependency_context.get("graph_sources") or [],
    }


@app.post("/api/assessments/{assessment_id}/packages/{package_id}/compatibility")
def create_compatibility_job(assessment_id: str, package_id: str,
                             request: CompatibilityJobRequest,
                             user: str = Depends(current_user)):
    """Create a durable compatibility-validation request; builds run outside the API."""
    with database() as conn:
        evidence = conn.execute(text(
            "SELECT source_commit FROM assessment_evidence WHERE assessment_id=:id"
        ), {"id": assessment_id}).first()
        inventory = conn.execute(text(
            "SELECT inventory_document, vulnerability_document FROM assessment_inventory WHERE assessment_id=:id"
        ), {"id": assessment_id}).first()
        if evidence is None or inventory is None:
            raise HTTPException(404, "Assessment inventory or source evidence is unavailable")
        inventory_doc = json.loads(inventory[0])
        vulnerability_doc = json.loads(inventory[1]) if inventory[1] else {}
        packages = inventory_doc.get("canonical_packages") or []
        known_ids = {str(item.get("package_id") or item.get("id") or "") for item in packages if isinstance(item, dict)}
        if package_id not in known_ids:
            raise HTTPException(404, "Package identity was not found in this assessment inventory")
        source_commit = str(evidence[0])
        package = next((item for item in packages
                        if isinstance(item, dict)
                        and str(item.get("package_id") or item.get("id") or "") == package_id), None)
        if package is None:
            raise HTTPException(404, "Package identity was not found in this assessment inventory")

        # Capture bounded canonical-inventory context at job creation. The workflow
        # only reads the small result_document; it never loads graph snapshots while polling.
        package_purl = str(package.get("purl") or "").strip()
        if not package_purl or not package_id:
            raise HTTPException(422, "Canonical package PURL and package ID are required for compatibility validation")
        from scripts.remediation.eligibility import bind_package_advisories
        advisory_evidence = bind_package_advisories(package, vulnerability_doc)
        association_rows = conn.execute(text("""
            SELECT module_selector, record_document
            FROM dashboard_inventory_associations
            WHERE assessment_id=:assessment AND package_id=:package
            ORDER BY module_selector
        """), {"assessment": assessment_id, "package": package_id}).all() if IS_POSTGRES else []
        module_associations = [
            {"module_selector": str(selector), "record": json.loads(document) if isinstance(document, str) else document}
            for selector, document in association_rows
        ]
        try:
            # Prefer the exact occurrence/path implementation used by Dependency Graph Explorer.
            # Keep normalized-graph reconstruction only as a compatibility fallback for assessments
            # that predate the persisted Graph Explorer snapshot.
            try:
                related_purl_identity = package_purl.rsplit("@", 1)[0] if "@" in package_purl else package_purl
                related_packages = [
                    item for item in packages
                    if isinstance(item, dict)
                    and str(item.get("package_id") or item.get("id") or "") != package_id
                    and str(item.get("purl") or "").rsplit("@", 1)[0] == related_purl_identity
                ]
                related_package_ids = sorted({
                    str(item.get("package_id") or item.get("id") or "")
                    for item in related_packages
                    if item.get("package_id") or item.get("id")
                })
                related_by_id = {
                    str(item.get("package_id") or item.get("id")): item
                    for item in related_packages
                    if item.get("package_id") or item.get("id")
                }
                related_version_associations = []
                if IS_POSTGRES and related_package_ids:
                    related_rows = conn.execute(text("""
                        SELECT package_id, module_selector, record_document
                        FROM dashboard_inventory_associations
                        WHERE assessment_id=:assessment AND package_id = ANY(:package_ids)
                        ORDER BY module_selector, package_id
                    """), {"assessment": assessment_id, "package_ids": related_package_ids}).all()
                    for related_id, selector, document in related_rows:
                        related_package = related_by_id.get(str(related_id)) or {}
                        related_version_associations.append({
                            "package_id": str(related_id),
                            "purl": str(related_package.get("purl") or ""),
                            "module_selector": str(selector),
                            "record": json.loads(document) if isinstance(document, str) else document,
                        })
                dependency_context = _build_graph_explorer_dependency_context(
                    assessment_id, package_id, package_purl, module_associations,
                    source_commit, conn, related_version_associations,
                )
            except LookupError:
                graph_rows = conn.execute(text("""
                    SELECT ecosystem, source_commit, graph_document
                    FROM normalized_graph_snapshots
                    WHERE assessment_id=:assessment
                    ORDER BY ecosystem
                """), {"assessment": assessment_id}).all()
                from scripts.remediation.dependency_paths import build_dependency_context
                graph_inputs = []
                for graph_ecosystem, graph_commit, graph_raw in graph_rows:
                    graph = json.loads(graph_raw) if isinstance(graph_raw, str) else graph_raw
                    graph_inputs.append((str(graph_ecosystem), str(graph_commit), graph))
                dependency_context = build_dependency_context(
                    package_id, package_purl, module_associations, graph_inputs, source_commit
                )
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        if IS_POSTGRES and not module_associations:
            raise HTTPException(422, "Canonical inventory has no module associations for this package")
        if IS_POSTGRES and not dependency_context["selected_paths"]:
            raise HTTPException(422, "Canonical dependency graph has no selected path for this package; compatibility validation requires explicit path evidence")
        if len(json.dumps(dependency_context, separators=(",", ":"))) > 500_000:
            raise HTTPException(413, "Canonical dependency context exceeds the compatibility job evidence limit")
        # Resolve the repository once, when a user creates the job. PostgreSQL
        # extracts this scalar in the database so the API never materializes the
        # potentially large normalized graph during workflow execution.
        if IS_POSTGRES:
            repository_rows = conn.execute(text("""
                SELECT DISTINCT COALESCE(
                    graph_document::jsonb ->> 'source_repository',
                    graph_document::jsonb -> 'metadata' ->> 'source_repository'
                )
                FROM normalized_graph_snapshots
                WHERE assessment_id=:id
            """), {"id": assessment_id}).all()
            repositories = {str(row[0]).strip() for row in repository_rows if row[0]}
        else:
            graph_rows = conn.execute(text("""
                SELECT graph_document FROM normalized_graph_snapshots
                WHERE assessment_id=:id
            """), {"id": assessment_id}).all()
            repositories = {
                value for row in graph_rows
                if (value := _graph_source_repository(row[0]))
            }
        if len(repositories) != 1:
            raise HTTPException(422, "Assessment must have exactly one validated source repository")
        source_repository = next(iter(repositories))
        # Serialize package-scoped sequence allocation within this assessment.
        # Locking the assessment row is deliberately conservative: it prevents
        # duplicate run numbers when two validation requests arrive concurrently.
        if IS_POSTGRES:
            conn.execute(text("SELECT assessment_id FROM assessment_inventory WHERE assessment_id=:id FOR UPDATE"),
                         {"id": assessment_id})
        package_run_number = int(conn.execute(text("""
            SELECT COUNT(*) FROM compatibility_jobs
            WHERE assessment_id=:assessment AND package_id=:package
        """), {"assessment": assessment_id, "package": package_id}).scalar() or 0) + 1
        package_display_name = str(package.get("name") or package.get("artifact_id") or package.get("package_name") or package_id).strip()
        job_id = str(uuid.uuid4())
        try:
            worker_dependency_context = _selected_module_worker_context(dependency_context)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        initial = {"status": "queued", "candidate_version": request.candidate_version,
                   "package_run_number": package_run_number,
                   "workflow_package_name": package_display_name,
                   "source_commit": source_commit, "source_repository": source_repository,
                   "package": package, "dependency_context": dependency_context,
                   "worker_dependency_context": worker_dependency_context,
                   "advisory_evidence": advisory_evidence,
                   "checks": {}, "recommendation": None}
        conn.execute(text("""INSERT INTO compatibility_jobs
            (job_id,assessment_id,package_id,candidate_version,source_commit,status,result_document,created_by)
            VALUES (:job,:assessment,:package,:candidate,:commit,'queued',:document,:user)"""),
            {"job": job_id, "assessment": assessment_id, "package": package_id,
             "candidate": request.candidate_version, "commit": source_commit,
             "document": json.dumps(initial), "user": user})
    try:
        dispatch = dispatch_compatibility_workflow(job_id, package_display_name, package_run_number)
    except Exception as exc:
        with database() as conn:
            row = conn.execute(text("SELECT result_document FROM compatibility_jobs WHERE job_id=:job"), {"job": job_id}).first()
            document = json.loads(row[0]) if row else {}
            document.update({"status": "inconclusive", "dispatch_failure": str(exc)[:2000],
                             "execution_provider": "github_actions", "recommendation": None})
            conn.execute(text("UPDATE compatibility_jobs SET status='inconclusive',result_document=:doc,updated_at=CURRENT_TIMESTAMP WHERE job_id=:job AND status='queued'"),
                         {"doc": json.dumps(document), "job": job_id})
        raise HTTPException(502, "Compatibility workflow dispatch failed; job was marked inconclusive") from exc
    with database() as conn:
        row = conn.execute(text("SELECT result_document FROM compatibility_jobs WHERE job_id=:job"), {"job": job_id}).first()
        document = json.loads(row[0]) if row else {}
        document.update({"execution_provider": "github_actions", "workflow_dispatch": dispatch})
        conn.execute(text("UPDATE compatibility_jobs SET result_document=:doc,updated_at=CURRENT_TIMESTAMP WHERE job_id=:job"),
                     {"doc": json.dumps(document), "job": job_id})
    return {"job_id": job_id, "assessment_id": assessment_id, "package_id": package_id,
            "package_run_number": package_run_number, "workflow_run_name": dispatch.get("run_name"),
            "candidate_version": request.candidate_version, "source_commit": source_commit,
            "status": "queued", "execution": "github_actions", "workflow": dispatch}


@app.get("/api/assessments/{assessment_id}/packages/{package_id}/compatibility-jobs")
def list_package_compatibility_jobs(assessment_id: str, package_id: str,
                                    user: str = Depends(current_user)):
    """List persisted validation jobs for a package in an immutable assessment."""
    with database() as conn:
        rows = conn.execute(text("""
            SELECT job_id, candidate_version, source_commit, status, result_document,
                   created_at, updated_at
            FROM compatibility_jobs
            WHERE assessment_id=:assessment AND package_id=:package
            ORDER BY created_at DESC
        """), {"assessment": assessment_id, "package": package_id}).all()
    jobs = []
    for row in rows:
        result_document = json.loads(row[4])
        eligible, reason = _validated_patch_eligibility(result_document, str(row[3]))
        jobs.append({
            "job_id": row[0], "candidate_version": row[1], "source_commit": row[2],
            "status": row[3], "eligible_for_release": eligible, "eligibility_reason": reason,
            "result": {k: v for k, v in result_document.items()
                       if k not in {"worker_token_hash", "remediation_patch"}},
            "created_at": str(row[5]), "updated_at": str(row[6]),
        })
    return {"assessment_id": assessment_id, "package_id": package_id, "jobs": jobs}


@app.get("/api/compatibility/jobs/{job_id}")
def get_compatibility_job(job_id: str, user: str = Depends(current_user)):
    with database() as conn:
        row = conn.execute(text("""SELECT job_id,assessment_id,package_id,candidate_version,
            source_commit,status,result_document,created_at,updated_at
            FROM compatibility_jobs WHERE job_id=:job"""), {"job": job_id}).first()
    if row is None:
        raise HTTPException(404, "Compatibility job not found")
    return {"job_id": row[0], "assessment_id": row[1], "package_id": row[2],
            "candidate_version": row[3], "source_commit": row[4], "status": row[5],
            "result": {k:v for k,v in json.loads(row[6]).items()
                       if k not in {"worker_token_hash", "remediation_patch"}},
            "created_at": str(row[7]), "updated_at": str(row[8])}


@app.post("/api/compatibility/jobs/{job_id}/results")
def submit_compatibility_result(job_id: str, request: CompatibilityResultRequest,
                                user: str = Depends(current_user)):
    """Browser users cannot impersonate the isolated validation worker."""
    raise HTTPException(403, "Compatibility results can only be submitted by the authenticated job worker.")


# Internal GitHub Actions workflow callback and isolated worker control plane.
def _worker_bearer(request: Request, expected: str) -> str:
    scheme, _, credential = request.headers.get("authorization", "").partition(" ")
    if not expected or scheme.lower() != "bearer" or not credential or not hmac.compare_digest(
        credential.encode(), expected.encode()
    ):
        raise HTTPException(401, "Invalid worker credentials")
    return credential


def _graph_source_repository(document: str) -> str | None:
    try:
        graph = json.loads(document)
    except (TypeError, json.JSONDecodeError):
        return None
    value = graph.get("source_repository")
    if not value and isinstance(graph.get("metadata"), dict):
        value = graph["metadata"].get("source_repository")
    if not isinstance(value, str):
        return None
    value = value.strip()
    if value.startswith("https://github.com/"):
        value = value[len("https://github.com/"):]
    value = value.removesuffix(".git").strip("/")
    return value if __import__("re").fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", value) else None


@app.post("/api/internal/compatibility/jobs/{job_id}/workflow-start")
def register_compatibility_workflow_start(job_id: str, payload: CompatibilityWorkflowStartRequest,
                                          http_request: Request):
    """Authenticate the central workflow and issue a single-job worker credential."""
    _worker_bearer(http_request, EOSA_WORKFLOW_CALLBACK_TOKEN)
    expected_repository = os.environ.get("EOSA_GITHUB_ACTIONS_REPOSITORY", "").strip()
    expected_prefix = "https://github.com/" + expected_repository + "/actions/runs/"
    if not expected_repository or not payload.run_url.startswith(expected_prefix):
        raise HTTPException(422, "Workflow run URL does not belong to the configured central repository")
    with database() as conn:
        row = conn.execute(text("SELECT assessment_id,package_id,candidate_version,source_commit,status,result_document FROM compatibility_jobs WHERE job_id=:job"), {"job": job_id}).first()
        if row is None:
            raise HTTPException(404, "Compatibility job not found")
        if row[4] not in {"queued", "running"}:
            raise HTTPException(409, "Compatibility job is not awaiting workflow execution")
        document = json.loads(row[5])
        existing = document.get("workflow_run_id")
        if existing and (str(existing) != payload.run_id or str(document.get("workflow_run_attempt")) != payload.run_attempt):
            raise HTTPException(409, "A different workflow run or attempt is already registered for this job")
        worker_token = secrets.token_urlsafe(32)
        document.update({"status": "running", "execution_provider": "github_actions",
                         "workflow_run_id": payload.run_id, "workflow_run_attempt": payload.run_attempt,
                         "workflow_url": payload.run_url, "workflow_registered_at": datetime.now(timezone.utc).isoformat(),
                         "worker_token_hash": hashlib.sha256(worker_token.encode()).hexdigest()})
        updated = conn.execute(text("UPDATE compatibility_jobs SET status='running',result_document=:doc,updated_at=CURRENT_TIMESTAMP WHERE job_id=:job AND status IN ('queued','running')"),
                               {"doc": json.dumps(document), "job": job_id}).rowcount
        if updated != 1:
            raise HTTPException(409, "Compatibility job state changed during workflow registration")
        job = {"job_id": job_id, "assessment_id": row[0], "package_id": row[1],
               "candidate_version": row[2], "source_commit": row[3],
               "source_repository": document.get("source_repository"),
               "package": document.get("package"),
               # Full context is returned for the Actions Summary; the worker gets
               # a separate selected-module-only projection.
               "dependency_context": document.get("dependency_context"),
               "worker_dependency_context": document.get("worker_dependency_context"),
               "advisory_evidence": document.get("advisory_evidence") or [],
               "worker_token": worker_token}
    return {"job_id": job_id, "status": "running", "workflow_run_id": payload.run_id, "job": job}


@app.post("/api/internal/compatibility/jobs/{job_id}/workflow-failure")
def mark_compatibility_workflow_failure(job_id: str, request: Request):
    """Fail closed when a GitHub runner exits before authenticated evidence submission."""
    _worker_bearer(request, EOSA_WORKFLOW_CALLBACK_TOKEN)
    with database() as conn:
        row = conn.execute(text("SELECT result_document FROM compatibility_jobs WHERE job_id=:job AND status='running'"), {"job": job_id}).first()
        if row is None:
            return {"job_id": job_id, "status": "unchanged"}
        document = json.loads(row[0])
        document.pop("worker_token_hash", None)
        document.update({"status": "inconclusive", "recommendation": None,
                         "execution_failure": "GitHub Actions validation workflow failed or was cancelled before authenticated evidence submission.",
                         "workflow_failed_at": datetime.now(timezone.utc).isoformat()})
        updated = conn.execute(text("UPDATE compatibility_jobs SET status='inconclusive',result_document=:doc,updated_at=CURRENT_TIMESTAMP WHERE job_id=:job AND status='running'"),
                               {"doc": json.dumps(document), "job": job_id}).rowcount
    return {"job_id": job_id, "status": "inconclusive" if updated else "unchanged"}


@app.post("/api/internal/compatibility/jobs/{job_id}/results")
def submit_worker_result(job_id: str, request: CompatibilityResultRequest, http_request: Request):
    with database() as conn:
        row = conn.execute(text("""SELECT candidate_version,source_commit,status,result_document
            FROM compatibility_jobs WHERE job_id=:job"""), {"job":job_id}).first()
        if row is None:
            raise HTTPException(404, "Compatibility job not found")
        stored = json.loads(row[3])
        scheme, _, supplied = http_request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not supplied or not hmac.compare_digest(
            hashlib.sha256(supplied.encode()).hexdigest(), str(stored.get("worker_token_hash") or "")
        ):
            raise HTTPException(401, "Invalid job-scoped worker token")
        if row[2] != "running":
            raise HTTPException(409, "Compatibility job is not running")
        if request.candidate_version != row[0] or request.source_commit.lower() != row[1].lower():
            raise HTTPException(409, "Candidate or source commit does not match the claimed job")
        if len(json.dumps(request.evidence)) > 2_000_000:
            raise HTTPException(413, "Evidence metadata exceeds 2 MiB")
        patch_bytes = request.remediation_patch.encode("utf-8")
        if len(patch_bytes) > 4 * 1024 * 1024:
            raise HTTPException(413, "Validated remediation patch exceeds 4 MiB")
        try:
            result = evaluate_compatibility(request.checks, source_commit=row[1], candidate_version=row[0])
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        result["evidence"] = request.evidence
        # Retain immutable job identity metadata needed to bind a later release assignment.
        result["package"] = stored.get("package") or {}
        result["advisory_evidence"] = stored.get("advisory_evidence") or []
        result["source_repository"] = stored.get("source_repository")
        result["assessment_id"] = stored.get("assessment_id")
        result["package_id"] = stored.get("package_id")
        result["dependency_context"] = stored.get("worker_dependency_context") or {}
        # A warning or inconclusive result is a valid terminal worker result.
        # Keep it in the job history, but withhold its patch so release
        # eligibility remains gated on every required check passing.
        attach_remediation_patch(result, request.remediation_patch)
        result["worker_execution"] = {"authenticated":True,"source_commit_verified":True}
        # Preserve central workflow traceability when the worker result becomes terminal.
        for key in ("execution_provider", "workflow_run_id", "workflow_run_attempt",
                    "workflow_url", "workflow_registered_at", "workflow_dispatch"):
            if key in stored:
                result[key] = stored[key]
        updated = conn.execute(text("""UPDATE compatibility_jobs SET status=:status,
            result_document=:doc,updated_at=CURRENT_TIMESTAMP WHERE job_id=:job AND status='running'"""),
            {"status":result["status"],"doc":json.dumps(result),"job":job_id}).rowcount
        if updated != 1:
            raise HTTPException(409, "Compatibility job state changed during result submission")
    return {"job_id":job_id, **result}


@app.post("/api/graphs/ingest/github")
async def ingest_graph_from_github(request: Request):
    """Persist an immutable, complete dependency-graph snapshot separately from findings."""
    if not EOSA_INGEST_TOKEN:
        raise HTTPException(503, "Machine ingestion is not configured")
    scheme, _, credential = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not credential or not hmac.compare_digest(
        credential.encode("utf-8"), EOSA_INGEST_TOKEN.encode("utf-8")
    ):
        raise HTTPException(401, "Invalid ingestion credentials")
    limit = 100 * 1024 * 1024
    chunks, total = [], 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            raise HTTPException(413, "Dependency graph exceeds 100 MiB")
        chunks.append(chunk)
    try:
        envelope = json.loads(b"".join(chunks).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(400, "Request body must be valid UTF-8 JSON") from exc
    if not isinstance(envelope, dict):
        raise HTTPException(400, "Expected a JSON object")
    assessment_id = str(envelope.get("assessment_id") or "").strip()
    source_commit = str(envelope.get("source_commit") or "").strip()
    product = str(envelope.get("product") or "").strip()
    graph = envelope.get("graph_document")
    if not assessment_id or len(assessment_id) > 120:
        raise HTTPException(400, "assessment_id is required")
    if len(source_commit) not in (40, 64) or any(x not in "0123456789abcdefABCDEF" for x in source_commit):
        raise HTTPException(400, "source_commit must be a 40- or 64-character hexadecimal commit")
    if not product or len(product) > 200 or not isinstance(graph, dict):
        raise HTTPException(400, "product and graph_document are required")
    if graph.get("source_commit") != source_commit:
        raise HTTPException(409, "Graph source_commit does not match the envelope")
    if graph.get("schema_version") != "1.4-reactor-transitive-batched-occurrences":
        raise HTTPException(422, "Unsupported dependency graph schema")
    if graph.get("collection_status") != "complete":
        raise HTTPException(422, "Incomplete dependency graphs cannot be persisted")
    modules = graph.get("module_results")
    if not isinstance(modules, list) or not modules:
        raise HTTPException(422, "Graph must contain module_results")
    discovered, selected, resolved = (graph.get(k) for k in ("modules_discovered", "modules_selected", "modules_resolved"))
    if not (isinstance(discovered, int) and discovered > 0 and discovered == selected == resolved == len(modules)):
        raise HTTPException(422, "Graph module coverage is inconsistent")
    if graph.get("modules_failed") != 0 or graph.get("integrity_errors"):
        raise HTTPException(422, "Graph contains failed modules or integrity errors")
    node_count = edge_count = 0
    selectors = set()
    for module in modules:
        if not isinstance(module, dict) or not isinstance(module.get("nodes"), list) or not isinstance(module.get("edges"), list):
            raise HTTPException(422, "Every module must contain nodes and edges arrays")
        selector = str(module.get("module_selector") or module.get("module") or "")
        if not selector or selector in selectors:
            raise HTTPException(422, "Module selectors must be present and unique")
        selectors.add(selector)
        node_count += len(module["nodes"])
        edge_count += len(module["edges"])
    document = json.dumps(graph, separators=(",", ":"), ensure_ascii=False)
    with database() as conn:
        prior = conn.execute(text("SELECT source_commit, graph_document FROM graph_snapshots WHERE assessment_id=:id"),
                             {"id": assessment_id}).fetchone()
        if prior:
            if prior[0] == source_commit and prior[1] == document:
                return {"assessment_id": assessment_id, "duplicate": True, "modules": len(modules),
                        "nodes": node_count, "edges": edge_count}
            raise HTTPException(409, "Assessment graph already exists with different content")
        conn.execute(text("""INSERT INTO graph_snapshots
            (assessment_id,source_commit,product,schema_version,graph_document,node_count,edge_count,module_count)
            VALUES (:id,:commit,:product,:schema,:document,:nodes,:edges,:modules)"""),
            {"id": assessment_id, "commit": source_commit, "product": product,
             "schema": graph["schema_version"], "document": document,
             "nodes": node_count, "edges": edge_count, "modules": len(modules)})
    return {"assessment_id": assessment_id, "duplicate": False, "modules": len(modules),
            "nodes": node_count, "edges": edge_count, "status": "persisted"}



def _verify_graph_ingest_token(request: Request):
    if not EOSA_INGEST_TOKEN:
        raise HTTPException(503, "Machine ingestion is not configured")
    scheme, _, credential = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not credential or not hmac.compare_digest(
        credential.encode("utf-8"), EOSA_INGEST_TOKEN.encode("utf-8")
    ):
        raise HTTPException(401, "Invalid ingestion credentials")


async def _read_bounded_json(request: Request, limit: int = 10 * 1024 * 1024):
    chunks, total = [], 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            raise HTTPException(413, "Graph upload chunk exceeds 10 MiB")
        chunks.append(chunk)
    try:
        value = json.loads(b"".join(chunks).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(400, "Request body must be valid UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise HTTPException(400, "Expected a JSON object")
    return value


@app.get("/api/graphs/normalized/ingest/status/{assessment_id}")
def normalized_graph_ingest_status(assessment_id: str, request: Request):
    """Report persisted chunk and finalized-graph progress for one assessment."""
    _verify_graph_ingest_token(request)
    if not assessment_id or len(assessment_id) > 120:
        raise HTTPException(400, "Invalid assessment_id")
    with database() as conn:
        staged = conn.execute(text("""
            SELECT ecosystem, COUNT(*), MIN(total_chunks), MAX(total_chunks)
            FROM normalized_graph_upload_chunks
            WHERE assessment_id=:id GROUP BY ecosystem ORDER BY ecosystem
        """), {"id": assessment_id}).all()
        finalized = conn.execute(text("""
            SELECT ecosystem, module_count, node_count, edge_count
            FROM normalized_graph_snapshots WHERE assessment_id=:id ORDER BY ecosystem
        """), {"id": assessment_id}).all()
        staged_rows = conn.execute(text("""
            SELECT ecosystem, payload FROM normalized_graph_upload_chunks
            WHERE assessment_id=:id ORDER BY ecosystem, chunk_index
        """), {"id": assessment_id}).all()
    staged_counts = {}
    for ecosystem, payload in staged_rows:
        part = json.loads(payload)
        counts = staged_counts.setdefault(ecosystem, {"modules": 0, "nodes": 0, "edges": 0})
        for key in ("modules", "nodes", "edges"):
            counts[key] += len(part.get(key, []))
    graphs = {}
    for ecosystem, count, minimum, maximum in staged:
        graphs[ecosystem] = {
            "status": "uploading" if count < maximum else "ready_to_finalize",
            "staged_chunks": count, "expected_chunks": maximum,
            **staged_counts.get(ecosystem, {"modules": 0, "nodes": 0, "edges": 0}),
        }
    for ecosystem, modules, nodes, edges in finalized:
        graphs[ecosystem] = {
            "status": "completed", "staged_chunks": 0, "expected_chunks": 0,
            "modules": modules, "nodes": nodes, "edges": edges,
        }
    overall = "completed" if graphs and all(
        item["status"] == "completed" for item in graphs.values()
    ) else ("in_progress" if graphs else "not_started")
    return {"assessment_id": assessment_id, "status": overall, "graphs": graphs}


@app.post("/api/graphs/normalized/ingest/chunk")
async def ingest_normalized_graph_chunk(request: Request):
    """Stage one bounded part of a normalized ecosystem graph."""
    _verify_graph_ingest_token(request)
    chunk = await _read_bounded_json(request, 3 * 1024 * 1024)
    required = ("assessment_id", "ecosystem", "source_commit", "product",
                "chunk_index", "total_chunks", "graph_metadata", "modules", "nodes", "edges")
    if any(key not in chunk for key in required):
        raise HTTPException(400, "Normalized graph chunk is missing required fields")
    assessment_id, ecosystem = str(chunk["assessment_id"]), str(chunk["ecosystem"]).lower()
    index, total = chunk["chunk_index"], chunk["total_chunks"]
    if not assessment_id or len(assessment_id) > 120 or not isinstance(index, int) or not isinstance(total, int) or total < 1 or total > 10000 or index < 0 or index >= total:
        raise HTTPException(400, "Invalid normalized graph chunk identity or range")
    commit = str(chunk["source_commit"])
    if len(commit) not in (40, 64) or any(c not in "0123456789abcdefABCDEF" for c in commit):
        raise HTTPException(400, "Invalid source commit")
    if any(not isinstance(chunk[key], list) for key in ("modules", "nodes", "edges")):
        raise HTTPException(400, "modules, nodes and edges must be arrays")
    metadata = chunk["graph_metadata"]
    if metadata.get("schema_version") != "1.0" or metadata.get("collection_status") != "complete":
        raise HTTPException(422, "Only complete normalized schema 1.0 graphs can be staged")
    if metadata.get("source_commit") != commit or metadata.get("product") != chunk["product"] or metadata.get("ecosystem", "").lower() != ecosystem:
        raise HTTPException(409, "Chunk identity does not match graph metadata")
    if not any(chunk[key] for key in ("modules", "nodes", "edges")):
        raise HTTPException(400, "Empty graph chunks are not accepted")
    metadata_json = json.dumps(metadata, separators=(",", ":"), ensure_ascii=False)
    payload_json = json.dumps({key: chunk[key] for key in ("modules", "nodes", "edges")}, separators=(",", ":"), ensure_ascii=False)
    with database() as conn:
        assessment = conn.execute(text("SELECT source_commit,product FROM assessment_inventory WHERE assessment_id=:id"), {"id": assessment_id}).first()
        if assessment is None or assessment[0] != commit or assessment[1] != chunk["product"]:
            raise HTTPException(409, "Graph source commit/product does not match an ingested canonical inventory")
        prior = conn.execute(text("SELECT total_chunks,metadata,payload FROM normalized_graph_upload_chunks WHERE assessment_id=:id AND ecosystem=:ecosystem AND chunk_index=:idx"), {"id": assessment_id, "ecosystem": ecosystem, "idx": index}).first()
        if prior:
            if prior[0] == total and prior[1] == metadata_json and prior[2] == payload_json:
                return {"assessment_id": assessment_id, "ecosystem": ecosystem, "chunk_index": index, "duplicate": True, "status": "staged"}
            raise HTTPException(409, "Conflicting normalized graph chunk retry")
        existing = conn.execute(text("SELECT COUNT(*),MIN(total_chunks),MIN(metadata) FROM normalized_graph_upload_chunks WHERE assessment_id=:id AND ecosystem=:ecosystem"), {"id": assessment_id, "ecosystem": ecosystem}).first()
        if existing[0] and (existing[1] != total or existing[2] != metadata_json):
            raise HTTPException(409, "Normalized graph chunks disagree on total_chunks or metadata")
        conn.execute(text("INSERT INTO normalized_graph_upload_chunks (assessment_id,ecosystem,chunk_index,total_chunks,metadata,payload) VALUES (:id,:ecosystem,:idx,:total,:metadata,:payload)"), {"id": assessment_id, "ecosystem": ecosystem, "idx": index, "total": total, "metadata": metadata_json, "payload": payload_json})
    return {"assessment_id": assessment_id, "ecosystem": ecosystem, "chunk_index": index, "duplicate": False, "status": "staged"}


@app.post("/api/graphs/normalized/ingest/finalize")
async def finalize_normalized_graph(request: Request):
    """Validate and publish a normalized graph without materializing it in API memory."""
    _verify_graph_ingest_token(request)
    body = await _read_bounded_json(request, 64 * 1024)
    assessment_id = str(body.get("assessment_id") or "")
    ecosystem = str(body.get("ecosystem") or "").lower()
    expected_chunks = body.get("expected_chunks")
    if not assessment_id or not ecosystem or not isinstance(expected_chunks, int) or expected_chunks < 1:
        raise HTTPException(400, "assessment_id, ecosystem and expected_chunks are required")

    with database() as conn:
        prior_graph = conn.execute(text("""
            SELECT module_count,node_count,edge_count
            FROM normalized_graph_snapshots
            WHERE assessment_id=:id AND ecosystem=:ecosystem
        """), {"id": assessment_id, "ecosystem": ecosystem}).first()
        if prior_graph:
            remaining = conn.execute(text("""
                SELECT COUNT(*) FROM normalized_graph_upload_chunks
                WHERE assessment_id=:id AND ecosystem=:ecosystem
            """), {"id": assessment_id, "ecosystem": ecosystem}).scalar_one()
            if not remaining:
                return {
                    "assessment_id": assessment_id, "ecosystem": ecosystem,
                    "duplicate": True, "modules": prior_graph[0],
                    "nodes": prior_graph[1], "edges": prior_graph[2],
                    "status": "persisted",
                }

        # First pass: read one bounded payload at a time and validate graph identity,
        # completeness, and IDs. Do not use Result.all() or retain decoded arrays.
        metadata = None
        metadata_json = None
        module_count = node_count = edge_count = 0
        module_ids = set()
        node_ids = set()
        root_node_ids = []
        expected_index = 0
        staged = conn.execute(text("""
            SELECT chunk_index,total_chunks,metadata,payload
            FROM normalized_graph_upload_chunks
            WHERE assessment_id=:id AND ecosystem=:ecosystem
            ORDER BY chunk_index
        """).execution_options(stream_results=True, yield_per=1),
            {"id": assessment_id, "ecosystem": ecosystem})
        for row in staged:
            chunk_index, total_chunks, chunk_metadata, payload = row
            if chunk_index != expected_index or total_chunks != expected_chunks:
                raise HTTPException(409, "Normalized graph upload is incomplete; staged chunks retained for retry")
            if metadata_json is None:
                metadata_json = chunk_metadata
                metadata = json.loads(chunk_metadata)
            elif chunk_metadata != metadata_json:
                raise HTTPException(409, "Normalized graph chunk metadata mismatch")
            part = json.loads(payload)
            modules = part.get("modules", [])
            nodes = part.get("nodes", [])
            edges = part.get("edges", [])
            module_count += len(modules)
            node_count += len(nodes)
            edge_count += len(edges)
            for module in modules:
                module_id = module.get("module_id") if isinstance(module, dict) else None
                if module_id is None or module_id in module_ids:
                    raise HTTPException(422, "Normalized graph module IDs must be present and unique")
                module_ids.add(module_id)
                root_node_ids.extend(module.get("root_node_ids", []))
            for node in nodes:
                node_id = node.get("node_id") if isinstance(node, dict) else None
                if node_id is None or node_id in node_ids:
                    raise HTTPException(422, "Normalized graph node IDs must be present and unique")
                node_ids.add(node_id)
            expected_index += 1

        if expected_index != expected_chunks or metadata is None:
            raise HTTPException(409, "Normalized graph upload is incomplete; staged chunks retained for retry")

        required = ("assessment_id", "source_repository", "source_commit", "product",
                    "ecosystem", "collector", "completeness")
        if metadata.get("schema_version") != "1.0" or any(key not in metadata for key in required):
            raise HTTPException(400, "Normalized graph is missing required schema 1.0 fields")
        if (metadata.get("collection_status") != "complete"
                or metadata["assessment_id"] != assessment_id
                or str(metadata["ecosystem"]).lower() != ecosystem):
            raise HTTPException(422, "Finalized graph identity/status is invalid")
        counts = metadata["completeness"]
        if (counts.get("modules_collected") != module_count
                or counts.get("nodes_collected") != node_count
                or counts.get("edges_collected") != edge_count):
            raise HTTPException(422, "Normalized graph completeness counts do not match assembled chunks")
        if any(root not in node_ids for root in root_node_ids):
            raise HTTPException(422, "A normalized module references a missing root node")

        assessment = conn.execute(text("""
            SELECT source_commit,product FROM assessment_inventory WHERE assessment_id=:id
        """), {"id": assessment_id}).first()
        if (assessment is None or assessment[0] != metadata["source_commit"]
                or assessment[1] != metadata["product"]):
            raise HTTPException(409, "Graph source commit/product does not match canonical inventory")

        # Second pass: stream the final JSON document to a spooled file. Small
        # graphs stay in memory; large graphs spill to disk instead of retaining
        # chunk payloads, decoded arrays, and a second serialized copy together.
        with tempfile.SpooledTemporaryFile(
            max_size=8 * 1024 * 1024, mode="w+t", encoding="utf-8"
        ) as output:
            output.write("{")
            for index, (key, value) in enumerate(metadata.items()):
                if index:
                    output.write(",")
                output.write(json.dumps(key, ensure_ascii=False))
                output.write(":")
                output.write(json.dumps(value, separators=(",", ":"), ensure_ascii=False))

            for collection in ("modules", "nodes", "edges"):
                output.write(",")
                output.write(json.dumps(collection))
                output.write(":[")
                first_item = True
                staged_payloads = conn.execute(text("""
                    SELECT payload FROM normalized_graph_upload_chunks
                    WHERE assessment_id=:id AND ecosystem=:ecosystem
                    ORDER BY chunk_index
                """).execution_options(stream_results=True, yield_per=1),
                    {"id": assessment_id, "ecosystem": ecosystem})
                for staged_row in staged_payloads:
                    part = json.loads(staged_row[0])
                    for item in part.get(collection, []):
                        if collection == "edges" and (
                            item.get("from_node_id") not in node_ids
                            or item.get("to_node_id") not in node_ids
                        ):
                            raise HTTPException(422, "A normalized edge references a missing node")
                        if not first_item:
                            output.write(",")
                        output.write(json.dumps(item, separators=(",", ":"), ensure_ascii=False))
                        first_item = False
                output.write("]")
            output.write("}")
            output.flush()

            if prior_graph:
                output.seek(0)
                if IS_POSTGRES:
                    prior_hash = conn.execute(text("""
                        SELECT md5(graph_document) FROM normalized_graph_snapshots
                        WHERE assessment_id=:id AND ecosystem=:ecosystem
                    """), {"id": assessment_id, "ecosystem": ecosystem}).scalar_one()
                    # PostgreSQL's md5 is used only as a bounded-memory equality
                    # check; the existing row is immutable for this assessment.
                    output_hash = hashlib.md5()
                    for block in iter(lambda: output.read(1024 * 1024), ""):
                        output_hash.update(block.encode("utf-8"))
                    matches = output_hash.hexdigest() == prior_hash
                else:
                    prior_document = conn.execute(text("""
                        SELECT graph_document FROM normalized_graph_snapshots
                        WHERE assessment_id=:id AND ecosystem=:ecosystem
                    """), {"id": assessment_id, "ecosystem": ecosystem}).scalar_one()
                    matches = prior_document == output.read()
                if not matches:
                    raise HTTPException(409, "A different graph already exists for this assessment/ecosystem")
                return {
                    "assessment_id": assessment_id, "ecosystem": ecosystem,
                    "duplicate": True, "modules": module_count,
                    "nodes": node_count, "edges": edge_count, "status": "persisted",
                }

            output.seek(0)
            document = output.read()
            conn.execute(text("""
                INSERT INTO normalized_graph_snapshots
                    (assessment_id,ecosystem,source_commit,product,graph_document,
                     module_count,node_count,edge_count)
                VALUES (:id,:ecosystem,:commit,:product,:document,:modules,:nodes,:edges)
            """), {
                "id": assessment_id, "ecosystem": ecosystem,
                "commit": metadata["source_commit"], "product": metadata["product"],
                "document": document, "modules": module_count,
                "nodes": node_count, "edges": edge_count,
            })
        conn.execute(text("""
            DELETE FROM normalized_graph_upload_chunks
            WHERE assessment_id=:id AND ecosystem=:ecosystem
        """), {"id": assessment_id, "ecosystem": ecosystem})

    return {
        "assessment_id": assessment_id, "ecosystem": ecosystem,
        "duplicate": False, "modules": module_count, "nodes": node_count,
        "edges": edge_count, "status": "persisted",
    }


@app.post("/api/graphs/normalized/ingest/backfill")
async def backfill_dependency_path_read_model(request: Request):
    """Submit an isolated, per-assessment Kubernetes Job after graph publication."""
    _verify_graph_ingest_token(request)
    if not IS_POSTGRES:
        raise HTTPException(503, "Kubernetes dependency-path backfill requires PostgreSQL.")
    payload = await request.json()
    assessment_id = str(payload.get("assessment_id") or "").strip()
    if not assessment_id or len(assessment_id) > 120:
        raise HTTPException(400, "assessment_id is required")
    with database() as conn:
        inventory = conn.execute(text(
            "SELECT source_commit FROM assessment_inventory WHERE assessment_id=:id"
        ), {"id": assessment_id}).first()
        graphs = conn.execute(text("""
            SELECT ecosystem,source_commit,graph_document FROM normalized_graph_snapshots
            WHERE assessment_id=:id ORDER BY ecosystem
        """), {"id": assessment_id}).all()
        if inventory is None or not graphs:
            raise HTTPException(409, "Assessment inventory and normalized graphs must be published first")
        source_commit = str(inventory[0])
        if any(str(row[1]).lower() != source_commit.lower() for row in graphs):
            raise HTTPException(409, "Normalized graph source commit does not match assessment inventory")
        generation_material = "|".join(
            f"{row[0]}:{row[1]}:{(row[2] if isinstance(row[2], dict) else json.loads(row[2])).get('schema_version','')}"
            for row in graphs
        )
        generation = hashlib.sha256(generation_material.encode()).hexdigest()
        existing = conn.execute(text("""
            SELECT status,job_name,graph_generation FROM dependency_path_builds
            WHERE assessment_id=:id
        """), {"id": assessment_id}).first()
        if existing and existing[2] == generation and existing[0] in {"pending","running","ready"}:
            return {"assessment_id": assessment_id, "status": existing[0],
                    "job_name": existing[1], "duplicate": True}
        job_name = "eosa-dependency-path-" + hashlib.sha256(assessment_id.encode()).hexdigest()[:16]
        conn.execute(text("""
            INSERT INTO dependency_path_builds
              (assessment_id,source_commit,graph_generation,status,job_name,progress,result,error,updated_at)
            VALUES (:id,:commit,:generation,'pending',:job,'{}'::jsonb,NULL,NULL,CURRENT_TIMESTAMP)
            ON CONFLICT (assessment_id) DO UPDATE SET source_commit=EXCLUDED.source_commit,
              graph_generation=EXCLUDED.graph_generation,status='pending',job_name=EXCLUDED.job_name,
              progress='{}'::jsonb,result=NULL,error=NULL,updated_at=CURRENT_TIMESTAMP
        """), {"id": assessment_id, "commit": source_commit,
               "generation": generation, "job": job_name})

    token_file = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
    ca_file = Path("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
    if not token_file.is_file() or not ca_file.is_file():
        raise HTTPException(503, "API pod has no Kubernetes service-account credentials")
    namespace = "eosa-api"
    pod_name = os.environ.get("HOSTNAME", "")
    tls = ssl.create_default_context(cafile=str(ca_file))
    auth = "Bearer " + token_file.read_text().strip()
    def kube(method, path, document=None):
        body = json.dumps(document).encode() if document is not None else None
        req = urllib.request.Request("https://kubernetes.default.svc" + path, data=body,
            headers={"Authorization": auth, "Content-Type": "application/json"}, method=method)
        try:
            with urllib.request.urlopen(req, context=tls, timeout=15) as response:
                raw = response.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:1000]
            raise RuntimeError(f"Kubernetes API HTTP {exc.code}: {detail}") from exc

    try:
        pod = kube("GET", f"/api/v1/namespaces/{namespace}/pods/{pod_name}")
        image = next(item["image"] for item in pod["spec"]["containers"] if item["name"] == "api")
        job = {
          "apiVersion":"batch/v1","kind":"Job",
          "metadata":{"name":job_name,"namespace":namespace,
            "labels":{"app.kubernetes.io/name":"eosa-dependency-path-backfill"}},
          "spec":{"backoffLimit":0,"activeDeadlineSeconds":21600,"ttlSecondsAfterFinished":86400,
            "template":{"metadata":{"labels":{"app.kubernetes.io/name":"eosa-dependency-path-backfill"}},
              "spec":{"restartPolicy":"Never","containers":[{
                "name":"backfill","image":image,"imagePullPolicy":"IfNotPresent",
                "command":["python","-m","scripts.remediation.dependency_path_backfill","--assessment-id",assessment_id],
                "env":[
                  {"name":"AUTH_DISABLED","value":"true"},
                  {"name":"DB_HOST","value":"eosa-postgres.eosa-postgres.svc.cluster.local"},
                  {"name":"DB_PORT","value":"5432"},
                  {"name":"DB_NAME","valueFrom":{"secretKeyRef":{"name":"eosa-postgres-secret","key":"POSTGRES_DB"}}},
                  {"name":"DB_USER","valueFrom":{"secretKeyRef":{"name":"eosa-postgres-secret","key":"POSTGRES_USER"}}},
                  {"name":"DB_PASSWORD","valueFrom":{"secretKeyRef":{"name":"eosa-postgres-secret","key":"POSTGRES_PASSWORD"}}}
                ],
                "resources":{"requests":{"cpu":"250m","memory":"512Mi"},"limits":{"cpu":"1","memory":"3Gi"}},
                "securityContext":{"allowPrivilegeEscalation":False,"runAsNonRoot":True,"runAsUser":10001,
                  "capabilities":{"drop":["ALL"]}}
              }]}}}
        }
        kube("POST", f"/apis/batch/v1/namespaces/{namespace}/jobs", job)
    except Exception as exc:
        with database() as conn:
            conn.execute(text("""UPDATE dependency_path_builds SET status='failed',error=:error,
                updated_at=CURRENT_TIMESTAMP WHERE assessment_id=:id"""),
                {"id":assessment_id,"error":str(exc)[:2000]})
        raise HTTPException(503, f"Could not create dependency-path Job: {exc}") from exc
    return {"assessment_id":assessment_id,"status":"pending","job_name":job_name,
            "graph_generation":generation,"duplicate":False}


@app.get("/api/assessments/{assessment_id}/dependency-path-status")
def dependency_path_build_status(assessment_id: str, user: str = Depends(current_user)):
    with database() as conn:
        row = conn.execute(text("""SELECT status,job_name,progress,result,error,updated_at
            FROM dependency_path_builds WHERE assessment_id=:id"""), {"id":assessment_id}).first()
    if row is None:
        return {"assessment_id":assessment_id,"status":"not_started"}
    return {"assessment_id":assessment_id,"status":row[0],"job_name":row[1],
            "progress":row[2],"result":row[3],"error":row[4],"updated_at":str(row[5])}


@app.get("/api/assessments/{assessment_id}/dependency-context/{package_id}")
def normalized_package_context(assessment_id: str, package_id: str, user: str = Depends(current_user)):
    """Return module membership and selected dependency paths for a canonical package."""
    from collections import deque
    with database() as conn:
        rows = conn.execute(text("SELECT ecosystem,graph_document FROM normalized_graph_snapshots WHERE assessment_id=:id ORDER BY ecosystem"), {"id": assessment_id}).all()
    contexts = []
    for ecosystem, raw in rows:
        graph = json.loads(raw)
        nodes = {node["node_id"]: node for node in graph.get("nodes", [])}
        targets = {node["node_id"] for node in graph.get("nodes", []) if node.get("canonical_package_id") == package_id}
        for module in graph.get("modules", []):
            adjacency = {}
            for edge in graph.get("edges", []):
                if edge.get("resolution_status") != "selected":
                    continue
                selector = (edge.get("attributes") or {}).get("module_selector")
                if selector is not None and selector != module.get("module_path"):
                    continue
                adjacency.setdefault(edge["from_node_id"], []).append(edge["to_node_id"])
            queue = deque((root, [root]) for root in module.get("root_node_ids", []))
            paths = []
            best_depth = {}
            while queue and len(paths) < 5:
                current, path = queue.popleft()
                if current in best_depth and best_depth[current] < len(path):
                    continue
                best_depth[current] = len(path)
                if current in targets:
                    paths.append([{"node_id": nid, "package_name": nodes[nid].get("package_name"), "version": nodes[nid].get("version"), "purl": nodes[nid].get("purl")} for nid in path])
                    continue
                for nxt in sorted(set(adjacency.get(current, []))):
                    if nxt not in path:
                        queue.append((nxt, path + [nxt]))
            if paths:
                contexts.append({"ecosystem": ecosystem, "module_id": module["module_id"], "module_name": module["module_name"], "module_path": module.get("module_path"), "paths": paths})
    return {"assessment_id": assessment_id, "package_id": package_id, "module_associations": contexts, "semantics": "Selected dependency paths establish dependency presence, not code reachability or exploitability."}

@app.get("/api/assessments/{assessment_id}/normalized-graphs")
def normalized_graph_inventory(assessment_id: str, user: str = Depends(current_user)):
    with database() as conn:
        rows = conn.execute(text("SELECT ecosystem,source_commit,module_count,node_count,edge_count,created_at FROM normalized_graph_snapshots WHERE assessment_id=:id ORDER BY ecosystem"), {"id": assessment_id}).mappings().all()
    return {"assessment_id": assessment_id, "graphs": [dict(row) for row in rows]}

@app.post("/api/graphs/ingest/github/chunk")
async def ingest_graph_chunk(request: Request):
    """Stage one bounded group of modules; staged data is not visible as a graph."""
    _verify_graph_ingest_token(request)
    envelope = await _read_bounded_json(request)
    assessment_id = str(envelope.get("assessment_id") or "").strip()
    source_commit = str(envelope.get("source_commit") or "").strip()
    product = str(envelope.get("product") or "").strip()
    index, total = envelope.get("chunk_index"), envelope.get("total_chunks")
    metadata = envelope.get("graph_metadata")
    modules = envelope.get("module_results", [])
    nodes = envelope.get("nodes", [])
    edges = envelope.get("edges", [])
    if not assessment_id or len(assessment_id) > 120:
        raise HTTPException(400, "assessment_id is required")
    if len(source_commit) not in (40, 64) or any(x not in "0123456789abcdefABCDEF" for x in source_commit):
        raise HTTPException(400, "source_commit must be a hexadecimal commit")
    if not product or not isinstance(metadata, dict) or not isinstance(modules, list) or not isinstance(nodes, list) or not isinstance(edges, list) or not (modules or nodes or edges):
        raise HTTPException(400, "product, graph_metadata and at least one graph array are required")
    if not isinstance(index, int) or not isinstance(total, int) or total < 1 or total > 1000 or index < 0 or index >= total:
        raise HTTPException(400, "Invalid chunk_index or total_chunks")
    if metadata.get("source_commit") != source_commit:
        raise HTTPException(409, "Graph source_commit does not match the envelope")
    if metadata.get("schema_version") != "1.4-reactor-transitive-batched-occurrences":
        raise HTTPException(422, "Unsupported dependency graph schema")
    if metadata.get("collection_status") != "complete":
        raise HTTPException(422, "Incomplete dependency graphs cannot be staged")
    metadata_json = json.dumps(metadata, separators=(",", ":"), ensure_ascii=False)
    modules_json = json.dumps({"module_results": modules, "nodes": nodes, "edges": edges}, separators=(",", ":"), ensure_ascii=False)
    with database() as conn:
        finalized = conn.execute(text("""SELECT source_commit,product,graph_document,module_count
            FROM graph_snapshots WHERE assessment_id=:id"""), {"id": assessment_id}).fetchone()
        if finalized:
            if finalized[0] != source_commit or finalized[1] != product:
                raise HTTPException(409, "Finalized assessment graph identity does not match retry")
            stored_graph = json.loads(finalized[2])
            stored_metadata = {key: value for key, value in stored_graph.items()
                               if key not in {"module_results", "nodes", "edges"}}
            if stored_metadata != metadata:
                raise HTTPException(409, "Finalized assessment graph metadata differs from retry")
            expected_modules = {}
            if IS_POSTGRES:
                stored_modules = conn.execute(text("""SELECT module_selector,module
                    FROM graph_module_snapshots WHERE assessment_id=:id"""),
                    {"id": assessment_id}).all()
                expected_modules = {row[0]: row[1] for row in stored_modules}
            else:
                expected_modules = {
                    str(item.get("module_selector") or item.get("module") or ""): item
                    for item in stored_graph.get("module_results", [])
                }
            for module in modules:
                selector = str(module.get("module_selector") or module.get("module") or "")
                stored_module = expected_modules.get(selector)
                if stored_module is None or json.dumps(stored_module, sort_keys=True, separators=(",", ":"), ensure_ascii=False) != json.dumps(module, sort_keys=True, separators=(",", ":"), ensure_ascii=False):
                    raise HTTPException(409, "Finalized assessment graph contains different module content")
            return {"assessment_id": assessment_id, "chunk_index": index,
                    "duplicate": True, "status": "already_finalized"}
        prior = conn.execute(text("SELECT total_chunks, metadata, modules FROM graph_upload_chunks WHERE assessment_id=:id AND chunk_index=:idx"),
                             {"id": assessment_id, "idx": index}).fetchone()
        if prior:
            if prior[0] == total and prior[1] == metadata_json and prior[2] == modules_json:
                return {"assessment_id": assessment_id, "chunk_index": index, "duplicate": True, "status": "staged"}
            raise HTTPException(409, "Chunk index already exists with different content")
        existing = conn.execute(text("SELECT total_chunks, metadata FROM graph_upload_chunks WHERE assessment_id=:id LIMIT 1"),
                                 {"id": assessment_id}).fetchone()
        if existing and (existing[0] != total or existing[1] != metadata_json):
            raise HTTPException(409, "Chunk metadata does not match this assessment upload")
        conn.execute(text("""INSERT INTO graph_upload_chunks
            (assessment_id,chunk_index,total_chunks,metadata,modules)
            VALUES (:id,:idx,:total,:metadata,:modules)"""),
            {"id": assessment_id, "idx": index, "total": total, "metadata": metadata_json, "modules": modules_json})
        received = conn.execute(text("SELECT COUNT(*) FROM graph_upload_chunks WHERE assessment_id=:id"),
                                 {"id": assessment_id}).scalar_one()
    return {"assessment_id": assessment_id, "chunk_index": index, "received_chunks": received,
            "total_chunks": total, "status": "staged"}


@app.post("/api/graphs/ingest/github/finalize")
async def finalize_graph_upload(request: Request):
    """Validate staged chunks incrementally and publish the snapshot atomically."""
    _verify_graph_ingest_token(request)
    envelope = await _read_bounded_json(request, 1024 * 1024)
    assessment_id = str(envelope.get("assessment_id") or "").strip()
    expected_modules = envelope.get("expected_modules")
    if not assessment_id or not isinstance(expected_modules, int) or expected_modules < 1:
        raise HTTPException(400, "assessment_id and positive expected_modules are required")

    with database() as conn:
        finalized = conn.execute(text("""SELECT source_commit,product,module_count
            FROM graph_snapshots WHERE assessment_id=:id"""), {"id": assessment_id}).fetchone()
        if finalized:
            if finalized[2] != expected_modules:
                raise HTTPException(409, "Finalized assessment graph module count differs from retry")
            return {"assessment_id": assessment_id, "duplicate": True,
                    "modules": finalized[2], "status": "already_finalized"}
        first = conn.execute(text("""SELECT total_chunks,metadata
            FROM graph_upload_chunks WHERE assessment_id=:id ORDER BY chunk_index LIMIT 1"""),
            {"id": assessment_id}).fetchone()
        if first is None:
            raise HTTPException(409, "No graph chunks have been staged")
        total, metadata_json = first[0], first[1]
        if not isinstance(total, int) or total < 1:
            raise HTTPException(422, "Invalid staged chunk count")
        received = conn.execute(text(
            "SELECT COUNT(*) FROM graph_upload_chunks WHERE assessment_id=:id"),
            {"id": assessment_id}).scalar_one()
        if received != total:
            raise HTTPException(409, f"Graph upload incomplete: received {received} of {total} chunks")

        metadata = json.loads(metadata_json)
        discovered, selected, resolved = (metadata.get(k) for k in
            ("modules_discovered", "modules_selected", "modules_resolved"))
        if metadata.get("modules_failed") != 0 or metadata.get("integrity_errors"):
            raise HTTPException(422, "Graph contains failed modules or integrity errors")

        # Validate one bounded chunk at a time. Do not fetch all staged payloads
        # or retain the complete graph's node/edge arrays in the web process.
        selectors = set()
        chunk_module_counts = []
        module_count = node_count = edge_count = 0
        for index in range(total):
            row = conn.execute(text("""SELECT total_chunks,metadata,modules
                FROM graph_upload_chunks WHERE assessment_id=:id AND chunk_index=:idx"""),
                {"id": assessment_id, "idx": index}).fetchone()
            if row is None or row[0] != total or row[1] != metadata_json:
                raise HTTPException(409, "Graph chunks have inconsistent metadata or indexes")
            part = json.loads(row[2])
            if not isinstance(part, dict) or any(
                not isinstance(part.get(key, []), list)
                for key in ("module_results", "nodes", "edges")
            ):
                raise HTTPException(422, "Invalid staged graph chunk")
            chunk_modules = part.get("module_results", [])
            chunk_module_counts.append(len(chunk_modules))
            for module in chunk_modules:
                if not isinstance(module, dict) or not isinstance(module.get("nodes"), list) or not isinstance(module.get("edges"), list):
                    raise HTTPException(422, "Every module must contain nodes and edges arrays")
                selector = str(module.get("module_selector") or module.get("module") or "")
                if not selector or selector in selectors:
                    raise HTTPException(422, "Module selectors must be present and unique")
                selectors.add(selector)
                module_count += 1
                node_count += len(module["nodes"])
                edge_count += len(module["edges"])

        if module_count != expected_modules:
            raise HTTPException(409, f"Expected {expected_modules} modules but received {module_count}")
        if not (isinstance(discovered, int) and discovered > 0 and
                discovered == selected == resolved == module_count):
            raise HTTPException(422, "Graph module coverage is inconsistent")

        prior = conn.execute(text("SELECT 1 FROM graph_snapshots WHERE assessment_id=:id"),
                             {"id": assessment_id}).fetchone()

        if IS_POSTGRES:
            if prior:
                raise HTTPException(409, "Assessment graph already exists")

            # Validate any rows left by an interrupted finalization before
            # resuming. ON CONFLICT DO NOTHING alone is unsafe: it can conceal
            # stale module content from a different attempted graph.
            expected_by_selector = {}
            module_offset = 0
            for index in range(total):
                row = conn.execute(text("""SELECT modules FROM graph_upload_chunks
                    WHERE assessment_id=:id AND chunk_index=:idx"""),
                    {"id": assessment_id, "idx": index}).fetchone()
                part = json.loads(row[0])
                for ordinal, module in enumerate(part.get("module_results", []), start=1):
                    selector = str(module.get("module_selector") or module.get("module") or "")
                    expected_by_selector[selector] = (module_offset + ordinal, module)
                module_offset += chunk_module_counts[index]
            existing_rows = conn.execute(text("""SELECT module_selector,module_order,module
                FROM graph_module_snapshots WHERE assessment_id=:id"""),
                {"id": assessment_id}).all()
            for selector, order, stored_module in existing_rows:
                expected = expected_by_selector.get(selector)
                if expected is None or expected[0] != order or expected[1] != stored_module:
                    raise HTTPException(409, "Partially persisted graph modules conflict with staged graph")
            # Persist each staged chunk in its own transaction. A process or
            # database restart can resume safely after the consistency check.
            module_offset = 0
            for index in range(total):
                with database() as chunk_conn:
                    chunk_conn.execute(text("""INSERT INTO graph_module_snapshots
                        (assessment_id,module_selector,module_order,module,node_count,edge_count)
                        SELECT CAST(:assessment_id_insert AS varchar(120)),
                               COALESCE(item->>'module_selector', item->>'module'),
                               :module_offset + modules.ordinal,
                               item,
                               jsonb_array_length(COALESCE(item->'nodes','[]'::jsonb)),
                               jsonb_array_length(COALESCE(item->'edges','[]'::jsonb))
                        FROM graph_upload_chunks staged
                        CROSS JOIN LATERAL jsonb_array_elements(
                            COALESCE(CAST(staged.modules AS jsonb)->'module_results','[]'::jsonb)
                        ) WITH ORDINALITY AS modules(item, ordinal)
                        WHERE staged.assessment_id=CAST(:assessment_id_filter AS varchar(120))
                          AND staged.chunk_index=:idx
                        ON CONFLICT (assessment_id,module_selector) DO NOTHING"""),
                        {"assessment_id_insert": assessment_id,
                         "assessment_id_filter": assessment_id,
                         "idx": index, "module_offset": module_offset})
                module_offset += chunk_module_counts[index]

            with database() as verify_conn:
                indexed_count = verify_conn.execute(text(
                    "SELECT COUNT(*) FROM graph_module_snapshots WHERE assessment_id=:id"
                ), {"id": assessment_id}).scalar_one()
            if indexed_count != module_count:
                raise HTTPException(500, f"Module persistence incomplete: stored {indexed_count} of {module_count}")

            # PostgreSQL graph reads use graph_module_snapshots. Keep the
            # snapshot document as compact metadata instead of materializing
            # a second, monolithic copy of every node, edge and module.
            compact_graph = {**metadata, "module_results": [], "nodes": [], "edges": []}
            conn.execute(text("""INSERT INTO graph_snapshots
                (assessment_id,source_commit,product,schema_version,graph_document,node_count,edge_count,module_count)
                VALUES (:id,:commit,:product,:schema,:document,:nodes,:edges,:modules)"""),
                {"id": assessment_id, "commit": metadata["source_commit"],
                 "product": envelope.get("product") or "Apache NiFi",
                 "schema": metadata["schema_version"],
                 "document": json.dumps(compact_graph, separators=(",", ":"), ensure_ascii=False),
                 "nodes": node_count, "edges": edge_count, "modules": module_count})
        else:
            # SQLite is used for local development/tests; its small fixtures can
            # be assembled in-process. Production PostgreSQL uses the bounded path.
            modules, graph_nodes, graph_edges = [], [], []
            for index in range(total):
                row = conn.execute(text("""SELECT modules FROM graph_upload_chunks
                    WHERE assessment_id=:id AND chunk_index=:idx"""),
                    {"id": assessment_id, "idx": index}).fetchone()
                part = json.loads(row[0])
                modules.extend(part.get("module_results", []))
                graph_nodes.extend(part.get("nodes", []))
                graph_edges.extend(part.get("edges", []))
            graph = {**metadata, "nodes": graph_nodes, "edges": graph_edges,
                     "module_results": modules}
            assembled = json.dumps(graph, separators=(",", ":"), ensure_ascii=False)
            if prior:
                raise HTTPException(409, "Assessment graph already exists")
            conn.execute(text("""INSERT INTO graph_snapshots
                (assessment_id,source_commit,product,schema_version,graph_document,node_count,edge_count,module_count)
                VALUES (:id,:commit,:product,:schema,:document,:nodes,:edges,:modules)"""),
                {"id": assessment_id, "commit": metadata["source_commit"],
                 "product": envelope.get("product") or "Apache NiFi",
                 "schema": metadata["schema_version"], "document": assembled,
                 "nodes": node_count, "edges": edge_count, "modules": module_count})

        # PostgreSQL modules were persisted incrementally above. SQLite's
        # compact test/local path still builds its projection on first read.
        if not IS_POSTGRES:
            ensure_graph_module_index(conn, assessment_id)

        conn.execute(text("DELETE FROM graph_upload_chunks WHERE assessment_id=:id"),
                     {"id": assessment_id})
    return {"assessment_id": assessment_id, "duplicate": False, "modules": module_count,
            "nodes": node_count, "edges": edge_count, "status": "persisted"}



def ensure_graph_module_index(conn, assessment_id: str):
    """Materialize module JSON once; explorer requests no longer rescan the full graph."""
    if not IS_POSTGRES:
        return
    indexed = conn.execute(text(
        "SELECT 1 FROM graph_module_snapshots WHERE assessment_id=:id LIMIT 1"
    ), {"id": assessment_id}).fetchone()
    if indexed:
        return
    conn.execute(text("""
        INSERT INTO graph_module_snapshots
            (assessment_id, module_selector, module_order, module, node_count, edge_count)
        SELECT g.assessment_id, COALESCE(elem->>'module_selector', elem->>'module'),
               modules.ordinal, elem,
               jsonb_array_length(COALESCE(elem->'nodes', '[]'::jsonb)),
               jsonb_array_length(COALESCE(elem->'edges', '[]'::jsonb))
        FROM graph_snapshots g
        CROSS JOIN LATERAL jsonb_array_elements(
            g.graph_document::jsonb->'module_results'
        ) WITH ORDINALITY AS modules(elem, ordinal)
        WHERE g.assessment_id=:id
          AND COALESCE(elem->>'module_selector', elem->>'module') IS NOT NULL
        ON CONFLICT (assessment_id, module_selector) DO NOTHING
    """), {"id": assessment_id})


@app.get("/api/graphs")
def list_graphs(user: str = Depends(current_user)):
    with database() as conn:
        rows = conn.execute(text("""SELECT assessment_id,source_commit,product,schema_version,
            node_count,edge_count,module_count,created_at FROM graph_snapshots ORDER BY created_at DESC""")).mappings().all()
    return {"graphs": [dict(row) for row in rows]}


def _load_graph(conn, assessment_id: str):
    """SQLite/local fallback. PostgreSQL graph reads use module-scoped JSONB queries."""
    row = conn.execute(text("SELECT graph_document FROM graph_snapshots WHERE assessment_id=:id"),
                       {"id": assessment_id}).fetchone()
    if row is None:
        raise HTTPException(404, "Dependency graph not found for assessment")
    return json.loads(row[0])


@app.get("/api/graphs/{assessment_id}/modules")
def graph_modules(assessment_id: str, q: str = "", offset: int = 0, limit: int = 100,
                  user: str = Depends(current_user)):
    if offset < 0 or limit < 1 or limit > 250:
        raise HTTPException(400, "Use offset >= 0 and limit between 1 and 250")
    query = q.strip().lower()
    with database() as conn:
        if IS_POSTGRES:
            exists = conn.execute(text("SELECT 1 FROM graph_snapshots WHERE assessment_id=:id"),
                                  {"id": assessment_id}).fetchone()
            if not exists:
                raise HTTPException(404, "Dependency graph not found for assessment")
            ensure_graph_module_index(conn, assessment_id)
            filter_sql = " AND lower(module_selector) LIKE :query" if query else ""
            params = {"id": assessment_id, "offset": offset, "limit": limit}
            if query:
                params["query"] = f"%{query}%"
            total = conn.execute(text(
                "SELECT COUNT(*) FROM graph_module_snapshots WHERE assessment_id=:id" + filter_sql
            ), params).scalar_one()
            rows = conn.execute(text("""
                SELECT module->>'module' AS module, module_selector, node_count, edge_count
                FROM graph_module_snapshots WHERE assessment_id=:id
            """ + filter_sql + " ORDER BY module_order OFFSET :offset LIMIT :limit"),
                params).mappings().all()
            modules = [dict(row) for row in rows]
        else:
            graph = _load_graph(conn, assessment_id)
            selected = [module for module in graph["module_results"]
                        if not query or query in str(module.get("module_selector") or module.get("module") or "").lower()]
            total = len(selected)
            modules = [{"module": m.get("module"), "module_selector": m.get("module_selector"),
                        "node_count": len(m.get("nodes", [])), "edge_count": len(m.get("edges", []))}
                       for m in selected[offset:offset + limit]]
    return {"assessment_id": assessment_id, "total": total, "offset": offset,
            "limit": limit, "modules": modules}


@app.get("/api/graphs/{assessment_id}/modules/detail")
def graph_module_detail(assessment_id: str, selector: str,
                        user: str = Depends(current_user)):
    with database() as conn:
        if IS_POSTGRES:
            exists = conn.execute(text("SELECT 1 FROM graph_snapshots WHERE assessment_id=:id"),
                                  {"id": assessment_id}).fetchone()
            if not exists:
                raise HTTPException(404, "Dependency graph not found for assessment")
            ensure_graph_module_index(conn, assessment_id)
            row = conn.execute(text("""
                SELECT g.source_commit, m.module FROM graph_module_snapshots m
                JOIN graph_snapshots g USING (assessment_id)
                WHERE m.assessment_id=:id AND m.module_selector=:selector
            """), {"id": assessment_id, "selector": selector}).first()
            if row is None:
                raise HTTPException(404, "Module not found in this graph snapshot")
            module = row[1]
            if isinstance(module, str):
                module = json.loads(module)
            return {"assessment_id": assessment_id, "source_commit": row[0], "module": module}
        graph = _load_graph(conn, assessment_id)
    for module in graph["module_results"]:
        if selector in {module.get("module_selector"), module.get("module")}:
            return {"assessment_id": assessment_id, "source_commit": graph.get("source_commit"), "module": module}
    raise HTTPException(404, "Module not found in this graph snapshot")



def _dependency_module(assessment_id: str, selector: str, conn):
    if IS_POSTGRES:
        exists = conn.execute(text("SELECT 1 FROM graph_snapshots WHERE assessment_id=:id"),
                              {"id": assessment_id}).fetchone()
        if not exists:
            raise HTTPException(404, "Dependency graph not found for assessment")
        ensure_graph_module_index(conn, assessment_id)
        row = conn.execute(text("""
            SELECT module FROM graph_module_snapshots
            WHERE assessment_id=:id AND module_selector=:selector
        """), {"id": assessment_id, "selector": selector}).first()
        if row is None:
            raise HTTPException(404, "Module not found in this graph snapshot")
        module = row[0]
        return json.loads(module) if isinstance(module, str) else module
    graph = _load_graph(conn, assessment_id)
    module = next((m for m in graph.get("module_results", [])
                   if selector in {m.get("module_selector"), m.get("module")}), None)
    if module is None:
        raise HTTPException(404, "Module not found in this graph snapshot")
    return module


def _dependency_edge_scope(edge: dict) -> str | None:
    """Return the raw dependency scope from explicit edge data or Maven coordinate."""
    explicit = edge.get("scope")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip().lower()
    attributes = edge.get("attributes") or {}
    for key in ("scope", "dependency_scope", "maven_scope"):
        value = attributes.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip().lower()

    # Graph Explorer's Maven coordinates retain the resolver's trailing scope:
    # group:artifact:type:version:scope or group:artifact:type:classifier:version:scope.
    target = str(edge.get("to") or "")
    parts = target.split(":")
    if len(parts) in (5, 6):
        candidate = parts[-1].strip().lower()
        if candidate in {"compile", "runtime", "test", "provided", "system", "import"}:
            return candidate
    return None


def _dependency_occurrence_paths(module: dict, coordinate: str, limit: int = 25):
    """Return selected root-to-parent paths plus every exact incoming occurrence."""
    nodes = {n.get("coordinate") for n in module.get("nodes", []) if n.get("coordinate")}
    if coordinate not in nodes:
        raise HTTPException(404, "Dependency coordinate not found in module")
    edges = [e for e in module.get("edges", [])
             if e.get("from") in nodes and e.get("to") in nodes]
    incoming = [e for e in edges if e.get("to") == coordinate]
    if not incoming:
        return {"paths": [], "occurrences": [], "complete": True, "truncated": False}
    selected = [e for e in edges if e.get("resolution_status", "selected") != "omitted"]
    parents = {}
    for edge in selected:
        parents.setdefault(edge["to"], []).append(edge["from"])
    roots = set()
    for node in nodes:
        if not parents.get(node):
            roots.add(node)
    # A dependency tree can have multiple roots. Walk backwards from each
    # occurrence's parent, retaining every bounded simple path to a root.
    paths, occurrences = [], []
    max_paths = max(1, min(int(limit), 100))
    truncated = False
    for edge in incoming:
        parent = edge["from"]
        queue = [(parent, [parent])]
        parent_paths = []
        states = 0
        while queue:
            current, reverse_path = queue.pop(0)
            states += 1
            if states > 10000 or len(parent_paths) >= max_paths:
                truncated = True
                break
            ancestors = [p for p in parents.get(current, []) if p not in reverse_path]
            if not ancestors:
                parent_paths.append(list(reversed(reverse_path)))
                continue
            for ancestor in ancestors:
                queue.append((ancestor, reverse_path + [ancestor]))
        if not parent_paths:
            parent_paths = [[parent]]
        occurrence_paths = []
        for path in parent_paths:
            full = path + [coordinate]
            occurrence_paths.append(full)
            if len(paths) < max_paths:
                paths.append({"nodes": full, "edge": edge})
            else:
                truncated = True
        occurrences.append({
            "edge_id": edge.get("edge_id"),
            "from": edge.get("from"), "to": edge.get("to"),
            "resolution_status": edge.get("resolution_status", "selected"),
            "omission_reason": edge.get("omission_reason"),
            "scope": _dependency_edge_scope(edge),
            "occurrence_index": edge.get("occurrence_index"),
            "attributes": edge.get("attributes") or {},
            "paths": occurrence_paths,
        })
    return {"paths": paths, "occurrences": occurrences,
            "complete": not truncated, "truncated": truncated}


@app.get("/api/graphs/{assessment_id}/dependencies")
def graph_dependency_search(assessment_id: str, selector: str, q: str = "",
                            offset: int = 0, limit: int = 50,
                            user: str = Depends(current_user)):
    if offset < 0 or limit < 1 or limit > 100:
        raise HTTPException(400, "Use offset >= 0 and limit between 1 and 100")
    query = q.strip().lower()
    if query and len(query) < 2:
        raise HTTPException(400, "Enter at least two characters to search dependencies")
    with database() as conn:
        module = _dependency_module(assessment_id, selector, conn)
    matches = []
    module_edges = module.get("edges", [])
    for node in module.get("nodes", []):
        coordinate = str(node.get("coordinate") or "")
        searchable = " ".join(str(node.get(k) or "") for k in
                              ("coordinate", "purl", "canonical_package_id", "package_name",
                               "group_id", "artifact_id", "version")).lower()
        if not query or query not in searchable:
            continue
        incoming = [e for e in module_edges if e.get("to") == coordinate]
        matches.append({
            "coordinate": coordinate, "purl": node.get("purl"),
            "canonical_package_id": node.get("canonical_package_id"),
            "package_name": node.get("package_name") or node.get("artifact_id") or coordinate,
            "version": node.get("version"),
            "occurrence_count": len(incoming),
            "selected_occurrences": sum(e.get("resolution_status", "selected") != "omitted" for e in incoming),
            "omitted_occurrences": sum(e.get("resolution_status") == "omitted" for e in incoming),
        })
    matches.sort(key=lambda item: (item["package_name"].lower(), item["coordinate"]))
    return {"assessment_id": assessment_id, "selector": selector, "query": query,
            "module": module.get("module"),
            "node_count": len(module.get("nodes", [])),
            "edge_count": len(module_edges),
            "selected_edge_count": sum(e.get("resolution_status", "selected") != "omitted" for e in module_edges),
            "omitted_edge_count": sum(e.get("resolution_status") == "omitted" for e in module_edges),
            "total": len(matches), "offset": offset, "limit": limit,
            "dependencies": matches[offset:offset + limit]}


@app.get("/api/graphs/{assessment_id}/dependency-paths")
def graph_dependency_paths(assessment_id: str, selector: str, coordinate: str,
                           limit: int = 25, user: str = Depends(current_user)):
    if limit < 1 or limit > 100:
        raise HTTPException(400, "limit must be between 1 and 100")
    with database() as conn:
        module = _dependency_module(assessment_id, selector, conn)
    result = _dependency_occurrence_paths(module, coordinate, limit)
    return {"assessment_id": assessment_id, "selector": selector,
            "coordinate": coordinate, "module": module.get("module"),
            **result}


@app.get("/api/graphs/{assessment_id}/risk-index")
def graph_risk_index(assessment_id: str, selector: str = "", user: str = Depends(current_user)):
    """Return vulnerability correlation for one module; omit selector only for legacy full-index clients."""
    selector = selector.strip()
    with database() as conn:
        exists = conn.execute(text("SELECT 1 FROM graph_snapshots WHERE assessment_id=:id"),
                              {"id": assessment_id}).fetchone()
        if not exists:
            raise HTTPException(404, "Dependency graph not found for assessment")
        if IS_POSTGRES:
            if selector:
                history_filter = json.dumps({"module_impact_history": [{
                    "assessment_id": assessment_id,
                    "module_matches": [{"module_selector": selector}]
                }]}, separators=(",", ":"))
                latest_filter = json.dumps({"latest_module_impact": {
                    "assessment_id": assessment_id,
                    "module_matches": [{"module_selector": selector}]
                }}, separators=(",", ":"))
                rows = conn.execute(text("""
                    SELECT document FROM finding_records
                    WHERE document @> CAST(:history_filter AS jsonb)
                       OR document @> CAST(:latest_filter AS jsonb)
                """), {"history_filter": history_filter, "latest_filter": latest_filter}).all()
            else:
                rows = conn.execute(text("""
                    SELECT document FROM finding_records
                    WHERE (jsonb_typeof(document->'module_impact_history')='array'
                           AND jsonb_array_length(document->'module_impact_history') > 0)
                       OR jsonb_typeof(document->'latest_module_impact')='object'
                """)).all()
            findings = [row[0] for row in rows]
        else:
            findings = list(read_state(conn)["findings"].values())
    index = {}
    for finding in findings:
        impacts = finding.get("module_impact_history") or []
        if not impacts and finding.get("latest_module_impact"):
            impacts = [finding["latest_module_impact"]]
        observation = next(
            (item for item in reversed(finding.get("observation_history") or [])
             if item.get("assessment_id") == assessment_id),
            _latest_observation(finding),
        )
        compact = {
            "finding_id": finding.get("finding_id"), "advisory_id": finding.get("advisory_id"),
            "package_name": finding.get("package_name"), "package_version": finding.get("package_version"),
            "disposition": finding.get("disposition"), "remediation_status": finding.get("remediation_status"),
            "fixed_versions": observation.get("fixed_versions", []),
        }
        for impact in impacts:
            if impact.get("assessment_id") != assessment_id:
                continue
            for match in impact.get("module_matches") or []:
                module_selector, coordinate = match.get("module_selector"), match.get("dependency_coordinate")
                if selector and module_selector != selector:
                    continue
                if module_selector and coordinate:
                    key = json.dumps([module_selector, coordinate], separators=(",", ":"))
                    impact_summary = {
                        field: impact.get(field) for field in (
                            "status", "applicability_status", "applicability_reason",
                            "maven_identity", "affected_versions", "affected_ranges",
                            "impacted_module_count", "reason", "identity_resolution",
                        ) if impact.get(field) is not None
                    }
                    observation_summary = {
                        field: observation.get(field) for field in (
                            "severity", "fixed_versions", "affected_versions",
                            "affected_ranges", "scanner_sources", "observed_at",
                        ) if field in observation and observation.get(field) is not None
                    }
                    index.setdefault(key, []).append({
                        "finding": compact, "impact": impact_summary,
                        "observation": observation_summary,
                    })
    return {"assessment_id": assessment_id, "selector": selector or None, "matches": index}


@app.get("/api/graphs/{assessment_id}/paths")
def graph_paths(assessment_id: str, selector: str, source: str, target: str,
                limit: int = 5, user: str = Depends(current_user)):
    if limit < 1 or limit > 20:
        raise HTTPException(400, "limit must be between 1 and 20")
    with database() as conn:
        if IS_POSTGRES:
            exists = conn.execute(text("SELECT 1 FROM graph_snapshots WHERE assessment_id=:id"),
                                  {"id": assessment_id}).fetchone()
            if not exists:
                raise HTTPException(404, "Dependency graph not found for assessment")
            ensure_graph_module_index(conn, assessment_id)
            row = conn.execute(text("""
                SELECT module FROM graph_module_snapshots
                WHERE assessment_id=:id AND module_selector=:selector
            """), {"id": assessment_id, "selector": selector}).first()
            if row is None:
                raise HTTPException(404, "Module not found")
            module = row[0]
            if isinstance(module, str):
                module = json.loads(module)
        else:
            graph = _load_graph(conn, assessment_id)
            module = next((m for m in graph["module_results"]
                           if selector in {m.get("module_selector"), m.get("module")}), None)
    if module is None:
        raise HTTPException(404, "Module not found")
    known = {n.get("coordinate") for n in module.get("nodes", [])}
    if source not in known or target not in known:
        raise HTTPException(404, "Source or target coordinate not found in module")
    adjacency = {}
    for edge in module.get("edges", []):
        if edge.get("resolution_status", "selected") == "omitted":
            continue
        adjacency.setdefault(edge.get("from"), []).append(edge.get("to"))
    from collections import deque
    queue = deque([(source, [source])])
    shortest = None
    paths = []
    while queue and len(paths) < limit:
        current, path = queue.popleft()
        if shortest is not None and len(path) > shortest:
            break
        if current == target:
            shortest = len(path)
            paths.append(path)
            continue
        for nxt in sorted(set(adjacency.get(current, []))):
            if nxt not in path:
                queue.append((nxt, path + [nxt]))
    return {"assessment_id": assessment_id, "module": selector, "source": source,
            "target": target, "paths": paths, "path_count": len(paths),
            "semantics": "Selected dependency paths indicate dependency presence, not code reachability or exploitability."}


@app.get("/api/remediation")
def remediation_workspace(status: str = "", severity: str = "", q: str = "",
                           offset: int = 0, limit: int = 100,
                           user: str = Depends(current_user)):
    if offset < 0 or limit < 1 or limit > 200:
        raise HTTPException(400, "Use offset >= 0 and limit between 1 and 200")
    if IS_POSTGRES:
        clauses, params = [], {"offset": offset, "limit": limit}
        if status:
            clauses.append("remediation_status=:status"); params["status"] = status
        if severity:
            clauses.append("severity=:severity"); params["severity"] = severity.upper()
        if q.strip():
            clauses.append("(lower(finding_id || ' ' || advisory_id || ' ' || package_name || ' ' || package_version) LIKE :query)")
            params["query"] = "%" + q.strip().lower() + "%"
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with database() as conn:
            total = conn.execute(text("SELECT COUNT(*) FROM finding_records" + where), params).scalar_one()
            rows = conn.execute(text("""
                SELECT document FROM finding_records
            """ + where + """ ORDER BY CASE WHEN remediation_status='verified' THEN 1 ELSE 0 END,
                package_name, finding_id OFFSET :offset LIMIT :limit"""), params).all()
        return {"total": total, "offset": offset, "limit": limit,
                "findings": [_finding_summary(row[0]) for row in rows]}
    with database() as conn:
        state = read_state(conn)
    query = q.strip().lower()
    result = []
    for item in state["findings"].values():
        latest = _latest_observation(item)
        if status and item.get("remediation_status") != status:
            continue
        if severity and str(latest.get("severity") or "").upper() != severity.upper():
            continue
        haystack = " ".join(str(item.get(k) or "") for k in
                            ("finding_id", "advisory_id", "package_name", "package_version")).lower()
        if query and query not in haystack:
            continue
        result.append(item)
    result.sort(key=lambda item: (item.get("remediation_status") == "verified",
                                  item.get("package_name") or ""))
    return {"total": len(result), "offset": offset, "limit": limit,
            "findings": [_finding_summary(item) for item in result[offset:offset + limit]]}


@app.post("/api/assessments/ingest")
async def ingest(assessment_id:str=Form(min_length=1,max_length=120),source_commit:str=Form(default="",max_length=80),findings_file:UploadFile=File(...),user:str=Depends(current_user)):
    if not findings_file.filename or not findings_file.filename.endswith(".json"): raise HTTPException(400,"Upload vulnerability-findings.json")
    raw=await findings_file.read(25*1024*1024+1)
    if len(raw)>25*1024*1024: raise HTTPException(413,"Assessment findings file exceeds 25 MiB")
    try:
        payload=json.loads(raw.decode("utf-8"))
        if not isinstance(payload,dict) or not isinstance(payload.get("findings"),list): raise ValueError("Expected an object containing a findings array")
        with database() as conn:
            state=read_state(conn,lock=True); ingest_observations(state,payload,assessment_id,source_commit); write_state(conn,state)
    except (ValueError,UnicodeDecodeError) as exc: raise HTTPException(400,str(exc)) from exc
    return {"assessment_id":assessment_id,"findings_ingested":len(payload["findings"])}

class DecisionRequest(BaseModel):
    disposition:str
    rationale:str=Field(min_length=3,max_length=4000)
    evidence_references:list[str]=Field(min_length=1,max_length=20)
    review_by:str|None=None
class RemediationRequest(BaseModel):
    status:str
    rationale:str=Field(min_length=3,max_length=4000)
    owner:str=Field(min_length=2,max_length=200)
    evidence_references:list[str]=Field(min_length=1,max_length=20)

@app.post("/api/findings/{finding_id}/decision")
def decide(finding_id:str,request:DecisionRequest,user:str=Depends(current_user)):
    if request.disposition not in DISPOSITIONS: raise HTTPException(400,"Unsupported disposition")
    with database() as conn:
        state=read_state(conn,lock=True)
        try: record_decision(state,finding_id,request.disposition,request.rationale,user,request.evidence_references,request.review_by)
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc
        write_state(conn,state,sync_findings=False)
        sync_finding_record(conn, state["findings"][finding_id])
    return {"finding_id":finding_id,"disposition":request.disposition,"reviewer":user}

@app.post("/api/findings/{finding_id}/remediation")
def remediate(finding_id:str,request:RemediationRequest,user:str=Depends(current_user)):
    if request.status not in REMEDIATION_STATES: raise HTTPException(400,"Unsupported remediation status")
    with database() as conn:
        state=read_state(conn,lock=True)
        try: record_remediation(state,finding_id,request.status,request.rationale,request.owner,request.evidence_references)
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc
        write_state(conn,state,sync_findings=False)
        sync_finding_record(conn, state["findings"][finding_id])
    return {"finding_id":finding_id,"remediation_status":request.status}

@app.get("/api/report.md")
def report(user:str=Depends(current_user)):
    with database() as conn: state=read_state(conn)
    return PlainTextResponse(render_report(state),media_type="text/markdown")