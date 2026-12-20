"""EOSA private dashboard: OIDC login, PostgreSQL persistence, and finding workflows."""
from __future__ import annotations
import json, os, hashlib, hmac, time, zlib
from contextlib import contextmanager
from pathlib import Path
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
        }
        if request.method in {"POST","PUT","PATCH","DELETE"} and not AUTH_DISABLED and request.url.path not in machine_ingest_paths:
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
            conn.execute(text("DELETE FROM finding_records"))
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
    conn.execute(text("""CREATE TABLE IF NOT EXISTS assessment_inventory_uploads (
        assessment_id VARCHAR(120) PRIMARY KEY, source_commit VARCHAR(64) NOT NULL,
        product VARCHAR(200) NOT NULL, total_chunks INTEGER NOT NULL,
        expected_counts TEXT NOT NULL, metadata TEXT NOT NULL,
        status VARCHAR(20) NOT NULL DEFAULT 'staging',
        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    )"""))
    conn.execute(text("""CREATE TABLE IF NOT EXISTS assessment_inventory_upload_chunks (
        assessment_id VARCHAR(120) NOT NULL, chunk_index INTEGER NOT NULL,
        document TEXT NOT NULL, sha256 VARCHAR(64) NOT NULL,
        PRIMARY KEY (assessment_id, chunk_index)
    )"""))
    conn.execute(text("""CREATE TABLE IF NOT EXISTS assessment_inventory_records (
        assessment_id VARCHAR(120) NOT NULL, record_type VARCHAR(40) NOT NULL,
        record_index INTEGER NOT NULL, package_id VARCHAR(500) NOT NULL DEFAULT '',
        name TEXT NOT NULL DEFAULT '', namespace TEXT NOT NULL DEFAULT '',
        version TEXT NOT NULL DEFAULT '', purl TEXT NOT NULL DEFAULT '',
        ecosystem TEXT NOT NULL DEFAULT '', document TEXT NOT NULL,
        PRIMARY KEY (assessment_id, record_type, record_index)
    )"""))
    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_assessment_inventory_package ON assessment_inventory_records(assessment_id,record_type,name,version)"))
    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_assessment_inventory_package_id ON assessment_inventory_records(assessment_id,record_type,package_id)"))
    conn.execute(text("""CREATE TABLE IF NOT EXISTS graph_upload_chunks (assessment_id VARCHAR(120) NOT NULL, chunk_index INTEGER NOT NULL, total_chunks INTEGER NOT NULL, metadata TEXT NOT NULL, modules TEXT NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (assessment_id, chunk_index))"""))
    conn.execute(text("""CREATE TABLE IF NOT EXISTS graph_module_snapshots (
        assessment_id VARCHAR(120) NOT NULL, module_selector VARCHAR(500) NOT NULL,
        module_order INTEGER NOT NULL, module JSONB NOT NULL,
        node_count INTEGER NOT NULL, edge_count INTEGER NOT NULL,
        PRIMARY KEY (assessment_id, module_selector)
    )"""))
    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_graph_module_order ON graph_module_snapshots(assessment_id, module_order)"))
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
    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_finding_records_severity ON finding_records(severity)"))
    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_finding_records_disposition ON finding_records(disposition)"))
    conn.execute(text("CREATE INDEX IF NOT EXISTS ix_finding_records_remediation ON finding_records(remediation_status)"))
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

def current_user(request:Request):
    if AUTH_DISABLED: return "local-development"
    email=request.session.get("user_email")
    if not email: raise HTTPException(401,"Authentication required")
    return str(email)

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
    return {"assessment_id":assessment_id,"findings_ingested":len(findings),
            "canonical_packages": len(inventory_document["canonical_packages"]) if inventory_document else 0,
            "vulnerability_matches": len(vulnerability_document["findings"]) if vulnerability_document else 0,
            **impact_stats,"duplicate":False,"status":"ingested"}




def _ingest_bearer(request: Request):
    if not EOSA_INGEST_TOKEN:
        raise HTTPException(503, "Machine ingestion is not configured")
    scheme, _, credential = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not credential or not hmac.compare_digest(
        credential.encode("utf-8"), EOSA_INGEST_TOKEN.encode("utf-8")
    ):
        raise HTTPException(401, "Invalid ingestion credentials")


@app.post("/api/assessments/ingest/github/chunk")
async def ingest_assessment_inventory_chunk(request: Request):
    _ingest_bearer(request)
    raw = await request.body()
    if len(raw) > 10 * 1024 * 1024:
        raise HTTPException(413, "Inventory chunk exceeds 10 MiB")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(400, "Request body must be valid UTF-8 JSON") from exc
    if not isinstance(payload, dict):
        raise HTTPException(400, "Expected a JSON object")
    assessment_id = str(payload.get("assessment_id") or "").strip()
    source_commit = str(payload.get("source_commit") or "").strip()
    product = str(payload.get("product") or "").strip()
    index, total = payload.get("chunk_index"), payload.get("total_chunks")
    arrays = payload.get("records")
    metadata = payload.get("metadata")
    expected_counts = payload.get("expected_counts")
    if not assessment_id or len(assessment_id) > 120:
        raise HTTPException(400, "assessment_id is required")
    if len(source_commit) not in (40, 64) or any(c not in "0123456789abcdefABCDEF" for c in source_commit):
        raise HTTPException(400, "source_commit must be a 40- or 64-character hexadecimal commit")
    if not product or len(product) > 200:
        raise HTTPException(400, "product is required")
    if not isinstance(index, int) or isinstance(index, bool) or not isinstance(total, int) or isinstance(total, bool) or total < 1 or total > 10000 or index < 0 or index >= total:
        raise HTTPException(400, "Invalid chunk_index or total_chunks")
    if not isinstance(arrays, dict) or set(arrays) != {"canonical_packages", "package_observations", "package_module_associations", "findings", "unmatched_observations"}:
        raise HTTPException(400, "records must contain all five canonical inventory and vulnerability arrays")
    if not isinstance(metadata, dict) or not isinstance(expected_counts, dict):
        raise HTTPException(400, "metadata and expected_counts are required")
    if metadata.get("schema_version") != "1.0" or metadata.get("assessment_id") != assessment_id or str(metadata.get("source_commit") or "").lower() != source_commit.lower():
        raise HTTPException(409, "Inventory metadata assessment ID, commit, or schema mismatch")
    required_counts = set(arrays)
    if set(expected_counts) != required_counts or any(not isinstance(expected_counts[k], int) or expected_counts[k] < 0 for k in required_counts):
        raise HTTPException(400, "expected_counts must declare non-negative counts for every record array")
    if any(not isinstance(arrays[k], list) or any(not isinstance(x, dict) for x in arrays[k]) for k in required_counts):
        raise HTTPException(400, "Each records value must be an array of JSON objects")
    canonical = {k: v for k, v in payload.items() if k not in {"records"}}
    document = json.dumps(canonical | {"records": arrays}, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256(document.encode("utf-8")).hexdigest()
    with database() as conn:
        existing = conn.execute(text("SELECT source_commit,product,total_chunks,expected_counts,metadata,status FROM assessment_inventory_uploads WHERE assessment_id=:id"), {"id": assessment_id}).first()
        counts_json = json.dumps(expected_counts, sort_keys=True, separators=(",", ":"))
        metadata_json = json.dumps(metadata, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        if existing:
            if (existing[0].lower() != source_commit.lower() or existing[1] != product or existing[2] != total
                or existing[3] != counts_json or existing[4] != metadata_json):
                raise HTTPException(409, "Assessment upload metadata conflicts with the existing upload")
            if existing[5] == "complete":
                raise HTTPException(409, "Assessment inventory is already finalized")
        else:
            conn.execute(text("""INSERT INTO assessment_inventory_uploads
                (assessment_id,source_commit,product,total_chunks,expected_counts,metadata,status)
                VALUES (:id,:commit,:product,:total,:counts,:metadata,'staging')"""),
                {"id":assessment_id,"commit":source_commit,"product":product,"total":total,
                 "counts":counts_json,"metadata":metadata_json})
        prior = conn.execute(text("SELECT sha256 FROM assessment_inventory_upload_chunks WHERE assessment_id=:id AND chunk_index=:idx"),
                             {"id":assessment_id,"idx":index}).first()
        if prior and prior[0] != digest:
            raise HTTPException(409, "Chunk index already exists with different content")
        if not prior:
            conn.execute(text("""INSERT INTO assessment_inventory_upload_chunks
                (assessment_id,chunk_index,document,sha256) VALUES (:id,:idx,:document,:sha)"""),
                {"id":assessment_id,"idx":index,"document":document,"sha":digest})
        received = conn.execute(text("SELECT COUNT(*) FROM assessment_inventory_upload_chunks WHERE assessment_id=:id"),
                                {"id":assessment_id}).scalar_one()
    return {"assessment_id":assessment_id,"chunk_index":index,"received_chunks":received,
            "total_chunks":total,"duplicate":bool(prior),"status":"staging"}


@app.post("/api/assessments/ingest/github/finalize")
async def finalize_assessment_inventory_upload(request: Request):
    _ingest_bearer(request)
    raw = await request.body()
    if len(raw) > 64 * 1024:
        raise HTTPException(413, "Finalize request exceeds 64 KiB")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(400, "Request body must be valid UTF-8 JSON") from exc
    if not isinstance(payload, dict) or not payload.get("assessment_id"):
        raise HTTPException(400, "assessment_id is required")
    assessment_id = str(payload["assessment_id"])
    with database() as conn:
        upload = conn.execute(text("""SELECT source_commit,product,total_chunks,expected_counts,metadata,status
            FROM assessment_inventory_uploads WHERE assessment_id=:id"""), {"id":assessment_id}).first()
        if upload is None:
            raise HTTPException(404, "Assessment inventory upload not found")
        if upload[5] == "complete":
            return {"assessment_id":assessment_id,"status":"already_finalized","duplicate":True}
        chunks = conn.execute(text("""SELECT chunk_index,document FROM assessment_inventory_upload_chunks
            WHERE assessment_id=:id ORDER BY chunk_index"""), {"id":assessment_id}).all()
        if len(chunks) != upload[2] or [x[0] for x in chunks] != list(range(upload[2])):
            raise HTTPException(409, "Inventory upload is incomplete; all chunk indexes are required")
        expected = json.loads(upload[3])
        metadata = json.loads(upload[4])
        totals = {key: 0 for key in expected}
        allowed = {"canonical_packages", "package_observations", "package_module_associations", "findings", "unmatched_observations"}
        if set(expected) != allowed:
            raise HTTPException(400, "Unexpected inventory record types")
        package_ids = set()
        conn.execute(text("DELETE FROM assessment_inventory_records WHERE assessment_id=:id"), {"id":assessment_id})
        positions = {key: 0 for key in expected}
        # Process one bounded chunk at a time. Do not reconstruct the full
        # 100+ MiB inventory in application memory during finalization.
        for _, encoded in chunks:
            chunk = json.loads(encoded)
            for kind, items in chunk["records"].items():
                if kind not in allowed or not isinstance(items, list):
                    raise HTTPException(400, "Invalid inventory record array")
                for item in items:
                    totals[kind] += 1
                    idx = positions[kind]; positions[kind] += 1
                    package_id = str(item.get("package_id") or "")
                    if kind == "canonical_packages":
                        if not package_id or package_id in package_ids:
                            raise HTTPException(422, "Canonical package IDs must be present and unique")
                        package_ids.add(package_id)
                    conn.execute(text("""INSERT INTO assessment_inventory_records
                        (assessment_id,record_type,record_index,package_id,name,namespace,version,purl,ecosystem,document)
                        VALUES (:id,:kind,:idx,:pid,:name,:namespace,:version,:purl,:ecosystem,:document)"""), {
                        "id":assessment_id,"kind":kind,"idx":idx,"pid":package_id,
                        "name":str(item.get("name") or item.get("package_name") or ""),
                        "namespace":str(item.get("namespace") or ""),
                        "version":str(item.get("version") or item.get("package_version") or ""),
                        "purl":str(item.get("purl") or ""),
                        "ecosystem":str(item.get("ecosystem") or ""),
                        "document":json.dumps(item,separators=(",",":"),ensure_ascii=False)})
        if totals != expected:
            raise HTTPException(409, "Finalized inventory record counts do not match expected_counts")
        if totals["canonical_packages"] != len(package_ids):
            raise HTTPException(422, "Canonical package identity validation failed")
        vuln_meta = metadata.get("vulnerability_assessment", {})
        inventory_meta = metadata.get("inventory", {})
        conn.execute(text("""INSERT INTO assessment_inventory_uploads
            (assessment_id,source_commit,product,total_chunks,expected_counts,metadata,status)
            VALUES (:id,:commit,:product,:total,:counts,:metadata,'complete')
            ON CONFLICT (assessment_id) DO UPDATE SET status='complete'"""), {
            "id":assessment_id,"commit":upload[0],"product":upload[1],"total":upload[2],
            "counts":upload[3],"metadata":upload[4]})
        # Keep a compact compatibility header; the complete record set lives in
        # assessment_inventory_records and is never assembled into a giant JSON value.
        conn.execute(text("DELETE FROM assessment_inventory WHERE assessment_id=:id"), {"id":assessment_id})
    return {"assessment_id":assessment_id,"status":"finalized","duplicate":False,
            "record_counts":totals,"source_commit":upload[0]}


@app.get("/api/assessments/{assessment_id}/inventory")
def assessment_inventory(assessment_id: str, q: str = "", offset: int = 0, limit: int = 100,
                         user: str = Depends(current_user)):
    """Return a bounded canonical package page with attached OSV and Maven evidence."""
    if offset < 0 or limit < 1 or limit > 250:
        raise HTTPException(400, "Use offset >= 0 and limit between 1 and 250")
    with database() as conn:
        staged = conn.execute(text("""SELECT source_commit,product,expected_counts,metadata,status,created_at
            FROM assessment_inventory_uploads WHERE assessment_id=:id"""), {"id":assessment_id}).first()
        if staged and staged[4] == "complete":
            counts = json.loads(staged[2])
            metadata = json.loads(staged[3])
            query = q.strip().lower()
            clauses = ["assessment_id=:id", "record_type='canonical_packages'"]
            params = {"id":assessment_id, "offset":offset, "limit":limit}
            if query:
                clauses.append("(lower(name || ' ' || namespace || ' ' || version || ' ' || purl || ' ' || ecosystem) LIKE :query)")
                params["query"] = "%" + query + "%"
            where = " AND ".join(clauses)
            total = conn.execute(text("SELECT COUNT(*) FROM assessment_inventory_records WHERE " + where), params).scalar_one()
            package_rows = conn.execute(text("""SELECT package_id,document FROM assessment_inventory_records WHERE """ + where +
                " ORDER BY lower(name),version,purl LIMIT :limit OFFSET :offset"), params).all()
            page = [(pid,json.loads(doc)) for pid,doc in package_rows]
            page_ids = [pid for pid,_ in page]
            related = {kind:{} for kind in ("package_observations","package_module_associations","findings")}
            if page_ids:
                # Fetch only related evidence for the current package page.
                marks = []
                bind = {"id":assessment_id}
                for i,pid in enumerate(page_ids):
                    key="pid"+str(i); marks.append(":"+key); bind[key]=pid
                for kind in related:
                    rows = conn.execute(text("""SELECT package_id,document FROM assessment_inventory_records
                        WHERE assessment_id=:id AND record_type=:kind AND package_id IN (""" + ",".join(marks) + ") ORDER BY record_index"),
                        {"id":assessment_id,"kind":kind,**bind}).all()
                    for pid,doc in rows:
                        related[kind].setdefault(pid,[]).append(json.loads(doc))
            packages=[]
            for pid,package in page:
                item=dict(package)
                item["observations"]=related["package_observations"].get(pid,[])
                item["module_associations"]=related["package_module_associations"].get(pid,[])
                item["vulnerabilities"]=related["findings"].get(pid,[])
                item["vulnerability_count"]=len(item["vulnerabilities"])
                item["module_count"]=len({x.get("module_selector") for x in item["module_associations"]})
                packages.append(item)
            def meta_value(key, default):
                return metadata.get(key, default)
            return {
                "assessment_id":assessment_id,"source_commit":staged[0],"product":staged[1],
                "created_at":str(staged[5]),
                "generation":meta_value("generation",{}),"summary":meta_value("summary",{}),
                "vulnerability_summary":meta_value("vulnerability_summary",{}),
                "semantics":meta_value("semantics",{}),
                "package_total":counts.get("canonical_packages",0),"filtered_total":total,
                "offset":offset,"limit":limit,"packages":packages,
                "unmatched_observations":[json.loads(row[0]) for row in conn.execute(text("""SELECT document
                    FROM assessment_inventory_records WHERE assessment_id=:id AND record_type='unmatched_observations'
                    ORDER BY record_index"""), {"id":assessment_id}).all()],
            }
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
    query = q.strip().lower()
    selected = [p for p in packages if not query or query in " ".join(
        str(p.get(k) or "") for k in ("name", "namespace", "version", "purl", "ecosystem")
    ).lower()]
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
        enriched.append(item)
    return {
        "assessment_id": assessment_id, "source_commit": row[0], "product": row[1],
        "created_at": str(row[4]), "generation": inventory.get("generation", {}),
        "summary": inventory.get("summary", {}),
        "vulnerability_summary": vulnerabilities.get("summary", {}),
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
        state = read_state(conn, lock=True)
        existing = next((item for item in state["assessment_history"]
                         if str(item.get("assessment_id")) == assessment_id), None)
        if existing is None:
            raise HTTPException(404, "Assessment ID does not exist; historical evidence cannot create an assessment")
        if str(existing.get("source_commit") or "").lower() != source_commit.lower():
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
        if conn.execute(text("SELECT 1 FROM graph_snapshots WHERE assessment_id=:id"), {"id": assessment_id}).fetchone():
            raise HTTPException(409, "Assessment graph is already finalized")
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

            # Persist each staged chunk in its own transaction. A process or
            # database restart can resume safely: the staged chunks remain and
            # module rows are inserted idempotently by their primary key.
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
