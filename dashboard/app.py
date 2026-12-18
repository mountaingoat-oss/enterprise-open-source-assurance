"""EOSA private dashboard: OIDC login, PostgreSQL persistence, and finding workflows."""
from __future__ import annotations
import json, os, hashlib, hmac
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
app.add_middleware(SessionMiddleware,secret_key=SESSION_SECRET or "local-development-only-change-me",same_site="lax",https_only=not AUTH_DISABLED,max_age=8*60*60)
app.mount("/static",StaticFiles(directory=STATIC_DIR),name="static")
oauth=OAuth()
if OIDC_CLIENT_ID and OIDC_CLIENT_SECRET:
    oauth.register(name="google",server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",client_id=OIDC_CLIENT_ID,client_secret=OIDC_CLIENT_SECRET,client_kwargs={"scope":"openid email profile"})
class SameOriginWrites(BaseHTTPMiddleware):
    async def dispatch(self,request,call_next):
        if request.method in {"POST","PUT","PATCH","DELETE"} and not AUTH_DISABLED and request.url.path != "/api/assessments/ingest/github":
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

def write_state(conn,state):
    conn.execute(text("UPDATE register_state SET document=:document,updated_at=CURRENT_TIMESTAMP WHERE id=1"),{"document":json.dumps(state,separators=(",",":"))})

with database() as conn:
    conn.execute(text("CREATE TABLE IF NOT EXISTS register_state(id INTEGER PRIMARY KEY,document TEXT NOT NULL,updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)"))
    if conn.execute(text("SELECT 1 FROM register_state WHERE id=1")).fetchone() is None:
        conn.execute(text("INSERT INTO register_state(id,document) VALUES(1,:document)"),{"document":json.dumps(new_register("Apache NiFi"))})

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

@app.get("/api/dashboard")
def dashboard(user:str=Depends(current_user)):
    with database() as conn: state=read_state(conn)
    fs=list(state["findings"].values())
    fs.sort(key=lambda f:({"critical":0,"high":1,"moderate":2,"low":3}.get(str((f.get("observation_history") or [{}])[-1].get("severity") or "").lower(),4),f.get("package_name") or "",f["finding_id"]))
    return {"product":state.get("product","unknown"),"updated_at":state["updated_at"],"assessment_history":state["assessment_history"],"total":len(fs),"dispositions":counts(fs,"disposition"),"remediation":counts(fs,"remediation_status"),"latest_observation":counts(fs,"latest_observation_status"),"findings":fs}

@app.get("/api/findings/{finding_id}")
def finding_detail(finding_id:str,user:str=Depends(current_user)):
    with database() as conn: item=read_state(conn)["findings"].get(finding_id)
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
    content_length=request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length)>25*1024*1024: raise HTTPException(413,"Assessment payload exceeds 25 MiB")
        except ValueError: raise HTTPException(400,"Invalid Content-Length")
    chunks=[]; total=0
    async for chunk in request.stream():
        total+=len(chunk)
        if total>25*1024*1024: raise HTTPException(413,"Assessment payload exceeds 25 MiB")
        chunks.append(chunk)
    try: envelope=json.loads(b"".join(chunks).decode("utf-8"))
    except (UnicodeDecodeError,json.JSONDecodeError) as exc: raise HTTPException(400,"Request body must be valid UTF-8 JSON") from exc
    if not isinstance(envelope,dict): raise HTTPException(400,"Expected a JSON object")
    assessment_id=str(envelope.get("assessment_id") or "").strip()
    source_commit=str(envelope.get("source_commit") or "").strip()
    product=str(envelope.get("product") or "").strip()
    findings_document=envelope.get("findings_document")
    impact_document=envelope.get("impact_document")
    if not assessment_id or len(assessment_id)>120: raise HTTPException(400,"assessment_id is required and must be at most 120 characters")
    if len(source_commit) not in (40,64) or any(c not in "0123456789abcdefABCDEF" for c in source_commit): raise HTTPException(400,"source_commit must be a 40- or 64-character hexadecimal commit")
    if not product or len(product)>200: raise HTTPException(400,"product is required and must be at most 200 characters")
    if not isinstance(findings_document,dict) or not isinstance(findings_document.get("findings"),list): raise HTTPException(400,"findings_document must contain a findings array")
    findings=findings_document["findings"]
    if len(findings)>100000 or any(not isinstance(item,dict) for item in findings): raise HTTPException(400,"findings must be an array of at most 100000 objects")
    if impact_document is not None:
        if not isinstance(impact_document,dict): raise HTTPException(400,"impact_document must be a JSON object")
        if any(not isinstance(impact_document.get(key, []),list) for key in ("impacted_findings","unmatched_findings","out_of_scope_findings")):
            raise HTTPException(400,"impact_document finding collections must be arrays")
        if sum(len(impact_document.get(key, [])) for key in ("impacted_findings","unmatched_findings","out_of_scope_findings"))>100000:
            raise HTTPException(400,"impact_document exceeds 100000 records")
    canonical=json.dumps({"assessment_id":assessment_id,"source_commit":source_commit,"product":product,"findings_document":findings_document,"impact_document":impact_document},sort_keys=True,separators=(",",":"),ensure_ascii=False).encode("utf-8")
    fingerprint=hashlib.sha256(canonical).hexdigest()
    with database() as conn:
        state=read_state(conn,lock=True)
        existing=next((item for item in state["assessment_history"] if item["assessment_id"]==assessment_id),None)
        if existing:
            if existing.get("payload_sha256")==fingerprint:
                return {"assessment_id":assessment_id,"findings_ingested":existing["findings_observed"],"duplicate":True,"status":"already_ingested"}
            raise HTTPException(409,"Assessment ID already exists with a different payload")
        try:
            ingest_observations(state,findings_document,assessment_id,source_commit)
            impact_stats=attach_module_impact(state,impact_document,assessment_id,source_commit) if impact_document is not None else {"impact_records_attached":0,"impact_records_unmatched":0}
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc
        state["assessment_history"][-1]["payload_sha256"]=fingerprint
        state["assessment_history"][-1]["product"]=product
        state["assessment_history"][-1]["module_impact_records_attached"]=impact_stats["impact_records_attached"]
        write_state(conn,state)
    return {"assessment_id":assessment_id,"findings_ingested":len(findings),**impact_stats,"duplicate":False,"status":"ingested"}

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
        write_state(conn,state)
    return {"finding_id":finding_id,"disposition":request.disposition,"reviewer":user}

@app.post("/api/findings/{finding_id}/remediation")
def remediate(finding_id:str,request:RemediationRequest,user:str=Depends(current_user)):
    if request.status not in REMEDIATION_STATES: raise HTTPException(400,"Unsupported remediation status")
    with database() as conn:
        state=read_state(conn,lock=True)
        try: record_remediation(state,finding_id,request.status,request.rationale,request.owner,request.evidence_references)
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc
        write_state(conn,state)
    return {"finding_id":finding_id,"remediation_status":request.status}

@app.get("/api/report.md")
def report(user:str=Depends(current_user)):
    with database() as conn: state=read_state(conn)
    return PlainTextResponse(render_report(state),media_type="text/markdown")
