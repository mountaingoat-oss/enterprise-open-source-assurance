"""EOSA single-tenant dashboard API. SQLite stores the customer-owned register."""
from __future__ import annotations
import json, os, sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from scripts.finding_register import new_register, ingest_observations, record_decision, record_remediation, render_report, DISPOSITIONS, REMEDIATION_STATES

DATA_DIR=Path(os.environ.get("EOSA_DATA_DIR","./data")); DATA_DIR.mkdir(parents=True,exist_ok=True)
DB_PATH=DATA_DIR/"eosa.sqlite3"; STATIC_DIR=Path(__file__).parent/"static"
app=FastAPI(title="EOSA Dashboard",version="0.1.0")
app.mount("/static",StaticFiles(directory=STATIC_DIR),name="static")

def connect():
    c=sqlite3.connect(DB_PATH,timeout=15); c.row_factory=sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL"); c.execute("PRAGMA foreign_keys=ON"); return c

@contextmanager
def database():
    c=connect()
    try:
        with c: yield c
    finally: c.close()

def read_state(c):
    row=c.execute("SELECT document FROM register_state WHERE id=1").fetchone()
    return json.loads(row["document"])

def write_state(c,state):
    c.execute("UPDATE register_state SET document=?,updated_at=CURRENT_TIMESTAMP WHERE id=1",(json.dumps(state,separators=(",",":")),))

with database() as c:
    c.execute("CREATE TABLE IF NOT EXISTS register_state(id INTEGER PRIMARY KEY CHECK(id=1),document TEXT NOT NULL,updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")
    if c.execute("SELECT 1 FROM register_state WHERE id=1").fetchone() is None:
        c.execute("INSERT INTO register_state(id,document) VALUES(1,?)",(json.dumps(new_register("Apache NiFi")),))

class DecisionRequest(BaseModel):
    disposition:str
    rationale:str=Field(min_length=3,max_length=4000)
    reviewer:str=Field(min_length=2,max_length=200)
    evidence_references:list[str]=Field(min_length=1)
    review_by:str|None=None
class RemediationRequest(BaseModel):
    status:str
    rationale:str=Field(min_length=3,max_length=4000)
    owner:str=Field(min_length=2,max_length=200)
    evidence_references:list[str]=Field(min_length=1)

@app.get("/")
def home(): return FileResponse(STATIC_DIR/"index.html")
@app.get("/api/health")
def health(): return {"status":"ok","version":app.version}

def counts(items,field):
    out={}
    for item in items:
        key=str(item.get(field) or "unknown"); out[key]=out.get(key,0)+1
    return out

@app.get("/api/dashboard")
def dashboard():
    with database() as c: state=read_state(c)
    fs=list(state["findings"].values())
    fs.sort(key=lambda f:({"critical":0,"high":1,"moderate":2,"low":3}.get(str((f.get("observation_history") or [{}])[-1].get("severity") or "").lower(),4),f.get("package_name") or "",f["finding_id"]))
    return {"product":state.get("product","unknown"),"updated_at":state["updated_at"],"assessment_history":state["assessment_history"],"total":len(fs),"dispositions":counts(fs,"disposition"),"remediation":counts(fs,"remediation_status"),"latest_observation":counts(fs,"latest_observation_status"),"findings":fs}

@app.get("/api/findings/{finding_id}")
def finding_detail(finding_id:str):
    with database() as c: item=read_state(c)["findings"].get(finding_id)
    if item is None: raise HTTPException(404,"Finding not found")
    return item

@app.post("/api/assessments/ingest")
async def ingest(assessment_id:str=Form(min_length=1,max_length=120),source_commit:str=Form(default="",max_length=80),findings_file:UploadFile=File(...)):
    if not findings_file.filename or not findings_file.filename.endswith(".json"): raise HTTPException(400,"Upload vulnerability-findings.json")
    try:
        payload=json.loads((await findings_file.read()).decode("utf-8"))
        if not isinstance(payload,dict) or not isinstance(payload.get("findings"),list): raise ValueError("Expected an object containing a findings array")
        with database() as c:
            c.execute("BEGIN IMMEDIATE"); state=read_state(c)
            ingest_observations(state,payload,assessment_id,source_commit); write_state(c,state)
    except (ValueError,UnicodeDecodeError) as exc: raise HTTPException(400,str(exc)) from exc
    return {"assessment_id":assessment_id,"findings_ingested":len(payload["findings"])}

@app.post("/api/findings/{finding_id}/decision")
def decide(finding_id:str,request:DecisionRequest):
    if request.disposition not in DISPOSITIONS: raise HTTPException(400,"Unsupported disposition")
    with database() as c:
        c.execute("BEGIN IMMEDIATE"); state=read_state(c)
        try: record_decision(state,finding_id,request.disposition,request.rationale,request.reviewer,request.evidence_references,request.review_by)
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc
        write_state(c,state)
    return {"finding_id":finding_id,"disposition":request.disposition}

@app.post("/api/findings/{finding_id}/remediation")
def remediate(finding_id:str,request:RemediationRequest):
    if request.status not in REMEDIATION_STATES: raise HTTPException(400,"Unsupported remediation status")
    with database() as c:
        c.execute("BEGIN IMMEDIATE"); state=read_state(c)
        try: record_remediation(state,finding_id,request.status,request.rationale,request.owner,request.evidence_references)
        except ValueError as exc: raise HTTPException(400,str(exc)) from exc
        write_state(c,state)
    return {"finding_id":finding_id,"remediation_status":request.status}

@app.get("/api/report.md")
def report():
    with database() as c: state=read_state(c)
    return PlainTextResponse(render_report(state),media_type="text/markdown")
