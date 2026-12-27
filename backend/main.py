import sqlite3
import json
import os
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import List
from fastapi import FastAPI, Header, HTTPException, Depends, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from dotenv import load_dotenv
from detector import analyze_url
from outcomes import build_outcome
from assistant import explain_scan

load_dotenv()
APP_API_KEY = os.getenv("APP_API_KEY")

app = FastAPI(title="Enterprise Link & Website Auditor")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://link-detector-1.onrender.com",
        "http://localhost:5500",
        "http://127.0.0.1:5500",
    ],
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-API-Key"],
)
DB_PATH = "audit_logs.db"
RATE_LIMIT = 30
RATE_WINDOW = 60
rate_buckets = defaultdict(deque)


def check_rate_limit(http_request: Request, cost: int = 1):
    forwarded = http_request.headers.get("x-forwarded-for", "")
    client_ip = forwarded.split(",")[0].strip() if forwarded else (http_request.client.host if http_request.client else "unknown")
    now = time.time()
    bucket = rate_buckets[client_ip]
    while bucket and bucket[0] <= now - RATE_WINDOW:
        bucket.popleft()
    if len(bucket) + cost > RATE_LIMIT:
        raise HTTPException(status_code=429, detail="Too many scans. Please wait a minute and try again.")
    for _ in range(cost):
        bucket.append(now)


def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                input_url TEXT,
                domain TEXT,
                risk_score INTEGER,
                verdict TEXT,
                reasons TEXT
            )
            """
        )


init_db()


def verify_api_key(x_api_key: str = Header(None)):
    if x_api_key != APP_API_KEY:
        raise HTTPException(status_code=401, detail="Unauthorized: Invalid or missing API key")


@app.get("/")
def health_check():
    return {"status": "online", "service": "Enterprise Link Auditor"}


class ScanRequest(BaseModel):
    url: str


@app.post("/scan")
def scan_link(request: ScanRequest, http_request: Request):
    check_rate_limit(http_request, cost=1)
    result = analyze_url(request.url)
    result["outcome"] = build_outcome(result)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT INTO scans (timestamp, input_url, domain, risk_score, verdict, reasons) VALUES (?, ?, ?, ?, ?, ?)",
            (now, result["input_url"], result["domain"], result["risk_score"], result["verdict"], json.dumps(result["reasons"])),
        )
    return result


class BulkScanRequest(BaseModel):
    urls: List[str]


@app.post("/scan-bulk")
def scan_bulk_links(request: BulkScanRequest, http_request: Request):
    if len(request.urls) > 10:
        raise HTTPException(status_code=400, detail="Maximum 10 links per scan.")
    check_rate_limit(http_request, cost=max(len(request.urls), 1))
    results = []
    for raw_url in request.urls:
        clean_url = raw_url.strip()
        if not clean_url:
            continue
        result = analyze_url(clean_url)
        result["outcome"] = build_outcome(result)
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(
                "INSERT INTO scans (timestamp, input_url, domain, risk_score, verdict, reasons) VALUES (?, ?, ?, ?, ?, ?)",
                (now, result["input_url"], result["domain"], result["risk_score"], result["verdict"], json.dumps(result["reasons"])),
            )
        results.append(result)
    return results


class ExplainRequest(BaseModel):
    scan: dict
    question: str = ""


@app.post("/explain")
def explain(request: ExplainRequest, http_request: Request):
    check_rate_limit(http_request, cost=3)
    answer = explain_scan(request.scan, request.question)
    return {"answer": answer}


@app.get("/audit-logs", dependencies=[Depends(verify_api_key)])
def get_audit_logs():
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 50").fetchall()
        return [
            {
                "id": r["id"],
                "timestamp": r["timestamp"],
                "input_url": r["input_url"],
                "domain": r["domain"],
                "risk_score": r["risk_score"],
                "verdict": r["verdict"],
                "reasons": json.loads(r["reasons"]),
            }
            for r in rows
        ]
