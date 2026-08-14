"""
FastAPI adapter for PhishGuard.

This module is deliberately thin. Every decision — how a score becomes a
verdict, when CTI overrides the model, what gets cached, what gets dropped —
lives in ``phishguard/scoring.py`` and ``phishguard/service.py`` and is covered
by ``tests/test_service.py``. What remains here is request parsing, response
shaping, and dependency wiring.

That split is the reason the risk logic has 35 tests despite this file needing
a running server and network access to exercise.

Run:
    pip install fastapi "uvicorn[standard]" httpx python-whois dnspython
    export PHISHGUARD_MODEL=models/phishguard.joblib
    export VIRUSTOTAL_API_KEY=...          # optional
    uvicorn api.main:app --reload --port 8000

Then: http://localhost:8000/docs
"""

from __future__ import annotations

import csv
import io
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, field_validator

from phishguard.cti import (
    DNSProvider,
    URLhausProvider,
    VirusTotalProvider,
    WhoisProvider,
)
from phishguard.model import PhishGuardModel
from phishguard.scoring import RiskScorer, ScoringConfig
from phishguard.service import ScanService

MODEL_PATH = os.getenv("PHISHGUARD_MODEL", "models/phishguard.joblib")
MAX_URL_LENGTH = 4096

_state: dict[str, Any] = {}


# ---------------------------------------------------------------------------
# schemas
# ---------------------------------------------------------------------------


class ScanRequest(BaseModel):
    url: str = Field(..., description="The URL to assess", max_length=MAX_URL_LENGTH)

    @field_validator("url")
    @classmethod
    def not_blank(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("url must not be empty")
        return v


class BatchScanRequest(BaseModel):
    urls: list[str] = Field(..., max_length=100)


# ---------------------------------------------------------------------------
# lifespan: load the model once, start the enrichment workers
# ---------------------------------------------------------------------------


def build_providers() -> list:
    """Only providers that can actually work are registered.

    A provider with no credentials would report SKIPPED on every call and
    clutter every report with noise, so it is left out entirely. This applies
    to URLhaus exactly as it does to VirusTotal: abuse.ch requires an Auth-Key,
    and registering the provider without one produced a CTI_ERROR_URLHAUS
    signal on every single scan.
    """
    providers = [WhoisProvider(), DNSProvider()]

    abusech_key = os.getenv("ABUSECH_AUTH_KEY") or os.getenv("URLHAUS_AUTH_KEY")
    if abusech_key:
        providers.append(URLhausProvider(auth_key=abusech_key))
    else:
        print("PhishGuard: ABUSECH_AUTH_KEY not set — URLhaus blocklist "
              "lookups are DISABLED. Get a free key at abuse.ch.")

    vt_key = os.getenv("VIRUSTOTAL_API_KEY")
    if vt_key:
        providers.append(VirusTotalProvider(api_key=vt_key))
    else:
        print("PhishGuard: VIRUSTOTAL_API_KEY not set — VirusTotal lookups "
              "are DISABLED.")

    return providers


@asynccontextmanager
async def lifespan(app: FastAPI):
    path = Path(MODEL_PATH)
    if not path.exists():
        raise RuntimeError(
            f"model not found at {path}. Train one first:\n"
            f"  python scripts/train.py --csv data/synthetic.csv"
        )
    model = PhishGuardModel.load(path)

    allowlist = set()
    allowlist_path = os.getenv("PHISHGUARD_ALLOWLIST")
    if allowlist_path and Path(allowlist_path).exists():
        allowlist = {
            line.strip().lower()
            for line in Path(allowlist_path).read_text().splitlines()
            if line.strip() and not line.startswith("#")
        }

    scorer = RiskScorer(ScoringConfig.from_model(
        model, allowlist=frozenset(allowlist)))
    _state["service"] = ScanService(
        model=model,
        providers=build_providers(),
        scorer=scorer,
        workers=int(os.getenv("PHISHGUARD_WORKERS", "2")),
        max_queue=int(os.getenv("PHISHGUARD_QUEUE", "1000")),
    )
    try:
        yield
    finally:
        _state["service"].shutdown()


app = FastAPI(
    title="PhishGuard",
    description="ML-powered phishing URL detection with CTI enrichment",
    version="0.3.0",
    lifespan=lifespan,
)

# The extension calls this API from arbitrary pages, so its own origin must be
# allowed. Do NOT widen this to "*" with credentials enabled — that combination
# lets any website on the internet call the API as the logged-in analyst.
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=os.getenv(
        "PHISHGUARD_CORS_REGEX", r"^(chrome-extension://.*|http://localhost:\d+)$"
    ),
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


def get_service() -> ScanService:
    service = _state.get("service")
    if service is None:
        raise HTTPException(503, "service not ready")
    return service


# ---------------------------------------------------------------------------
# endpoints
# ---------------------------------------------------------------------------


@app.post("/scan", summary="Assess a single URL (fast path)")
def scan(req: ScanRequest, service: ScanService = Depends(get_service)) -> dict:
    """Returns in single-digit milliseconds; never blocks on a threat feed.

    ``cti_status`` tells the caller what they got:
      * ``complete``    — threat intelligence was cached and is reflected here
      * ``pending``     — enrichment queued; re-query shortly for an upgrade
      * ``unavailable`` — enrichment is disabled on this deployment
    """
    return service.scan(req.url).as_dict()


@app.post("/scan/batch", summary="Assess up to 100 URLs")
def scan_batch(req: BatchScanRequest,
               service: ScanService = Depends(get_service)) -> dict:
    verdicts = service.scan_batch(req.urls)
    return {"count": len(verdicts), "results": [v.as_dict() for v in verdicts]}


@app.get("/health", summary="Liveness plus cache and queue telemetry")
def health(service: ScanService = Depends(get_service)) -> dict:
    return service.health()


@app.get("/history", summary="Recent scans for the analyst dashboard")
def history(
    limit: int = Query(100, ge=1, le=1000),
    band: str | None = Query(None, pattern="^(benign|suspicious|malicious)$"),
    service: ScanService = Depends(get_service),
) -> dict:
    items = service.history
    if band:
        items = [v for v in items if v.band.value == band]
    recent = list(reversed(items[-limit:]))
    return {"count": len(recent), "results": [v.as_dict() for v in recent]}


@app.get("/stats", summary="Risk distribution for dashboard charts")
def stats(service: ScanService = Depends(get_service)) -> dict:
    counts = {"benign": 0, "suspicious": 0, "malicious": 0}
    signal_counts: dict[str, int] = {}
    for v in service.history:
        counts[v.band.value] += 1
        for s in v.signals:
            signal_counts[s.code] = signal_counts.get(s.code, 0) + 1
    top = sorted(signal_counts.items(), key=lambda kv: kv[1], reverse=True)[:15]
    return {
        "total": len(service.history),
        "bands": counts,
        "top_signals": [{"code": c, "count": n} for c, n in top],
        "mean_latency_ms": round(service.stats.mean_latency_ms, 3),
    }


def _csv_safe(value) -> str:
    """Neutralise spreadsheet formula injection in an exported cell.

    A cell beginning with = + - @ (or tab/CR) is executed as a formula by
    Excel, LibreOffice, and Google Sheets. Every value in this export is
    attacker-controlled by definition — the URL came from a page the attacker
    built — so an IoC report is a delivery vehicle unless the leading
    character is neutralised. Prefixing with an apostrophe is the accepted
    mitigation and is stripped on display.

    Mirrors ``csvSafe`` in the dashboard's analytics module; both export paths
    need it, and the same test cases cover both.
    """
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


@app.get("/export", summary="Download scan history as CSV (IoC report)")
def export(service: ScanService = Depends(get_service)) -> StreamingResponse:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["evaluated_at", "url", "registered_domain", "band",
                     "model_score", "cti_status", "signals"])
    for v in service.history:
        writer.writerow([
            _csv_safe(v.evaluated_at), _csv_safe(v.url),
            _csv_safe(v.registered_domain), _csv_safe(v.band.value),
            _csv_safe(round(v.model_score, 4)), _csv_safe(v.cti_status),
            _csv_safe(";".join(s.code for s in v.signals)),
        ])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=phishguard_iocs.csv"},
    )


@app.exception_handler(ValueError)
async def value_error_handler(request: Request, exc: ValueError):
    from fastapi.responses import JSONResponse

    return JSONResponse(status_code=400, content={"detail": str(exc)})
