from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import os
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field

APP_VERSION = "2.2.2"
FREE_SCAN_LIMIT = 3
PRO_MONTHLY_LIMIT = 500
PRO_YEARLY_LIMIT = 5000
TEAM_MONTHLY_LIMIT = 3000
TEAM_YEARLY_LIMIT = 30000
MAX_TEXT_CHARS = 250_000
MAX_FILE_BYTES = 10 * 1024 * 1024

PLAN_PRICES_USD: Dict[tuple[str, str], float] = {
    ("pro", "monthly"): 19.0,
    ("pro", "yearly"): 190.0,
    ("team", "monthly"): 79.0,
    ("team", "yearly"): 790.0,
}

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("HUSHSCOPE_DATA_DIR", str(BASE_DIR / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "hushscope_meta.db"

ALLOWED_ORIGINS = [
    o.strip()
    for o in os.getenv(
        "ALLOWED_ORIGINS",
        "https://hushscope.com,https://www.hushscope.com,https://hushscope-bm1f.onrender.com,http://localhost:3000,http://127.0.0.1:3000,http://localhost:8000,http://127.0.0.1:8000",
    ).split(",")
    if o.strip()
]

PAYPAL_CLIENT_ID = os.getenv("PAYPAL_CLIENT_ID", "").strip()
PAYPAL_CLIENT_SECRET = os.getenv("PAYPAL_CLIENT_SECRET", "").strip()
PAYPAL_ENV = os.getenv("PAYPAL_ENV", "live").strip().lower()
PAYPAL_API_BASE = "https://api-m.sandbox.paypal.com" if PAYPAL_ENV == "sandbox" else "https://api-m.paypal.com"
ALLOW_UNVERIFIED_ORDERS = os.getenv("ALLOW_UNVERIFIED_ORDERS", "false").lower() == "true"
LICENSE_SIGNING_SECRET = os.getenv("LICENSE_SIGNING_SECRET", "").strip()
COMMERCIAL_LICENSE_KEY = os.getenv("COMMERCIAL_LICENSE_KEY", "").strip().upper()
COMMERCIAL_LICENSE_EMAIL = os.getenv("COMMERCIAL_LICENSE_EMAIL", "").strip().lower()

DB_LOCK = threading.Lock()
RATE_LOCK = threading.Lock()
RATE_BUCKETS: Dict[str, List[float]] = {}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def _init_db() -> None:
    with DB_LOCK:
        conn = _get_db()
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS free_usage (
                    client_hash TEXT PRIMARY KEY,
                    used_count INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS paid_tokens (
                    token_hash TEXT PRIMARY KEY,
                    plan TEXT NOT NULL,
                    cycle TEXT NOT NULL,
                    quota_limit INTEGER NOT NULL,
                    used_count INTEGER NOT NULL DEFAULT 0,
                    order_hash TEXT NOT NULL UNIQUE,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS licenses (
                    license_hash TEXT PRIMARY KEY,
                    email_hash TEXT NOT NULL,
                    product TEXT NOT NULL,
                    tier TEXT NOT NULL,
                    issued_at TEXT NOT NULL,
                    expires_at TEXT,
                    active INTEGER NOT NULL DEFAULT 1
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    status TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.commit()
        finally:
            conn.close()


def _sha256(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


def _record_audit(event_type: str, status: str, detail: str) -> None:
    safe_detail = detail[:240]
    with DB_LOCK:
        conn = _get_db()
        try:
            conn.execute(
                "INSERT INTO audit_events (event_type, status, detail, created_at) VALUES (?, ?, ?, ?)",
                (event_type, status, safe_detail, _utc_now().isoformat()),
            )
            conn.commit()
        finally:
            conn.close()


def _check_rate_limit(bucket_key: str, max_requests: int = 30, window_seconds: int = 60) -> None:
    now = time.monotonic()
    with RATE_LOCK:
        timestamps = [t for t in RATE_BUCKETS.get(bucket_key, []) if now - t < window_seconds]
        if len(timestamps) >= max_requests:
            raise HTTPException(status_code=429, detail="Rate limit exceeded. Try again shortly.")
        timestamps.append(now)
        RATE_BUCKETS[bucket_key] = timestamps


def _build_client_key(request: Request, explicit_id: Optional[str], header_id: Optional[str]) -> str:
    ip = request.client.host if request.client else "anon"
    ua = (request.headers.get("user-agent") or "")[:80]
    cid = (explicit_id or header_id or "").strip()
    if cid:
        return f"cid:{cid[:64]}|ip:{ip}|ua:{_sha256(ua)[:12]}"
    return f"ip:{ip}|ua:{_sha256(ua)[:12]}"


app = FastAPI(
    title="Hushscope API & Web",
    version=APP_VERSION,
    description="Zero-retention in-memory secret, PII, and legal-clause scanner with SQLite quota/license state.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "HEAD", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-Hushscope-Client-Id", "X-Admin-Token"],
)


@app.on_event("startup")
def on_startup() -> None:
    _init_db()
    _record_audit("startup", "ok", f"version={APP_VERSION}")


class ScanRequest(BaseModel):
    content: str = Field(..., max_length=MAX_TEXT_CHARS)
    include_pii: bool = True
    redact_preview: bool = True
    allowlist: List[str] = Field(default_factory=list)
    client_id: Optional[str] = None


class VerifyOrderRequest(BaseModel):
    order_id: str = Field(..., min_length=6, max_length=128)
    plan: str = Field(..., pattern="^(pro|team)$")
    cycle: str = Field(default="monthly", pattern="^(monthly|yearly)$")
    expected_amount: Optional[float] = Field(default=None, gt=0)
    currency: str = Field(default="USD")
    method: str = Field(default="PayPal")
    client_id: Optional[str] = None


class VerifyLicenseRequest(BaseModel):
    email: str
    license_key: str
    product: str = Field(default="self-hosted")


class IssueLicenseRequest(BaseModel):
    email: str
    product: str = Field(default="self-hosted")
    tier: str = Field(default="commercial")
    days_valid: Optional[int] = Field(default=365, ge=1, le=3650)


class ContactRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    email: str = Field(..., min_length=3, max_length=180)
    company: Optional[str] = Field(default="", max_length=180)
    tax_id: Optional[str] = Field(default="", max_length=120)
    plan: Optional[str] = Field(default="Custom Plan (Enterprise)", max_length=120)
    billing_cycle: Optional[str] = Field(default="Monthly", max_length=60)
    message: str = Field(..., min_length=3, max_length=4000)


def _mask_secret(token: str, redact: bool) -> str:
    if not redact:
        return token
    t = token.strip()
    if len(t) <= 8:
        return "***REDACTED***"
    return f"{t[:4]}...{t[-3:]}"


def _is_allowlisted(preview: str, rules: List[str]) -> bool:
    if not rules:
        return False
    low = preview.lower()
    for r in rules:
        rule = (r or "").strip().lower()
        if len(rule) >= 4 and rule in low:
            return True
    return False


def _run_scan(content: str, include_pii: bool, redact_preview: bool, allowlist: List[str]) -> Dict[str, Any]:
    rules = [
        (
            "SEC-001",
            "Private Key Header",
            "secret",
            "critical",
            re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
            "Remove private keys from payloads, revoke the key pair, and load secrets via runtime vaults.",
        ),
        (
            "SEC-002",
            "AWS Access Key Pattern",
            "secret",
            "critical",
            re.compile(r"(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}"),
            "Deactivate and rotate the AWS key in IAM; inject credentials at runtime.",
        ),
        (
            "SEC-003",
            "GitHub Token Pattern",
            "secret",
            "critical",
            re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{20,255}"),
            "Revoke the exposed GitHub token and store tokens in a secret manager.",
        ),
        (
            "SEC-004",
            "Payment / Webhook API Key",
            "secret",
            "critical",
            re.compile(r"(?:sk_live|rk_live|sk_test|rk_test)_[A-Za-z0-9]{12,120}"),
            "Roll the exposed API key immediately and keep secret keys out of client bundles.",
        ),
        (
            "SEC-005",
            "Database URI with Credentials",
            "secret",
            "critical",
            re.compile(r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp(?:s)?):\/\/[^:\s/@]+:[^@\s/]+@[^\s'\"]+", re.I),
            "Rotate database credentials and build connection strings from environment variables.",
        ),
        (
            "LEG-001",
            "Legal / Case Reference",
            "legal",
            "medium",
            re.compile(r"(?:docket|case|matter|file)\s*(?:no\.?|#|number)?\s*[:\-]?\s*[A-Z0-9]{2,6}[-/][0-9]{2,6}[-/][0-9]{1,6}", re.I),
            "Anonymize case numbers and party identifiers before external circulation.",
        ),
        (
            "LEG-002",
            "Privileged / Confidential Clause",
            "legal",
            "high",
            re.compile(r"(?:attorney[-\s]?client\s+privileged|strictly\s+confidential|without\s+prejudice|secret\s+settlement)", re.I),
            "Restrict distribution to authorized counsel and verify NDA coverage.",
        ),
    ]

    active_findings: List[Dict[str, Any]] = []
    allowlisted_findings: List[Dict[str, Any]] = []

    for line_no, line in enumerate(content.splitlines(), start=1):
        for fid, title, cat, sev, pattern, fix in rules:
            for m in pattern.finditer(line):
                matched = m.group(0)
                preview = line.replace(matched, _mask_secret(matched, redact_preview)).strip()[:140]
                item = {
                    "id": fid,
                    "title": title,
                    "category": cat,
                    "severity": sev,
                    "line": line_no,
                    "preview": preview,
                    "fix": fix,
                }
                if _is_allowlisted(preview, allowlist):
                    allowlisted_findings.append(item)
                else:
                    active_findings.append(item)

        if include_pii:
            for em in re.finditer(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", line):
                email_val = em.group(0)
                local_p, domain_p = email_val.split("@", 1)
                preview = f"{local_p[:2]}***@{domain_p}" if redact_preview else email_val
                item = {
                    "id": "PII-001",
                    "title": "Email Address",
                    "category": "pii",
                    "severity": "medium",
                    "line": line_no,
                    "preview": preview,
                    "fix": "Redact or omit personal email addresses from shared exports and logs.",
                }
                if _is_allowlisted(preview, allowlist):
                    allowlisted_findings.append(item)
                else:
                    active_findings.append(item)

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in active_findings:
        sev = f["severity"]
        counts[sev] = counts.get(sev, 0) + 1

    if counts["critical"] > 0:
        risk_level = "critical"
    elif counts["high"] > 0:
        risk_level = "high"
    elif counts["medium"] > 0:
        risk_level = "medium"
    elif counts["low"] > 0:
        risk_level = "low"
    else:
        risk_level = "none"

    return {
        "summary": {
            "risk_level": risk_level,
            "total_findings": len(active_findings),
            "allowlisted_count": len(allowlisted_findings),
            "counts": counts,
            "processed_chars": len(content),
            "retention_policy": "zero-retention-in-memory",
            "disclaimer": "Preliminary automated check only; not legal advice or a certified audit.",
        },
        "findings": active_findings,
        "allowlisted_findings": allowlisted_findings,
    }


def _extract_pdf_text_best_effort(raw: bytes) -> str:
    try:
        from pypdf import PdfReader  # type: ignore

        reader = PdfReader(io.BytesIO(raw))
        chunks = [(page.extract_text() or "") for page in reader.pages]
        joined = "\n".join(chunks).strip()
        if joined:
            return joined
    except Exception:
        pass
    text_matches = re.findall(rb"[\x20-\x7e]{6,}", raw)
    return "\n".join(m.decode("latin-1", errors="ignore") for m in text_matches)


def _extract_file_text(filename: str, content_type: str, raw: bytes) -> Dict[str, Any]:
    name_low = (filename or "").lower()
    ct_low = (content_type or "").lower()
    if name_low.endswith(".pdf") or "pdf" in ct_low:
        return {"text": _extract_pdf_text_best_effort(raw), "mode": "pdf-text"}
    if any(name_low.endswith(ext) for ext in (".png", ".jpg", ".jpeg", ".webp", ".bmp")) or ct_low.startswith("image/"):
        try:
            from PIL import Image  # type: ignore
            import pytesseract  # type: ignore

            img = Image.open(io.BytesIO(raw))
            txt = pytesseract.image_to_string(img) or ""
            return {"text": txt, "mode": "ocr-tesseract"}
        except Exception:
            return {"text": "", "mode": "image-ocr-unavailable"}
    return {"text": raw.decode("utf-8", errors="ignore"), "mode": "text"}


def _get_quota_status(authorization: Optional[str], client_key: str) -> Dict[str, Any]:
    now = _utc_now()
    token = ""
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()

    with DB_LOCK:
        conn = _get_db()
        try:
            if token:
                th = _sha256(token)
                row = conn.execute("SELECT * FROM paid_tokens WHERE token_hash = ?", (th,)).fetchone()
                if row:
                    exp = datetime.fromisoformat(row["expires_at"])
                    if now > exp:
                        return {"plan": "expired", "limit": 0, "remaining": 0}
                    return {
                        "plan": row["plan"],
                        "cycle": row["cycle"],
                        "limit": row["quota_limit"],
                        "used": row["used_count"],
                        "remaining": max(0, row["quota_limit"] - row["used_count"]),
                        "expires_at": row["expires_at"],
                    }

            ch = _sha256(client_key or "anon")
            row = conn.execute("SELECT * FROM free_usage WHERE client_hash = ?", (ch,)).fetchone()
            used = row["used_count"] if row else 0
            return {
                "plan": "free",
                "limit": FREE_SCAN_LIMIT,
                "free_used": used,
                "remaining": max(0, FREE_SCAN_LIMIT - used),
            }
        finally:
            conn.close()


def _consume_quota(authorization: Optional[str], client_key: str) -> Dict[str, Any]:
    now = _utc_now()
    token = ""
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()

    with DB_LOCK:
        conn = _get_db()
        try:
            if token:
                th = _sha256(token)
                row = conn.execute("SELECT * FROM paid_tokens WHERE token_hash = ?", (th,)).fetchone()
                if row:
                    exp = datetime.fromisoformat(row["expires_at"])
                    if now > exp:
                        conn.execute("DELETE FROM paid_tokens WHERE token_hash = ?", (th,))
                        conn.commit()
                        raise HTTPException(status_code=401, detail="Subscription token expired.")
                    if row["used_count"] >= row["quota_limit"]:
                        raise HTTPException(status_code=402, detail="Subscription scan quota reached.")
                    new_used = row["used_count"] + 1
                    conn.execute("UPDATE paid_tokens SET used_count = ? WHERE token_hash = ?", (new_used, th))
                    conn.commit()
                    return {
                        "plan": row["plan"],
                        "limit": row["quota_limit"],
                        "paid_used": new_used,
                        "remaining": max(0, row["quota_limit"] - new_used),
                    }

            ch = _sha256(client_key or "anon")
            row = conn.execute("SELECT * FROM free_usage WHERE client_hash = ?", (ch,)).fetchone()
            used = row["used_count"] if row else 0
            if used >= FREE_SCAN_LIMIT:
                raise HTTPException(status_code=402, detail="Free 3-scan limit reached. Subscribe to continue.")
            new_used = used + 1
            conn.execute(
                """
                INSERT INTO free_usage (client_hash, used_count, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(client_hash) DO UPDATE SET used_count = excluded.used_count, updated_at = excluded.updated_at
                """,
                (ch, new_used, now.isoformat()),
            )
            conn.commit()
            return {
                "plan": "free",
                "limit": FREE_SCAN_LIMIT,
                "free_used": new_used,
                "remaining": max(0, FREE_SCAN_LIMIT - new_used),
            }
        finally:
            conn.close()


def _verify_paypal_order_live(order_id: str, expected_amount: float, currency: str) -> bool:
    if not PAYPAL_CLIENT_ID or not PAYPAL_CLIENT_SECRET:
        return False
    auth_req = urllib.request.Request(
        f"{PAYPAL_API_BASE}/v1/oauth2/token",
        data=urllib.parse.urlencode({"grant_type": "client_credentials"}).encode("utf-8"),
        method="POST",
    )
    basic = base64.b64encode(f"{PAYPAL_CLIENT_ID}:{PAYPAL_CLIENT_SECRET}".encode("utf-8")).decode("ascii")
    auth_req.add_header("Authorization", f"Basic {basic}")
    auth_req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with urllib.request.urlopen(auth_req, timeout=15) as resp:
            token_data = json.loads(resp.read().decode("utf-8"))
        access_token = token_data.get("access_token", "")
        if not access_token:
            return False

        order_req = urllib.request.Request(
            f"{PAYPAL_API_BASE}/v2/checkout/orders/{urllib.parse.quote(order_id)}",
            method="GET",
        )
        order_req.add_header("Authorization", f"Bearer {access_token}")
        with urllib.request.urlopen(order_req, timeout=15) as resp:
            order_data = json.loads(resp.read().decode("utf-8"))

        status = (order_data.get("status") or "").upper()
        if status not in ("COMPLETED", "APPROVED"):
            return False
        units = order_data.get("purchase_units") or []
        if not units:
            return False
        amount_obj = units[0].get("amount") or {}
        paid_curr = (amount_obj.get("currency_code") or "").upper()
        paid_val = float(amount_obj.get("value") or 0.0)
        return paid_curr == currency.upper() and abs(paid_val - float(expected_amount)) < 0.02
    except (urllib.error.URLError, TimeoutError, ValueError, KeyError):
        return False


def _sign_license_key(email: str, product: str, tier: str) -> str:
    seed = f"{email.strip().lower()}|{product.strip().lower()}|{tier.strip().lower()}"
    if LICENSE_SIGNING_SECRET:
        digest = hmac.new(LICENSE_SIGNING_SECRET.encode("utf-8"), seed.encode("utf-8"), hashlib.sha256).hexdigest().upper()
    else:
        digest = hashlib.sha256(seed.encode("utf-8")).hexdigest().upper()
    parts = [digest[i : i + 5] for i in range(0, 20, 5)]
    return "HS-" + "-".join(parts)


@app.api_route("/", methods=["GET", "HEAD"], response_class=HTMLResponse)
def serve_index(request: Request) -> Any:
    if request.method == "HEAD":
        return Response(status_code=200)
    index_path = BASE_DIR / "index.html"
    if index_path.exists():
        return FileResponse(str(index_path), media_type="text/html; charset=utf-8")
    return HTMLResponse("<h1>Hushscope API</h1><p>Place index.html next to main.py to serve the frontend.</p>")


def _health_payload() -> Dict[str, Any]:
    return {
        "status": "ok",
        "version": APP_VERSION,
        "retention": "zero-retention-in-memory",
        "timestamp": _utc_now().isoformat(),
    }


@app.api_route("/health", methods=["GET", "HEAD"])
@app.api_route("/health/", methods=["GET", "HEAD"])
@app.api_route("/api/health", methods=["GET", "HEAD"])
def health(request: Request) -> Any:
    if request.method == "HEAD":
        return Response(status_code=200)
    return _health_payload()


@app.get("/quota/status")
def quota_status(
    request: Request,
    authorization: Optional[str] = Header(default=None),
    x_client_id: Optional[str] = Header(default=None, alias="X-Hushscope-Client-Id"),
) -> Dict[str, Any]:
    client_key = _build_client_key(request, None, x_client_id)
    return _get_quota_status(authorization, client_key)


@app.post("/scan")
def scan_text(
    payload: ScanRequest,
    request: Request,
    authorization: Optional[str] = Header(default=None),
    x_client_id: Optional[str] = Header(default=None, alias="X-Hushscope-Client-Id"),
) -> Dict[str, Any]:
    client_key = _build_client_key(request, payload.client_id, x_client_id)
    _check_rate_limit(f"scan:{client_key}", max_requests=40, window_seconds=60)
    quota_info = _consume_quota(authorization, client_key)
    result = _run_scan(payload.content, payload.include_pii, payload.redact_preview, payload.allowlist)
    result["quota"] = quota_info
    _record_audit("scan_text", "ok", f"plan={quota_info['plan']} findings={result['summary']['total_findings']}")
    return result


@app.post("/scan/file")
async def scan_file(
    request: Request,
    file: UploadFile = File(...),
    include_pii: bool = Form(default=True),
    redact_preview: bool = Form(default=True),
    allowlist_json: str = Form(default="[]"),
    authorization: Optional[str] = Header(default=None),
    x_client_id: Optional[str] = Header(default=None, alias="X-Hushscope-Client-Id"),
) -> Dict[str, Any]:
    client_key = _build_client_key(request, None, x_client_id)
    _check_rate_limit(f"scan_file:{client_key}", max_requests=20, window_seconds=60)
    raw = await file.read()
    if len(raw) > MAX_FILE_BYTES:
        raise HTTPException(status_code=413, detail={"message": "File exceeds 10 MB in-memory limit."})

    extracted = _extract_file_text(file.filename or "upload", file.content_type or "", raw)
    if extracted["mode"] == "image-ocr-unavailable":
        raise HTTPException(
            status_code=501,
            detail={"message": "Server OCR engine is not installed; upload text or searchable PDF."},
        )

    quota_info = _consume_quota(authorization, client_key)
    try:
        parsed_allowlist = json.loads(allowlist_json) if allowlist_json else []
        allowlist = [str(x) for x in parsed_allowlist] if isinstance(parsed_allowlist, list) else []
    except Exception:
        allowlist = []

    result = _run_scan(extracted["text"], include_pii, redact_preview, allowlist)
    result["source_type"] = extracted["mode"]
    result["quota"] = quota_info
    _record_audit("scan_file", "ok", f"mode={extracted['mode']} findings={result['summary']['total_findings']}")
    return result


@app.post("/billing/verify-order")
def verify_order(req: VerifyOrderRequest, request: Request) -> Dict[str, Any]:
    ip = request.client.host if request.client else "anon"
    _check_rate_limit(f"billing:{ip}", max_requests=15, window_seconds=60)

    order_clean = req.order_id.strip()
    order_hash = _sha256(order_clean)

    with DB_LOCK:
        conn = _get_db()
        try:
            existing = conn.execute("SELECT token_hash FROM paid_tokens WHERE order_hash = ?", (order_hash,)).fetchone()
            if existing:
                raise HTTPException(status_code=409, detail="Order ID has already been redeemed.")
        finally:
            conn.close()

    official_amount = PLAN_PRICES_USD.get((req.plan, req.cycle))
    if official_amount is None:
        raise HTTPException(status_code=400, detail="Invalid plan or billing cycle.")
    if req.currency.upper() != "USD":
        raise HTTPException(status_code=400, detail="Only USD billing is supported.")

    verified = _verify_paypal_order_live(order_clean, official_amount, "USD")
    if not verified:
        if ALLOW_UNVERIFIED_ORDERS and not (PAYPAL_CLIENT_ID and PAYPAL_CLIENT_SECRET):
            verified = True
        else:
            _record_audit("verify_order", "rejected", f"order={order_clean[:12]}")
            raise HTTPException(
                status_code=402,
                detail="Order could not be verified with PayPal.",
            )

    is_yearly = req.cycle == "yearly"
    if req.plan == "pro":
        limit = PRO_YEARLY_LIMIT if is_yearly else PRO_MONTHLY_LIMIT
    else:
        limit = TEAM_YEARLY_LIMIT if is_yearly else TEAM_MONTHLY_LIMIT

    days = 365 if is_yearly else 30
    now = _utc_now()
    expires_at = now + timedelta(days=days)
    access_token = f"hs_tok_{uuid.uuid4().hex}"
    token_hash = _sha256(access_token)

    with DB_LOCK:
        conn = _get_db()
        try:
            conn.execute(
                """
                INSERT INTO paid_tokens (token_hash, plan, cycle, quota_limit, used_count, order_hash, expires_at, created_at)
                VALUES (?, ?, ?, ?, 0, ?, ?, ?)
                """,
                (token_hash, req.plan, req.cycle, limit, order_hash, expires_at.isoformat(), now.isoformat()),
            )
            conn.commit()
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="Order ID has already been redeemed.")
        finally:
            conn.close()

    _record_audit("verify_order", "ok", f"plan={req.plan} cycle={req.cycle}")
    return {
        "verified": True,
        "plan": req.plan,
        "cycle": req.cycle,
        "limit": limit,
        "remaining": limit,
        "access_token": access_token,
        "expires_at": expires_at.isoformat(),
    }


@app.post("/license/issue")
def issue_license(
    req: IssueLicenseRequest,
    x_admin_token: Optional[str] = Header(default=None, alias="X-Admin-Token"),
) -> Dict[str, Any]:
    admin_secret = os.getenv("ADMIN_API_TOKEN", "").strip()
    if not admin_secret or not x_admin_token or not hmac.compare_digest(x_admin_token.strip(), admin_secret):
        raise HTTPException(status_code=403, detail="Admin authorization required.")

    key = _sign_license_key(req.email, req.product, req.tier)
    now = _utc_now()
    expires_at = (now + timedelta(days=req.days_valid)).isoformat() if req.days_valid else None

    with DB_LOCK:
        conn = _get_db()
        try:
            conn.execute(
                """
                INSERT OR REPLACE INTO licenses (license_hash, email_hash, product, tier, issued_at, expires_at, active)
                VALUES (?, ?, ?, ?, ?, ?, 1)
                """,
                (_sha256(key), _sha256(req.email.strip().lower()), req.product, req.tier, now.isoformat(), expires_at),
            )
            conn.commit()
        finally:
            conn.close()

    _record_audit("license_issue", "ok", f"product={req.product} tier={req.tier}")
    return {"issued": True, "license_key": key, "product": req.product, "tier": req.tier, "expires_at": expires_at}


@app.post("/license/verify")
def verify_license(req: VerifyLicenseRequest) -> Dict[str, Any]:
    key_clean = req.license_key.strip().upper()
    email_clean = req.email.strip().lower()
    key_hash = _sha256(key_clean)
    email_hash = _sha256(email_clean)

    with DB_LOCK:
        conn = _get_db()
        try:
            row = conn.execute("SELECT * FROM licenses WHERE license_hash = ? AND active = 1", (key_hash,)).fetchone()
            if row:
                if row["email_hash"] != email_hash:
                    return {"valid": False, "paid": False, "detail": "License email mismatch."}
                if row["expires_at"] and _utc_now() > datetime.fromisoformat(row["expires_at"]):
                    return {"valid": False, "paid": False, "detail": "License expired."}
                return {"valid": True, "paid": True, "product": row["product"], "tier": row["tier"]}
        finally:
            conn.close()

    if COMMERCIAL_LICENSE_KEY and key_clean == COMMERCIAL_LICENSE_KEY:
        if not COMMERCIAL_LICENSE_EMAIL or email_clean == COMMERCIAL_LICENSE_EMAIL:
            return {"valid": True, "paid": True, "product": req.product, "tier": "env-commercial"}

    return {"valid": False, "paid": False, "detail": "No paid commercial license matched."}


@app.get("/audit/summary")
def audit_summary(x_admin_token: Optional[str] = Header(default=None, alias="X-Admin-Token")) -> Dict[str, Any]:
    admin_secret = os.getenv("ADMIN_API_TOKEN", "").strip()
    if not admin_secret or not x_admin_token or not hmac.compare_digest(x_admin_token.strip(), admin_secret):
        raise HTTPException(status_code=403, detail="Admin authorization required.")
    with DB_LOCK:
        conn = _get_db()
        try:
            rows = conn.execute(
                "SELECT event_type, status, detail, created_at FROM audit_events ORDER BY id DESC LIMIT 50"
            ).fetchall()
            return {"events": [dict(r) for r in rows]}
        finally:
            conn.close()


@app.post("/contact")
def submit_contact(req: ContactRequest, request: Request) -> Dict[str, Any]:
    ip = request.client.host if request.client else "anon"
    _check_rate_limit(f"contact:{ip}", max_requests=10, window_seconds=60)
    _record_audit("contact_request", "ok", f"plan={req.plan} cycle={req.billing_cycle}")
    return {
        "received": True,
        "routed_to": "contact.hushscope@gmail.com",
        "message": "Request logged in zero-retention audit metadata.",
    }


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
    if isinstance(exc, HTTPException):
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
    _record_audit("error", "500", type(exc).__name__)
    return JSONResponse(status_code=500, content={"detail": "Internal server error."})
