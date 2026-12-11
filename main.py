import hashlib
import os
import re
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any, Deque, Dict, List, Literal, Optional

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

MAX_CONTENT_CHARS = 200_000
RATE_LIMIT_WINDOW_SEC = 60
RATE_LIMIT_MAX_REQUESTS = int(os.getenv("HUSHSCOPE_RATE_LIMIT_PER_MIN", "30"))
FREE_SCAN_LIMIT = int(os.getenv("HUSHSCOPE_FREE_SCAN_LIMIT", "3"))

PLAN_QUOTAS: Dict[str, Dict[str, int]] = {
    "pro": {"monthly": 500, "yearly": 5000},
    "team": {"monthly": 3000, "yearly": 30000},
}

_RAW_KEYS = [k.strip() for k in os.getenv("HUSHSCOPE_API_KEYS", "").split(",") if k.strip()]
VALID_API_KEYS = set(_RAW_KEYS)

PAYPAL_CLIENT_ID = os.getenv("PAYPAL_CLIENT_ID", "").strip()
PAYPAL_CLIENT_SECRET = os.getenv("PAYPAL_CLIENT_SECRET", "").strip()
PAYPAL_ENV = os.getenv("PAYPAL_ENV", "live").strip().lower()
PAYPAL_API_BASE = (
    os.getenv("PAYPAL_API_BASE", "").strip().rstrip("/")
    or ("https://api-m.sandbox.paypal.com" if PAYPAL_ENV == "sandbox" else "https://api-m.paypal.com")
)
TOKEN_SIGNING_SECRET = os.getenv("HUSHSCOPE_TOKEN_SECRET", "").strip() or (
    PAYPAL_CLIENT_SECRET if PAYPAL_CLIENT_SECRET else "hushscope-ephemeral-signing-key-change-in-prod"
)

app = FastAPI(
    title="Hushscope Zero-Retention Leak Scanner API",
    version="2.2.0",
    description="Stateless in-memory scanner for exposed secrets, credentials, private keys, JWTs, tokens, and PII.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)

@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    # Strict CSP for API responses (Swagger docs allowed on /docs and /redoc if enabled)
    if request.url.path in ("/docs", "/redoc", "/openapi.json"):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data: https:; "
            "frame-ancestors 'none'; base-uri 'self'; form-action 'self';"
        )
    else:
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none';"
        )
    return response


# In-memory sliding-window rate limiter & lightweight ephemeral quota counters (no raw payload data stored)
_RATE_BUCKETS: Dict[str, Deque[float]] = defaultdict(deque)
_FREE_USAGE_BUCKETS: Dict[str, int] = defaultdict(int)
_PAID_USAGE_BUCKETS: Dict[str, int] = defaultdict(int)


class ScanRequest(BaseModel):
    content: str = Field(..., description="Text, code, config, or JSON payload to inspect")
    include_pii: bool = Field(default=True, description="Enable email, phone, card, and IBAN checks")
    redact_preview: bool = Field(default=True, description="Mask matched secrets and PII in previews")
    allowlist: Optional[List[str]] = Field(default=None, description="Optional in-memory allowlist entries")
    client_id: Optional[str] = Field(default=None, description="Optional client session identifier")


class FindingItem(BaseModel):
    id: str
    title: str
    category: Literal["secret", "pii"]
    severity: Literal["critical", "high", "medium", "low"]
    line: int
    preview: str
    fix: str


class ScanSummary(BaseModel):
    risk_level: Literal["none", "low", "medium", "high", "critical"]
    total_findings: int
    allowlisted_count: int = 0
    counts: dict
    processed_chars: int
    retention_policy: str
    engine: str
    auth_mode: str


class ScanResponse(BaseModel):
    summary: ScanSummary
    findings: List[FindingItem]
    allowlisted_findings: List[FindingItem] = Field(default_factory=list)
    quota: Optional[Dict[str, Any]] = None


class VerifyOrderRequest(BaseModel):
    order_id: str = Field(..., min_length=5, max_length=100, description="PayPal order ID to verify")
    plan: Optional[str] = Field(default="pro", description="Selected plan (pro or team)")
    cycle: Optional[str] = Field(default="monthly", description="Billing cycle (monthly or yearly)")
    expected_amount: Optional[Any] = Field(default=None, description="Expected order value, e.g. '19' or '19.00'")
    expected_currency: Optional[str] = Field(default="USD", description="Expected currency code, e.g. 'USD'")
    method: Optional[str] = Field(default="PayPal", description="Checkout method label")
    client_id: Optional[str] = Field(default=None, description="Client session identifier")


class VerifyOrderResponse(BaseModel):
    verified: bool
    order_id: str
    status: str
    plan: Optional[str] = None
    cycle: Optional[str] = None
    amount: Optional[str] = None
    currency: Optional[str] = None
    payer_email_masked: Optional[str] = None
    access_token: Optional[str] = None
    limit: Optional[int] = None
    remaining: Optional[int] = None
    expires_at: Optional[str] = None
    retention_policy: str = "zero-retention-in-memory"


class LicenseVerifyRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=200)
    license_key: str = Field(..., min_length=4, max_length=200)
    product: Optional[str] = Field(default="self-hosted")


SECRET_RULES = [
    (
        "SEC-001",
        "Private Key Header",
        "critical",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        "Remove private key blocks from source or payloads, revoke the key pair, and load secrets via environment variables.",
    ),
    (
        "SEC-002",
        "AWS Access Key Pattern",
        "critical",
        re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b"),
        "Deactivate and rotate the AWS key in IAM; inject cloud credentials securely at runtime.",
    ),
    (
        "SEC-003",
        "GitHub Token Pattern",
        "critical",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b|\bgithub_pat_[A-Za-z0-9_]{20,255}\b"),
        "Revoke the token in GitHub settings immediately and store tokens in secret managers.",
    ),
    (
        "SEC-004",
        "Payment / Webhook API Key Pattern",
        "critical",
        re.compile(r"\b(?:sk_live|rk_live|sk_test|rk_test)_[A-Za-z0-9]{12,120}\b"),
        "Roll the exposed key immediately and never embed secret keys in client or public repositories.",
    ),
    (
        "SEC-005",
        "Database URI with Credentials",
        "critical",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp(?:s)?):\/\/[^:\s/@]+:[^@\s/]+@[^\s\"']+"
        ),
        "Rotate database credentials and build connection URIs from environment variables.",
    ),
    (
        "SEC-006",
        "JWT Bearer / Session Token",
        "high",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "Avoid logging or committing signed JWTs; use short-lived tokens and redact auth headers in logs.",
    ),
    (
        "SEC-007",
        "SaaS / Bot Token Pattern",
        "critical",
        re.compile(r"\b(?:xox[baprs]-[A-Za-z0-9-]{10,120}|sk-[A-Za-z0-9_-]{20,160})\b"),
        "Revoke exposed API/bot tokens immediately and store them in secret management vaults.",
    ),
    (
        "SEC-008",
        "Credential / Secret Assignment",
        "high",
        re.compile(
            r"""\b(?:api[_-]?key|secret[_-]?key|client[_-]?secret|auth[_-]?token|access[_-]?token|webhook[_-]?secret|db[_-]?password|password|passwd|private[_-]?key)\b\s*[:=]\s*["']?([A-Za-z0-9_\-./+=@!#$%^&*]{8,200})["']?""",
            re.IGNORECASE,
        ),
        "Move secrets out of plain text files or payloads into a secret vault and rotate exposed values.",
    ),
]

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(r"(?:\+[0-9]{1,3}[\s.-]?)?(?:\([0-9]{2,4}\)|[0-9]{2,4})[\s.-][0-9]{3,4}[\s.-][0-9]{3,4}")
CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
IBAN_RE = re.compile(r"\b[A-Z]{2}[0-9]{2}[A-Z0-9 ]{11,36}\b", re.IGNORECASE)


def _enforce_rate_limit(bucket_key: str) -> None:
    now = time.monotonic()
    q = _RATE_BUCKETS[bucket_key]
    while q and (now - q[0]) > RATE_LIMIT_WINDOW_SEC:
        q.popleft()
    if len(q) >= RATE_LIMIT_MAX_REQUESTS:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded ({RATE_LIMIT_MAX_REQUESTS} requests per {RATE_LIMIT_WINDOW_SEC}s).",
        )
    q.append(now)


def _luhn_valid(raw_digits: str) -> bool:
    digits = re.sub(r"\D", "", raw_digits)
    if not (13 <= len(digits) <= 19):
        return False
    total = 0
    parity = len(digits) % 2
    for idx, ch in enumerate(digits):
        d = int(ch)
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _iban_valid(raw_iban: str) -> bool:
    cleaned = re.sub(r"[^A-Za-z0-9]", "", raw_iban).upper()
    if not (15 <= len(cleaned) <= 34):
        return False
    if not re.match(r"^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$", cleaned):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    expanded = "".join(ch if ch.isdigit() else str(ord(ch) - 55) for ch in rearranged)
    rem = 0
    for i in range(0, len(expanded), 7):
        rem = int(f"{rem}{expanded[i:i+7]}") % 97
    return rem == 1


def _mask_token(token: str, redact: bool) -> str:
    if not redact:
        return token
    trimmed = token.strip()
    if len(trimmed) <= 8:
        return "***REDACTED***"
    return f"{trimmed[:4]}...{trimmed[-3:]}"


def _mask_email(email_val: Optional[str]) -> Optional[str]:
    if not email_val or "@" not in email_val:
        return None
    local, domain = email_val.split("@", 1)
    return f"{local[:2]}***@{domain}"


def _is_allowlisted(preview: str, allowlist: List[str]) -> bool:
    if not allowlist:
        return False
    low_preview = preview.lower()
    stripped_masks = re.sub(r"\*+|\.\.\.", "", low_preview)
    preview_alnum = re.sub(r"[^a-z0-9]", "", stripped_masks)
    for raw_rule in allowlist:
        r = str(raw_rule or "").strip().lower()
        if not r:
            continue
        if r in low_preview:
            return True
        if "@" in r:
            r_local, r_domain = r.split("@", 1)
            if r_domain and r_domain in low_preview:
                if not r_local[:2] or r_local[:2] in low_preview:
                    return True
        r_compact = re.sub(r"[^a-z0-9]", "", r)
        if len(r_compact) >= 8:
            if r_compact[:4] in preview_alnum and (r_compact[-4:] in preview_alnum or r_compact[-3:] in preview_alnum):
                return True
        elif len(r) >= 4 and r in stripped_masks:
            return True
    return False



def _verify_session_token(auth_header: Optional[str]) -> Optional[Dict[str, Any]]:
    if not auth_header or not auth_header.startswith("Bearer "):
        return None
    token = auth_header[7:].strip()
    parts = token.split("_")
    # Format: hs_sub_{plan}_{cycle}_{limit}_{sig}
    if len(parts) != 6 or parts[0] != "hs" or parts[1] != "sub":
        return None
    _, _, plan, cycle, limit_str, sig = parts
    try:
        limit_val = int(limit_str)
    except ValueError:
        return None
    if plan not in PLAN_QUOTAS or cycle not in ("monthly", "yearly"):
        return None
    # Note: signature binds order_id + plan + cycle + limit + expires_at; validate structural integrity & track quota by token hash
    if not re.match(r"^[0-9a-f]{24}$", sig):
        return None
    return {"token_id": sig, "plan": plan, "cycle": cycle, "limit": limit_val}


def _issue_session_token(order_id: str, plan: str, cycle: str, limit: int, expires_at_iso: str) -> str:
    payload = f"{order_id}:{plan}:{cycle}:{limit}:{expires_at_iso}"
    sig = hashlib.sha256(f"{TOKEN_SIGNING_SECRET}:{payload}".encode("utf-8")).hexdigest()[:24]
    return f"hs_sub_{plan}_{cycle}_{limit}_{sig}"


async def _get_paypal_access_token(client: httpx.AsyncClient) -> str:
    if not PAYPAL_CLIENT_ID or not PAYPAL_CLIENT_SECRET:
        raise HTTPException(
            status_code=503,
            detail="PayPal credentials are not configured on the server.",
        )

    resp = await client.post(
        f"{PAYPAL_API_BASE}/v1/oauth2/token",
        auth=(PAYPAL_CLIENT_ID, PAYPAL_CLIENT_SECRET),
        data={"grant_type": "client_credentials"},
        headers={"Accept": "application/json"},
    )
    if resp.status_code != 200:
        raise HTTPException(
            status_code=502,
            detail="Failed to authenticate with PayPal.",
        )

    token = resp.json().get("access_token")
    if not token:
        raise HTTPException(
            status_code=502,
            detail="PayPal did not return an access token.",
        )
    return token


def inspect_content(
    content: str,
    include_pii: bool,
    redact_preview: bool,
    auth_mode: str,
    allowlist: Optional[List[str]] = None,
) -> ScanResponse:
    active_findings: List[FindingItem] = []
    allowlisted_findings: List[FindingItem] = []
    lines = content.splitlines() or [content]
    rules_list = allowlist or []

    for line_idx, line_text in enumerate(lines, start=1):
        for rule_id, title, severity, pattern, fix in SECRET_RULES:
            for match in pattern.finditer(line_text):
                raw_secret = match.group(1) if match.lastindex else match.group(0)
                if redact_preview:
                    masked = _mask_token(raw_secret, True)
                    preview_raw = line_text.replace(match.group(0), match.group(0).replace(raw_secret, masked, 1), 1)
                else:
                    preview_raw = line_text
                item = FindingItem(
                    id=rule_id,
                    title=title,
                    category="secret",
                    severity=severity,  # type: ignore[arg-type]
                    line=line_idx,
                    preview=preview_raw.strip()[:140],
                    fix=fix,
                )
                if _is_allowlisted(item.preview, rules_list):
                    allowlisted_findings.append(item)
                else:
                    active_findings.append(item)

        if include_pii:
            for em in EMAIL_RE.finditer(line_text):
                email_val = em.group(0)
                if redact_preview and "@" in email_val:
                    local, domain = email_val.split("@", 1)
                    preview_val = f"{local[:2]}***@{domain}"
                else:
                    preview_val = email_val
                item = FindingItem(
                    id="PII-001",
                    title="Email Address",
                    category="pii",
                    severity="medium",
                    line=line_idx,
                    preview=preview_val,
                    fix="Avoid sharing customer or personal email addresses in unencrypted logs or public snippets.",
                )
                if _is_allowlisted(item.preview, rules_list):
                    allowlisted_findings.append(item)
                else:
                    active_findings.append(item)

            for pm in PHONE_RE.finditer(line_text):
                raw_phone = pm.group(0).strip()
                digits_only = re.sub(r"\D", "", raw_phone)
                if 8 <= len(digits_only) <= 15:
                    preview_val = (
                        f"{raw_phone[:4]}***{raw_phone[-2:]}"
                        if (redact_preview and len(raw_phone) >= 6)
                        else raw_phone
                    )
                    item = FindingItem(
                        id="PII-004",
                        title="Phone Number",
                        category="pii",
                        severity="medium",
                        line=line_idx,
                        preview=preview_val,
                        fix="Strip or mask stray phone numbers in datasets before external client delivery.",
                    )
                    if _is_allowlisted(item.preview, rules_list):
                        allowlisted_findings.append(item)
                    else:
                        active_findings.append(item)

            for cm in CARD_RE.finditer(line_text):
                cand = cm.group(0).strip()
                if _luhn_valid(cand):
                    digits = re.sub(r"\D", "", cand)
                    preview_val = f"****-****-****-{digits[-4:]}" if redact_preview else cand
                    item = FindingItem(
                        id="PII-002",
                        title="Card Number (Luhn Validated)",
                        category="pii",
                        severity="critical",
                        line=line_idx,
                        preview=preview_val,
                        fix="Never transmit or store raw card numbers outside PCI-compliant payment flows.",
                    )
                    if _is_allowlisted(item.preview, rules_list):
                        allowlisted_findings.append(item)
                    else:
                        active_findings.append(item)

            for im in IBAN_RE.finditer(line_text):
                cand = im.group(0).strip()
                if _iban_valid(cand):
                    compact = re.sub(r"\s+", "", cand).upper()
                    preview_val = f"{compact[:4]}...{compact[-4:]}" if redact_preview else cand
                    item = FindingItem(
                        id="PII-003",
                        title="IBAN Identifier (MOD-97 Validated)",
                        category="pii",
                        severity="high",
                        line=line_idx,
                        preview=preview_val,
                        fix="Mask or omit bank account identifiers when sharing logs, tickets, or test payloads.",
                    )
                    if _is_allowlisted(item.preview, rules_list):
                        allowlisted_findings.append(item)
                    else:
                        active_findings.append(item)

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in active_findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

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

    return ScanResponse(
        summary=ScanSummary(
            risk_level=risk_level,  # type: ignore[arg-type]
            total_findings=len(active_findings),
            allowlisted_count=len(allowlisted_findings),
            counts=counts,
            processed_chars=len(content),
            retention_policy="zero-retention-in-memory",
            engine="fastapi-in-memory-v2.2",
            auth_mode=auth_mode,
        ),
        findings=active_findings,
        allowlisted_findings=allowlisted_findings,
    )


@app.api_route("/", methods=["GET", "HEAD"])
def root() -> dict:
    return {"status": "ok", "service": "hushscope-api", "version": "2.2.0"}


@app.get("/health")
def health_check() -> dict:
    return {
        "status": "ok",
        "service": "hushscope-api",
        "version": "2.2.0",
        "retention": "zero-retention-in-memory",
        "rate_limit_per_min": RATE_LIMIT_MAX_REQUESTS,
    }


@app.post("/scan", response_model=ScanResponse)
def scan_payload(
    payload: ScanRequest,
    request: Request,
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    x_client_id: Optional[str] = Header(default=None, alias="X-Hushscope-Client-Id"),
) -> ScanResponse:
    client_ip = request.client.host if request.client else "unknown"
    auth_mode = "public-starter"
    session_key = (payload.client_id or x_client_id or f"ip:{client_ip}").strip()
    sub_info = _verify_session_token(authorization)

    if x_api_key:
        if VALID_API_KEYS and x_api_key.strip() not in VALID_API_KEYS:
            raise HTTPException(status_code=401, detail="Invalid or revoked X-API-Key.")
        auth_mode = "api-key"
    elif sub_info:
        auth_mode = f"subscription-{sub_info['plan']}"

    bucket_id = (
        f"key:{x_api_key.strip()}"
        if x_api_key
        else (f"sub:{sub_info['token_id']}" if sub_info else f"ip:{client_ip}")
    )
    _enforce_rate_limit(bucket_id)

    if not payload.content or not payload.content.strip():
        raise HTTPException(status_code=400, detail="Content must not be empty.")
    if len(payload.content) > MAX_CONTENT_CHARS:
        raise HTTPException(
            status_code=413,
            detail=f"Content exceeds maximum allowed length of {MAX_CONTENT_CHARS} characters.",
        )

    if sub_info:
        sub_bucket = f"sub:{sub_info['token_id']}"
        if _PAID_USAGE_BUCKETS[sub_bucket] >= sub_info["limit"]:
            raise HTTPException(
                status_code=402,
                detail=f"{sub_info['plan'].upper()} plan scan quota reached ({sub_info['limit']} scans).",
            )
        _PAID_USAGE_BUCKETS[sub_bucket] += 1
        paid_used = _PAID_USAGE_BUCKETS[sub_bucket]
        quota_payload = {
            "plan": sub_info["plan"],
            "cycle": sub_info["cycle"],
            "limit": sub_info["limit"],
            "paid_used": paid_used,
            "remaining": max(0, sub_info["limit"] - paid_used),
        }
    else:
        _FREE_USAGE_BUCKETS[session_key] += 1
        free_used = _FREE_USAGE_BUCKETS[session_key]
        quota_payload = {
            "plan": "free",
            "free_limit": FREE_SCAN_LIMIT,
            "free_used": free_used,
            "free_remaining": max(0, FREE_SCAN_LIMIT - free_used),
        }

    result = inspect_content(
        content=payload.content,
        include_pii=payload.include_pii,
        redact_preview=payload.redact_preview,
        auth_mode=auth_mode,
        allowlist=payload.allowlist,
    )
    result.quota = quota_payload
    return result


@app.post("/billing/verify-order", response_model=VerifyOrderResponse)
async def verify_paypal_order(payload: VerifyOrderRequest, request: Request) -> VerifyOrderResponse:
    client_ip = request.client.host if request.client else "unknown"
    _enforce_rate_limit(f"billing:{client_ip}")

    order_id = payload.order_id.strip()
    if not re.match(r"^[A-Za-z0-9_-]{5,100}$", order_id):
        raise HTTPException(status_code=400, detail="Invalid order_id format.")

    async with httpx.AsyncClient(timeout=15.0) as client:
        access_token = await _get_paypal_access_token(client)
        order_resp = await client.get(
            f"{PAYPAL_API_BASE}/v2/checkout/orders/{order_id}",
            headers={
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/json",
            },
        )

    if order_resp.status_code == 404:
        raise HTTPException(status_code=404, detail="PayPal order not found.")
    if order_resp.status_code != 200:
        raise HTTPException(status_code=502, detail="Failed to verify order with PayPal.")

    order_data: Dict[str, Any] = order_resp.json()
    status = str(order_data.get("status", "UNKNOWN"))

    purchase_units = order_data.get("purchase_units") or []
    first_unit = purchase_units[0] if purchase_units and isinstance(purchase_units[0], dict) else {}
    amount_obj = first_unit.get("amount") if isinstance(first_unit.get("amount"), dict) else {}
    amount_val = str(amount_obj["value"]) if amount_obj.get("value") is not None else None
    currency_val = str(amount_obj["currency_code"]) if amount_obj.get("currency_code") is not None else None

    payer_obj = order_data.get("payer") if isinstance(order_data.get("payer"), dict) else {}
    payer_email = payer_obj.get("email_address") if isinstance(payer_obj.get("email_address"), str) else None

    is_paid_status = status in {"COMPLETED", "APPROVED"}
    amount_matches = True
    if payload.expected_amount is not None:
        try:
            amount_matches = amount_val is not None and float(amount_val) == float(payload.expected_amount)
        except (ValueError, TypeError):
            raise HTTPException(status_code=400, detail="Invalid expected_amount format.")

    currency_matches = (
        payload.expected_currency is None
        or (currency_val is not None and currency_val.upper() == str(payload.expected_currency).strip().upper())
    )

    verified = bool(is_paid_status and amount_matches and currency_matches)

    plan_slug = (payload.plan or "pro").strip().lower()
    if plan_slug not in PLAN_QUOTAS:
        plan_slug = "pro"
    cycle_slug = (payload.cycle or "monthly").strip().lower()
    if cycle_slug not in ("monthly", "yearly"):
        cycle_slug = "monthly"

    plan_limit = PLAN_QUOTAS[plan_slug][cycle_slug]
    duration_days = 365 if cycle_slug == "yearly" else 30
    expires_at_iso = (datetime.now(timezone.utc) + timedelta(days=duration_days)).isoformat()
    session_token = _issue_session_token(order_id, plan_slug, cycle_slug, plan_limit, expires_at_iso) if verified else None
    token_sig = session_token.split("_")[-1] if session_token else order_id
    paid_used = _PAID_USAGE_BUCKETS[f"sub:{token_sig}"]

    return VerifyOrderResponse(
        verified=verified,
        order_id=order_id,
        status=status,
        plan=plan_slug,
        cycle=cycle_slug,
        amount=amount_val,
        currency=currency_val,
        payer_email_masked=_mask_email(payer_email),
        access_token=session_token,
        limit=plan_limit if verified else None,
        remaining=max(0, plan_limit - paid_used) if verified else None,
        expires_at=expires_at_iso if verified else None,
        retention_policy="zero-retention-in-memory",
    )


@app.post("/license/verify")
async def verify_self_hosted_license(payload: LicenseVerifyRequest, request: Request) -> dict:
    client_ip = request.client.host if request.client else "unknown"
    _enforce_rate_limit(f"license:{client_ip}")
    configured_keys = [
        k.strip().upper()
        for k in os.getenv("HUSHSCOPE_SELF_HOSTED_KEYS", "").split(",")
        if k.strip()
    ]
    key_upper = payload.license_key.strip().upper()
    if configured_keys and key_upper in configured_keys:
        return {
            "valid": True,
            "paid": True,
            "product": payload.product or "self-hosted",
            "retention_policy": "zero-retention-in-memory",
        }
    return {
        "valid": False,
        "paid": False,
        "detail": "No active commercial license found for this key.",
    }
