import base64
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import sqlite3
import threading
import time
import uuid
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Literal, Optional, Tuple

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Request, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

PLAN_QUOTAS: Dict[str, Dict[str, int]] = {
    "free": {"monthly": 3, "yearly": 3},
    "pro": {"monthly": 500, "yearly": 5000},
    "team": {"monthly": 3000, "yearly": 30000},
    "custom": {"monthly": 50000, "yearly": 250000},
}

PLAN_PRICES_USD: Dict[str, Dict[str, float]] = {
    "pro": {"monthly": 19.0, "yearly": 190.0},
    "team": {"monthly": 79.0, "yearly": 790.0},
    "custom": {"monthly": 299.0, "yearly": 2990.0},
}

ALLOWED_PAID_MEDIA_PLANS = {"pro", "team", "custom"}
MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB
PDF_EXTS = {".pdf"}
IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp"}

FREE_SCAN_LIMIT = int(os.getenv("HUSHSCOPE_FREE_LIMIT", "3"))
FREE_SCAN_WINDOW_SECONDS = int(
    os.getenv("HUSHSCOPE_FREE_WINDOW_SECONDS", str(60 * 60 * 24 * 3650))
)
QUOTA_DB_PATH = os.getenv("HUSHSCOPE_QUOTA_DB_PATH", "/tmp/hushscope_quota.db")

_DB_LOCK = threading.Lock()
MAX_LICENSE_ATTEMPTS_PER_MIN = int(os.getenv("HUSHSCOPE_LICENSE_RATE_LIMIT", "20"))
_LICENSE_ATTEMPTS: Dict[str, List[float]] = {}

IN_MEMORY_FREE_USAGE: Dict[str, Tuple[int, float]] = {}
IN_MEMORY_TOKEN_USAGE: Dict[str, int] = {}
REDEEMED_ORDER_IDS: Dict[str, float] = {}

PAYPAL_CLIENT_ID = os.getenv("PAYPAL_CLIENT_ID", "").strip()
PAYPAL_CLIENT_SECRET = os.getenv("PAYPAL_CLIENT_SECRET", "").strip()
PAYPAL_ENV = os.getenv("PAYPAL_ENV", "live").strip().lower()
PAYPAL_API_BASE = (
    "https://api-m.sandbox.paypal.com"
    if PAYPAL_ENV == "sandbox"
    else "https://api-m.paypal.com"
)

_CONFIGURED_SECRET = os.getenv("HUSHSCOPE_TOKEN_SECRET", "").strip()
if _CONFIGURED_SECRET:
    TOKEN_SIGNING_SECRET = _CONFIGURED_SECRET
elif PAYPAL_CLIENT_SECRET:
    TOKEN_SIGNING_SECRET = PAYPAL_CLIENT_SECRET
else:
    TOKEN_SIGNING_SECRET = os.urandom(32).hex()

ALLOWED_ORIGINS_RAW = os.getenv(
    "HUSHSCOPE_ALLOWED_ORIGINS",
    "https://hushscope.com,https://www.hushscope.com,http://localhost:3000,http://localhost:5173",
).strip()
ALLOWED_ORIGINS: List[str] = [
    origin.strip() for origin in ALLOWED_ORIGINS_RAW.split(",") if origin.strip()
]
ALLOW_ORIGIN_REGEX = os.getenv("HUSHSCOPE_ALLOWED_ORIGIN_REGEX", "").strip() or None

app = FastAPI(
    title="Hushscope API",
    version="1.7.5",
    description="Zero-data-retention scanning API with live PayPal verification and strict free quota enforcement.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_origin_regex=ALLOW_ORIGIN_REGEX,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Hushscope-Client-Id"],
)


@app.middleware("http")
async def security_and_request_id_middleware(request: Request, call_next):
    req_id = request.headers.get("x-request-id") or uuid.uuid4().hex[:16]
    response = await call_next(request)
    response.headers["X-Request-Id"] = req_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    return response


def _init_db() -> None:
    with _DB_LOCK:
        try:
            db_dir = os.path.dirname(QUOTA_DB_PATH)
            if db_dir:
                os.makedirs(db_dir, exist_ok=True)
            with sqlite3.connect(QUOTA_DB_PATH, timeout=10) as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS free_quota_buckets (
                        bucket_key TEXT PRIMARY KEY,
                        used_count INTEGER NOT NULL DEFAULT 0,
                        expires_at REAL NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS token_usage (
                        token_id TEXT PRIMARY KEY,
                        used_count INTEGER NOT NULL DEFAULT 0
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS redeemed_orders (
                        order_id TEXT PRIMARY KEY,
                        redeemed_at REAL NOT NULL
                    )
                    """
                )
                conn.commit()
        except Exception:
            pass


_init_db()


class VerifyOrderRequest(BaseModel):
    order_id: str = Field(..., min_length=6, max_length=128)
    plan: Literal["pro", "team", "custom"]
    cycle: Literal["monthly", "yearly"] = "monthly"
    expected_amount: Optional[float] = Field(default=None, ge=0)
    currency: str = Field(default="USD", min_length=3, max_length=6)
    method: str = Field(default="PayPal", max_length=64)
    client_id: Optional[str] = Field(default=None, max_length=128)
    source_type: Literal["text", "pdf", "image_ocr"] = "text"


class VerifyLicenseRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)
    license_key: str = Field(..., min_length=6, max_length=128)
    product: str = Field(default="self-hosted", max_length=64)


class ScanRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=200_000)
    include_pii: bool = True
    redact_preview: bool = True
    allowlist: List[str] = Field(default_factory=list, max_length=200)
    client_id: Optional[str] = Field(default=None, max_length=128)
    source_type: Literal["text", "pdf", "image_ocr"] = "text"


def _b64url_encode(data_bytes: bytes) -> str:
    return base64.urlsafe_b64encode(data_bytes).rstrip(b"=").decode("ascii")


def _b64url_decode(b64_str: str) -> bytes:
    padded = b64_str + "=" * ((4 - len(b64_str) % 4) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _compute_token_hmac(payload_b64: str) -> str:
    return hmac.new(
        TOKEN_SIGNING_SECRET.encode("utf-8"),
        payload_b64.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _issue_session_token(
    order_id: str,
    plan: str,
    cycle: str,
    limit: int,
    expires_at_iso: str,
) -> str:
    exp_dt = datetime.fromisoformat(expires_at_iso)
    if exp_dt.tzinfo is None:
        exp_dt = exp_dt.replace(tzinfo=timezone.utc)
    claims = {
        "jti": uuid.uuid4().hex[:16],
        "oid": order_id,
        "plan": plan.strip().lower(),
        "cycle": cycle.strip().lower(),
        "limit": int(limit),
        "exp": int(exp_dt.timestamp()),
    }
    payload_b64 = _b64url_encode(
        json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    sig_hex = _compute_token_hmac(payload_b64)
    return f"hs2.{payload_b64}.{sig_hex}"


def _verify_session_token(auth_header: Optional[str]) -> Optional[Dict[str, Any]]:
    if not auth_header or not auth_header.startswith("Bearer "):
        return None
    token = auth_header[7:].strip()
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != "hs2":
        return None
    _, payload_b64, provided_sig = parts
    expected_sig = _compute_token_hmac(payload_b64)
    if not hmac.compare_digest(provided_sig.lower(), expected_sig.lower()):
        return None
    try:
        raw_claims = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(raw_claims, dict):
        return None

    plan = str(raw_claims.get("plan", "")).strip().lower()
    cycle = str(raw_claims.get("cycle", "")).strip().lower()
    exp_ts = raw_claims.get("exp")
    limit_val = raw_claims.get("limit")

    if plan not in PLAN_QUOTAS or cycle not in ("monthly", "yearly"):
        return None
    if not isinstance(limit_val, int) or limit_val <= 0 or limit_val > 500_000:
        return None
    if not isinstance(exp_ts, (int, float)) or int(exp_ts) <= int(time.time()):
        return None

    token_id = hashlib.sha256(
        f"{payload_b64}.{expected_sig}".encode("utf-8")
    ).hexdigest()[:24]
    return {
        "token_id": token_id,
        "plan": plan,
        "cycle": cycle,
        "limit": int(limit_val),
        "exp": int(exp_ts),
    }


def require_session(authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    session_data = _verify_session_token(authorization)
    if not session_data:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session token.",
        )
    return session_data


def _get_paypal_access_token() -> str:
    if not PAYPAL_CLIENT_ID or not PAYPAL_CLIENT_SECRET:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="PayPal credentials are not configured on the server.",
        )

    auth_bytes = f"{PAYPAL_CLIENT_ID}:{PAYPAL_CLIENT_SECRET}".encode("utf-8")
    auth_b64 = base64.b64encode(auth_bytes).decode("ascii")
    body = urllib.parse.urlencode({"grant_type": "client_credentials"}).encode("utf-8")

    req = urllib.request.Request(
        url=f"{PAYPAL_API_BASE}/v1/oauth2/token",
        data=body,
        headers={
            "Authorization": f"Basic {auth_b64}",
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            token = data.get("access_token")
            if not token:
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail="Failed to obtain access token from PayPal.",
                )
            return token
    except urllib.error.HTTPError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"PayPal authentication failed (HTTP {exc.code}).",
        )
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Unable to reach PayPal API.",
        )


def _fetch_and_validate_paypal_order(
    order_id: str,
    plan: str,
    cycle: str,
    currency: str,
) -> Dict[str, Any]:
    access_token = _get_paypal_access_token()
    order_url = f"{PAYPAL_API_BASE}/v2/checkout/orders/{urllib.parse.quote(order_id)}"

    req = urllib.request.Request(
        url=order_url,
        headers={
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            order_data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="PayPal order ID was not found.",
            )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"PayPal rejected order lookup (HTTP {exc.code}).",
        )
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Network error while verifying order with PayPal.",
        )

    order_status = str(order_data.get("status", "")).upper()

    if order_status == "APPROVED":
        capture_req = urllib.request.Request(
            url=f"{order_url}/capture",
            data=b"{}",
            headers={
                "Authorization": f"Bearer {access_token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(capture_req, timeout=15) as cap_resp:
                order_data = json.loads(cap_resp.read().decode("utf-8"))
                order_status = str(order_data.get("status", "")).upper()
        except Exception:
            raise HTTPException(
                status_code=status.HTTP_402_PAYMENT_REQUIRED,
                detail="Order was approved but payment capture failed.",
            )

    if order_status != "COMPLETED":
        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail=f"PayPal payment is not completed (status: {order_status or 'UNKNOWN'}).",
        )

    purchase_units = order_data.get("purchase_units") or []
    if not purchase_units:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="PayPal order contains no purchase units.",
        )

    unit = purchase_units[0]
    amount_obj = unit.get("amount") or {}
    paid_currency = str(amount_obj.get("currency_code", "")).upper()
    try:
        paid_value = float(amount_obj.get("value", 0))
    except (TypeError, ValueError):
        paid_value = 0.0

    required_price = PLAN_PRICES_USD[plan][cycle]
    expected_curr = currency.strip().upper()

    if paid_currency != expected_curr:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Currency mismatch: expected {expected_curr}, got {paid_currency}.",
        )

    if paid_value + 0.01 < required_price:
        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail=f"Insufficient payment amount for {plan} ({cycle}): paid {paid_value} {paid_currency}, expected {required_price} {expected_curr}.",
        )

    return order_data


def _parse_ip(raw_val: Optional[str]) -> Optional[str]:
    if not raw_val:
        return None
    candidate = raw_val.strip().strip(chr(34)).strip(chr(39)).strip()
    if candidate.startswith("[") and "]" in candidate:
        candidate = candidate[1 : candidate.index("]")]
    elif candidate.count(":") == 1 and "." in candidate:
        candidate = candidate.split(":", 1)[0]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def _extract_client_ip(request: Request) -> str:
    direct_ip = _parse_ip(request.client.host if request.client else None)

    xff = request.headers.get("x-forwarded-for", "").strip()
    if xff:
        parts = [p.strip() for p in xff.split(",") if p.strip()]
        for candidate in reversed(parts):
            parsed = _parse_ip(candidate)
            if parsed:
                return parsed

    x_real = _parse_ip(request.headers.get("x-real-ip"))
    if x_real:
        return x_real

    return direct_ip or "unknown"


def _build_free_keys(request: Request) -> List[str]:
    ip_val = _extract_client_ip(request)
    ip_key = hmac.new(
        TOKEN_SIGNING_SECRET.encode("utf-8"),
        f"ip:{ip_val}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    keys = [ip_key]
    try:
        addr = ipaddress.ip_address(ip_val)
        if isinstance(addr, ipaddress.IPv4Address):
            parts = ip_val.split(".")
            subnet_val = f"ipv4-24:{parts[0]}.{parts[1]}.{parts[2]}.0/24"
        else:
            exploded = addr.exploded.split(":")
            subnet_val = f"ipv6-56:{':'.join(exploded[:4])}"
        subnet_key = hmac.new(
            TOKEN_SIGNING_SECRET.encode("utf-8"),
            subnet_val.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        keys.append(subnet_key)
    except ValueError:
        pass

    return keys


def _db_get_used(keys: List[str], now_ts: float) -> int:
    max_used = 0
    for k in keys:
        mem_used, mem_exp = IN_MEMORY_FREE_USAGE.get(k, (0, 0.0))
        if mem_exp > now_ts and mem_used > max_used:
            max_used = mem_used

    with _DB_LOCK:
        try:
            with sqlite3.connect(QUOTA_DB_PATH, timeout=10) as conn:
                conn.execute(
                    "DELETE FROM free_quota_buckets WHERE expires_at <= ?",
                    (now_ts,),
                )
                placeholders = ",".join(["?"] * len(keys))
                rows = conn.execute(
                    f"SELECT used_count, expires_at FROM free_quota_buckets WHERE bucket_key IN ({placeholders})",
                    keys,
                ).fetchall()
                for used_c, exp_t in rows:
                    if float(exp_t) > now_ts and int(used_c) > max_used:
                        max_used = int(used_c)
        except Exception:
            pass

    return max_used


def _db_set_used(keys: List[str], new_used: int, exp_ts: float) -> None:
    for k in keys:
        IN_MEMORY_FREE_USAGE[k] = (new_used, exp_ts)

    with _DB_LOCK:
        try:
            with sqlite3.connect(QUOTA_DB_PATH, timeout=10) as conn:
                for k in keys:
                    conn.execute(
                        """
                        INSERT INTO free_quota_buckets (bucket_key, used_count, expires_at)
                        VALUES (?, ?, ?)
                        ON CONFLICT(bucket_key) DO UPDATE SET
                            used_count = MAX(free_quota_buckets.used_count, excluded.used_count),
                            expires_at = MAX(free_quota_buckets.expires_at, excluded.expires_at)
                        """,
                        (k, new_used, exp_ts),
                    )
                conn.commit()
        except Exception:
            pass


def _get_free_quota_status(request: Request, client_id: Optional[str] = None) -> Dict[str, Any]:
    now_ts = time.time()
    limit = FREE_SCAN_LIMIT
    keys = _build_free_keys(request)
    used_count = _db_get_used(keys, now_ts)
    remaining = max(0, limit - used_count)
    return {
        "plan": "free",
        "limit": limit,
        "used": used_count,
        "remaining": remaining,
        "requires_upgrade": remaining == 0,
    }


def _consume_free_scan_slot(
    request: Request, client_id: Optional[str] = None
) -> Tuple[int, int, int]:
    now_ts = time.time()
    limit = FREE_SCAN_LIMIT
    keys = _build_free_keys(request)
    used_count = _db_get_used(keys, now_ts)
    exp_ts = now_ts + FREE_SCAN_WINDOW_SECONDS

    if used_count >= limit:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "code": "FREE_QUOTA_EXCEEDED",
                "message": f"Free scan limit reached ({limit}/{limit}). Upgrade to Pro ($19/mo) to continue.",
                "plan": "free",
                "limit": limit,
                "used": used_count,
                "remaining": 0,
                "requires_upgrade": True,
            },
        )

    new_used = used_count + 1
    _db_set_used(keys, new_used, exp_ts)
    remaining = max(0, limit - new_used)
    return new_used, limit, remaining


def _get_paid_token_used(token_id: str) -> int:
    used = IN_MEMORY_TOKEN_USAGE.get(token_id, 0)
    with _DB_LOCK:
        try:
            with sqlite3.connect(QUOTA_DB_PATH, timeout=10) as conn:
                row = conn.execute(
                    "SELECT used_count FROM token_usage WHERE token_id = ?",
                    (token_id,),
                ).fetchone()
                if row and int(row[0]) > used:
                    used = int(row[0])
        except Exception:
            pass
    return used


def _consume_paid_scan_slot(session: Dict[str, Any]) -> Tuple[int, int, int]:
    token_id = session["token_id"]
    limit = int(session["limit"])
    used = _get_paid_token_used(token_id)
    if used >= limit:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "code": "PLAN_QUOTA_EXCEEDED",
                "message": f"Plan scan quota reached ({limit}/{limit}). Please renew or upgrade your plan.",
                "plan": session["plan"],
                "limit": limit,
                "used": used,
                "remaining": 0,
                "requires_upgrade": True,
            },
        )
    new_used = used + 1
    IN_MEMORY_TOKEN_USAGE[token_id] = new_used
    with _DB_LOCK:
        try:
            with sqlite3.connect(QUOTA_DB_PATH, timeout=10) as conn:
                conn.execute(
                    """
                    INSERT INTO token_usage (token_id, used_count)
                    VALUES (?, ?)
                    ON CONFLICT(token_id) DO UPDATE SET
                        used_count = MAX(token_usage.used_count, excluded.used_count)
                    """,
                    (token_id, new_used),
                )
                conn.commit()
        except Exception:
            pass
    return new_used, limit, max(0, limit - new_used)


def _is_order_redeemed(order_id: str) -> bool:
    if order_id in REDEEMED_ORDER_IDS:
        return True
    with _DB_LOCK:
        try:
            with sqlite3.connect(QUOTA_DB_PATH, timeout=10) as conn:
                row = conn.execute(
                    "SELECT 1 FROM redeemed_orders WHERE order_id = ?",
                    (order_id,),
                ).fetchone()
                if row:
                    REDEEMED_ORDER_IDS[order_id] = time.time()
                    return True
        except Exception:
            pass
    return False


def _mark_order_redeemed(order_id: str) -> None:
    now_ts = time.time()
    REDEEMED_ORDER_IDS[order_id] = now_ts
    with _DB_LOCK:
        try:
            with sqlite3.connect(QUOTA_DB_PATH, timeout=10) as conn:
                conn.execute(
                    "INSERT OR IGNORE INTO redeemed_orders (order_id, redeemed_at) VALUES (?, ?)",
                    (order_id, now_ts),
                )
                conn.commit()
        except Exception:
            pass


def _mask_secret_value(value: str) -> str:
    cleaned = value.strip()
    if len(cleaned) <= 8:
        return "*" * len(cleaned)
    return f"{cleaned[:4]}...{cleaned[-3:]}"


def _luhn_check(raw_digits: str) -> bool:
    digits = re.sub(r"[^0-9]", "", raw_digits)
    if len(digits) < 13 or len(digits) > 19:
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


def _iban_check(raw_iban: str) -> bool:
    cleaned = re.sub(r"[^A-Za-z0-9]", "", raw_iban).upper()
    if len(cleaned) < 15 or len(cleaned) > 34:
        return False
    if not re.match(r"^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$", cleaned):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    expanded = "".join(
        ch if ch.isdigit() else str(ord(ch) - 55) for ch in rearranged
    )
    rem = 0
    for i in range(0, len(expanded), 7):
        chunk = f"{rem}{expanded[i:i+7]}"
        rem = int(chunk) % 97
    return rem == 1


def _is_allowlisted(preview: str, allowlist: List[str]) -> bool:
    if not allowlist:
        return False
    low_preview = preview.lower()
    compact_preview = re.sub(r"[^a-z0-9]", "", low_preview)
    for raw_rule in allowlist:
        rule = str(raw_rule or "").strip().lower()
        if not rule:
            continue
        if rule in low_preview:
            return True
        if "@" in rule:
            local_r, _, domain_r = rule.partition("@")
            if domain_r and domain_r in low_preview and (not local_r[:2] or local_r[:2] in low_preview):
                return True
        compact_rule = re.sub(r"[^a-z0-9]", "", rule)
        if len(compact_rule) >= 8 and compact_rule[:4] in compact_preview and (
            compact_rule[-4:] in compact_preview or compact_rule[-3:] in compact_preview
        ):
            return True
    return False


@app.api_route("/health", methods=["GET", "HEAD"])
def health_check() -> Dict[str, Any]:
    return {
        "status": "ok",
        "service": "hushscope-api",
        "paypal_configured": bool(PAYPAL_CLIENT_ID and PAYPAL_CLIENT_SECRET),
        "paypal_env": PAYPAL_ENV,
        "zero_data_retention": True,
        "ephemeral_quota_db": QUOTA_DB_PATH.startswith("/tmp"),
        "timestamp": int(time.time()),
    }


@app.get("/quota/status")
def quota_status(
    request: Request,
    authorization: Optional[str] = Header(default=None),
    x_hushscope_client_id: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    session = _verify_session_token(authorization)
    if session:
        used = _get_paid_token_used(session["token_id"])
        limit = int(session["limit"])
        remaining = max(0, limit - used)
        return {
            "plan": session["plan"],
            "limit": limit,
            "used": used,
            "remaining": remaining,
            "requires_upgrade": remaining == 0,
        }
    return _get_free_quota_status(request, x_hushscope_client_id)


@app.post("/billing/verify-order")
def verify_order(payload: VerifyOrderRequest) -> Dict[str, Any]:
    cleaned_order = re.sub(r"[^A-Za-z0-9_-]", "", payload.order_id.strip())
    if len(cleaned_order) < 6:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid PayPal order or transaction ID format.",
        )

    if payload.expected_amount is not None:
        required_price = PLAN_PRICES_USD[payload.plan][payload.cycle]
        if abs(float(payload.expected_amount) - required_price) > 0.5:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Plan price mismatch between client and server.",
            )

    if _is_order_redeemed(cleaned_order):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This PayPal order ID has already been redeemed.",
        )

    _fetch_and_validate_paypal_order(
        order_id=cleaned_order,
        plan=payload.plan,
        cycle=payload.cycle,
        currency=payload.currency,
    )

    _mark_order_redeemed(cleaned_order)

    quota_limit = PLAN_QUOTAS[payload.plan][payload.cycle]
    duration_days = 365 if payload.cycle == "yearly" else 30
    expires_at = datetime.now(timezone.utc) + timedelta(days=duration_days)
    expires_at_iso = expires_at.isoformat()

    access_token = _issue_session_token(
        order_id=cleaned_order,
        plan=payload.plan,
        cycle=payload.cycle,
        limit=quota_limit,
        expires_at_iso=expires_at_iso,
    )
    return {
        "verified": True,
        "order_id": cleaned_order,
        "plan": payload.plan,
        "cycle": payload.cycle,
        "limit": quota_limit,
        "used": 0,
        "remaining": quota_limit,
        "access_token": access_token,
        "expires_at": expires_at_iso,
    }


def _check_license_rate_limit(client_ip: str) -> None:
    now_ts = time.time()
    window = 60.0
    with _DB_LOCK:
        bucket = [t for t in _LICENSE_ATTEMPTS.get(client_ip, []) if now_ts - t < window]
        if len(bucket) >= MAX_LICENSE_ATTEMPTS_PER_MIN:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many license verification attempts. Please wait a minute and retry.",
            )
        bucket.append(now_ts)
        _LICENSE_ATTEMPTS[client_ip] = bucket


@app.post("/license/verify")
def verify_license(payload: VerifyLicenseRequest, request: Request) -> Dict[str, Any]:
    _check_license_rate_limit(_extract_client_ip(request))
    raw_map = os.getenv("HUSHSCOPE_VALID_LICENSES", "{}").strip()
    try:
        licensed_map = json.loads(raw_map) if raw_map else {}
    except Exception:
        licensed_map = {}

    lookup_key = f"{payload.email.strip().lower()}:{payload.license_key.strip().upper()}"
    is_paid = bool(isinstance(licensed_map, dict) and licensed_map.get(lookup_key) is True)

    if not is_paid:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="No active paid commercial license matched this email and key.",
        )

    return {
        "valid": True,
        "paid": True,
        "product": payload.product,
    }


@app.get("/auth/verify")
def verify_session(session: Dict[str, Any] = Depends(require_session)) -> Dict[str, Any]:
    used = _get_paid_token_used(session["token_id"])
    limit = int(session["limit"])
    return {
        "valid": True,
        "session": {
            **session,
            "used": used,
            "remaining": max(0, limit - used),
        },
    }


def _run_scan_logic(
    payload: ScanRequest,
    request: Request,
    authorization: Optional[str] = None,
    consume_quota: bool = True,
) -> Dict[str, Any]:
    effective_client_id = payload.client_id or request.headers.get("x-hushscope-client-id")
    session = _verify_session_token(authorization)

    if payload.source_type in ("pdf", "image_ocr"):
        if not session or str(session.get("plan", "")).lower() not in ALLOWED_PAID_MEDIA_PLANS:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "code": "PRO_PLAN_REQUIRED",
                    "message": "PDF and Image (OCR) scanning is available exclusively on Pro ($19/mo), Team ($79/mo), and Custom plans.",
                    "required_plans": ["pro", "team", "custom"],
                    "requires_upgrade": True,
                },
            )

    if consume_quota:
        if session:
            used_count, plan_limit, remaining_count = _consume_paid_scan_slot(session)
            quota_info: Dict[str, Any] = {
                "plan": session["plan"],
                "limit": plan_limit,
                "used": used_count,
                "remaining": remaining_count,
                "requires_upgrade": remaining_count == 0,
            }
        else:
            free_used, free_limit, free_remaining = _consume_free_scan_slot(
                request, effective_client_id
            )
            quota_info = {
                "plan": "free",
                "limit": free_limit,
                "used": free_used,
                "remaining": free_remaining,
                "requires_upgrade": free_remaining == 0,
            }
    else:
        if session:
            used_count = _get_paid_token_used(session["token_id"])
            plan_limit = int(session["limit"])
            quota_info = {
                "plan": session["plan"],
                "limit": plan_limit,
                "used": used_count,
                "remaining": max(0, plan_limit - used_count),
                "requires_upgrade": used_count >= plan_limit,
            }
        else:
            quota_info = _get_free_quota_status(request, effective_client_id)

    active_findings: List[Dict[str, Any]] = []
    allowlisted_findings: List[Dict[str, Any]] = []

    secret_rules = [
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
            re.compile(r"(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}"),
            "Deactivate and rotate the AWS key in IAM; inject cloud credentials securely at runtime.",
        ),
        (
            "SEC-003",
            "GitHub Token Pattern",
            "critical",
            re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{20,255}"),
            "Revoke the token in GitHub settings immediately and store tokens in secret managers.",
        ),
        (
            "SEC-004",
            "Payment / Webhook API Key Pattern",
            "critical",
            re.compile(r"(?:sk_live|rk_live|sk_test|rk_test|whsec)_[A-Za-z0-9]{12,120}"),
            "Roll the exposed key immediately and never embed secret keys in client exports or public repositories.",
        ),
        (
            "SEC-005",
            "Database URI with Credentials",
            "critical",
            re.compile(r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp(?:s)?):\/\/[^:\s/@]+:[^@\s/]+@[^@\s/]+", re.IGNORECASE),
            "Rotate database credentials and build connection URIs from environment variables.",
        ),
        (
            "SEC-006",
            "JWT Bearer / Session Token",
            "high",
            re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
            "Avoid logging or committing signed JWTs; use short-lived tokens and redact auth headers in logs.",
        ),
        (
            "SEC-007",
            "AI / SaaS / Bot API Key",
            "critical",
            re.compile(r"(?:xox[baprs]-[A-Za-z0-9-]{10,120}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,160}|gsk_[A-Za-z0-9]{20,120}|hf_[A-Za-z0-9]{20,120})"),
            "Revoke exposed AI/SaaS API keys immediately and load them via server environment variables.",
        ),
        (
            "SEC-008",
            "Google / Firebase API Key",
            "high",
            re.compile(r"AIza[0-9A-Za-z_-]{35}"),
            "Restrict or rotate the Google API key in Google Cloud Console and apply HTTP referrer/IP restrictions.",
        ),
        (
            "SEC-008B",
            "Slack Webhook / SendGrid Key",
            "critical",
            re.compile(r"(?:https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})"),
            "Revoke the webhook or API key immediately and rotate credentials in your provider console.",
        ),
        (
            "SEC-009",
            "Hardcoded Env Secret / Password",
            "high",
            re.compile(
                r"(?:^|[^A-Za-z0-9_])(?:PASSWORD|PASSWD|SECRET_KEY|API_SECRET|CLIENT_SECRET|PRIVATE_KEY|ACCESS_TOKEN)\s*[:=]\s*[A-Za-z0-9_!@#$%^&*./+-]{8,}",
                re.IGNORECASE,
            ),
            "Move hardcoded credentials out of configuration files and inject them via secret environment variables.",
        ),
    ]

    email_re = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
    phone_re = re.compile(
        r"(?:\+[0-9]{1,3}[\s.-]?)?(?:\([0-9]{2,4}\)|[0-9]{2,4})[\s.-][0-9]{3,4}[\s.-][0-9]{3,4}"
    )
    card_re = re.compile(r"(?:[0-9][ -]*?){13,19}")
    iban_re = re.compile(r"(?:^|[\s:])[A-Z]{2}[0-9]{2}[A-Z0-9 ]{11,36}(?:$|[\s,;])", re.IGNORECASE)

    for line_idx, line in enumerate(payload.content.splitlines(), start=1):
        for rule_id, title, sev, pattern, fix_msg in secret_rules:
            for m in pattern.finditer(line):
                raw_tok = m.group(0)
                preview = _mask_secret_value(raw_tok) if payload.redact_preview else raw_tok
                finding = {
                    "id": rule_id,
                    "title": title,
                    "category": "secret",
                    "severity": sev,
                    "line": line_idx,
                    "preview": preview,
                    "fix": fix_msg,
                }
                if _is_allowlisted(preview, payload.allowlist) or _is_allowlisted(raw_tok, payload.allowlist):
                    allowlisted_findings.append(finding)
                else:
                    active_findings.append(finding)

        if payload.include_pii:
            for em in email_re.finditer(line):
                raw_email = em.group(0)
                local_p, domain_p = raw_email.split("@", 1)
                preview = f"{local_p[:2]}***@{domain_p}" if payload.redact_preview else raw_email
                finding = {
                    "id": "PII-001",
                    "title": "Email Address",
                    "category": "pii",
                    "severity": "medium",
                    "line": line_idx,
                    "preview": preview,
                    "fix": "Remove or mask personal email addresses before sharing exports or logs.",
                }
                if _is_allowlisted(preview, payload.allowlist) or _is_allowlisted(raw_email, payload.allowlist):
                    allowlisted_findings.append(finding)
                else:
                    active_findings.append(finding)

            for pm in phone_re.finditer(line):
                raw_phone = pm.group(0).strip()
                digits_only = re.sub(r"[^0-9]", "", raw_phone)
                if 9 <= len(digits_only) <= 15:
                    preview = f"{raw_phone[:4]}***{raw_phone[-2:]}" if payload.redact_preview else raw_phone
                    finding = {
                        "id": "PII-004",
                        "title": "International Phone Number",
                        "category": "pii",
                        "severity": "medium",
                        "line": line_idx,
                        "preview": preview,
                        "fix": "Strip or mask stray phone numbers in datasets before external client delivery.",
                    }
                    if _is_allowlisted(preview, payload.allowlist) or _is_allowlisted(raw_phone, payload.allowlist):
                        allowlisted_findings.append(finding)
                    else:
                        active_findings.append(finding)

            for cm in card_re.finditer(line):
                cand = cm.group(0).strip()
                if _luhn_check(cand):
                    digits = re.sub(r"[^0-9]", "", cand)
                    preview = f"****-****-****-{digits[-4:]}" if payload.redact_preview else cand
                    finding = {
                        "id": "PII-002",
                        "title": "Card Number (Luhn Validated)",
                        "category": "pii",
                        "severity": "critical",
                        "line": line_idx,
                        "preview": preview,
                        "fix": "Never transmit or store raw card numbers outside PCI-compliant payment flows.",
                    }
                    if _is_allowlisted(preview, payload.allowlist) or _is_allowlisted(cand, payload.allowlist):
                        allowlisted_findings.append(finding)
                    else:
                        active_findings.append(finding)

            for im in iban_re.finditer(line):
                cand = im.group(0).strip(" :;,")
                if _iban_check(cand):
                    compact = re.sub(r"\s+", "", cand).upper()
                    preview = f"{compact[:4]}...{compact[-4:]}" if payload.redact_preview else cand
                    finding = {
                        "id": "PII-003",
                        "title": "IBAN Identifier (MOD-97 Validated)",
                        "category": "pii",
                        "severity": "high",
                        "line": line_idx,
                        "preview": preview,
                        "fix": "Mask or omit bank account identifiers when sharing logs, tickets, or datasets.",
                    }
                    if _is_allowlisted(preview, payload.allowlist) or _is_allowlisted(cand, payload.allowlist):
                        allowlisted_findings.append(finding)
                    else:
                        active_findings.append(finding)

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in active_findings:
        sev = str(f.get("severity", "low")).lower()
        if sev in counts:
            counts[sev] += 1

    risk_level = "none"
    if counts["critical"] > 0:
        risk_level = "critical"
    elif counts["high"] > 0:
        risk_level = "high"
    elif counts["medium"] > 0:
        risk_level = "medium"
    elif counts["low"] > 0:
        risk_level = "low"

    return {
        "scanned": True,
        "source_type": payload.source_type,
        "zero_data_retention": True,
        "summary": {
            "risk_level": risk_level,
            "total_findings": len(active_findings),
            "allowlisted_count": len(allowlisted_findings),
            "counts": counts,
            "processed_chars": len(payload.content),
            "retention_policy": "zero-retention-in-memory",
            "engine": "hushscope-fastapi",
        },
        "findings": active_findings,
        "allowlisted_findings": allowlisted_findings,
        "quota": quota_info,
    }


@app.post("/scan")
def scan_content(
    payload: ScanRequest,
    request: Request,
    authorization: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    return _run_scan_logic(
        payload=payload,
        request=request,
        authorization=authorization,
        consume_quota=True,
    )


def _extract_text_from_pdf_bytes(file_bytes: bytes) -> str:
    try:
        from pypdf import PdfReader
    except ImportError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="PDF scanning library (pypdf) is not installed on the server. Add 'pypdf' to requirements.txt.",
        )
    try:
        reader = PdfReader(io.BytesIO(file_bytes))
        chunks: List[str] = []
        for page in reader.pages:
            chunks.append(page.extract_text() or "")
        return "\n".join(chunks).strip()
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Could not parse the uploaded PDF file in memory.",
        )


def _extract_text_from_image_bytes(file_bytes: bytes) -> str:
    try:
        from PIL import Image
        import pytesseract
    except ImportError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Server-side OCR libraries (Pillow / pytesseract) are not installed.",
        )
    try:
        img = Image.open(io.BytesIO(file_bytes))
        return (pytesseract.image_to_string(img) or "").strip()
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Could not extract text from the uploaded image via OCR.",
        )


@app.post("/scan/file")
async def scan_paid_media_file(
    request: Request,
    file: UploadFile = File(...),
    include_pii: bool = Form(default=True),
    redact_preview: bool = Form(default=True),
    allowlist_json: str = Form(default="[]"),
    authorization: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    session = _verify_session_token(authorization)
    if not session or str(session.get("plan", "")).lower() not in ALLOWED_PAID_MEDIA_PLANS:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "PRO_PLAN_REQUIRED",
                "message": "PDF and Image (OCR) scanning is available exclusively on Pro ($19/mo), Team ($79/mo), and Custom plans.",
                "required_plans": ["pro", "team", "custom"],
                "requires_upgrade": True,
            },
        )

    filename = (file.filename or "").strip().lower()
    ext = os.path.splitext(filename)[1]
    if ext not in PDF_EXTS and ext not in IMAGE_EXTS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported file type for /scan/file. Upload a .pdf, .png, .jpg, .jpeg, or .webp file.",
        )

    file_bytes = await file.read()
    if not file_bytes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty.",
        )
    if len(file_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="File exceeds the 5 MB in-memory limit.",
        )

    if ext in PDF_EXTS:
        extracted_text = _extract_text_from_pdf_bytes(file_bytes)
        source_kind: Literal["pdf", "image_ocr"] = "pdf"
    else:
        extracted_text = _extract_text_from_image_bytes(file_bytes)
        source_kind = "image_ocr"

    if not extracted_text:
        used_count, plan_limit, remaining_count = _consume_paid_scan_slot(session)
        return {
            "scanned": True,
            "source_type": source_kind,
            "zero_data_retention": True,
            "summary": {
                "risk_level": "none",
                "total_findings": 0,
                "allowlisted_count": 0,
                "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0},
                "processed_chars": 0,
                "retention_policy": "zero-retention-in-memory",
                "engine": f"hushscope-fastapi-{source_kind}",
            },
            "findings": [],
            "allowlisted_findings": [],
            "quota": {
                "plan": session["plan"],
                "limit": plan_limit,
                "used": used_count,
                "remaining": remaining_count,
                "requires_upgrade": remaining_count == 0,
            },
        }

    parsed_allowlist: List[Any] = []
    if allowlist_json and allowlist_json.strip():
        try:
            loaded_al = json.loads(allowlist_json)
            if isinstance(loaded_al, list):
                parsed_allowlist = loaded_al
        except Exception:
            parsed_allowlist = []

    scan_payload = ScanRequest(
        content=extracted_text[:200_000],
        include_pii=include_pii,
        redact_preview=redact_preview,
        allowlist=[str(x) for x in parsed_allowlist[:200]],
        source_type=source_kind,
    )
    result = _run_scan_logic(
        payload=scan_payload,
        request=request,
        authorization=authorization,
        consume_quota=True,
    )
    result["source_type"] = source_kind
    if isinstance(result.get("summary"), dict):
        result["summary"]["engine"] = f"hushscope-fastapi-{source_kind}"
    return result
