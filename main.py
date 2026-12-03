import re
from typing import List, Literal

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

MAX_CONTENT_CHARS = 200_000

app = FastAPI(
    @app.api_route("/", methods=["GET", "HEAD"])
def root():
    return {"status": "ok"}
    title="Hushscope Zero-Retention Leak Scanner API",
    version="1.0.0",
    description="Stateless in-memory scanner for exposed secrets, credentials, private keys, and PII.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


class ScanRequest(BaseModel):
    content: str = Field(..., description="Text, code, config, or JSON payload to inspect")
    include_pii: bool = Field(default=True, description="Enable email, card, and IBAN checks")
    redact_preview: bool = Field(default=True, description="Mask matched secrets and PII in previews")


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
    counts: dict
    processed_chars: int
    retention_policy: str
    engine: str


class ScanResponse(BaseModel):
    summary: ScanSummary
    findings: List[FindingItem]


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
        "Payment API Key Pattern",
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
        "Credential / Secret Assignment",
        "high",
        re.compile(
            r"""\b(?:api[_-]?key|secret[_-]?key|client[_-]?secret|auth[_-]?token|access[_-]?token|db[_-]?password|password|passwd|private[_-]?key)\b\s*[:=]\s*["']?([A-Za-z0-9_\-./+=@!#$%^&*]{8,200})["']?""",
            re.IGNORECASE,
        ),
        "Move secrets out of plain text files or payloads into a secret vault and rotate exposed values.",
    ),
]

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
IBAN_RE = re.compile(r"\b[A-Z]{2}[0-9]{2}[A-Z0-9 ]{11,36}\b", re.IGNORECASE)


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


def inspect_content(content: str, include_pii: bool, redact_preview: bool) -> ScanResponse:
    findings: List[FindingItem] = []
    lines = content.splitlines() or [content]

    for line_idx, line_text in enumerate(lines, start=1):
        for rule_id, title, severity, pattern, fix in SECRET_RULES:
            for match in pattern.finditer(line_text):
                raw_secret = match.group(1) if match.lastindex else match.group(0)
                if redact_preview:
                    masked = _mask_token(raw_secret, True)
                    preview_raw = line_text.replace(match.group(0), match.group(0).replace(raw_secret, masked, 1), 1)
                else:
                    preview_raw = line_text
                findings.append(
                    FindingItem(
                        id=rule_id,
                        title=title,
                        category="secret",
                        severity=severity,  # type: ignore[arg-type]
                        line=line_idx,
                        preview=preview_raw.strip()[:140],
                        fix=fix,
                    )
                )

        if include_pii:
            for em in EMAIL_RE.finditer(line_text):
                email_val = em.group(0)
                if redact_preview and "@" in email_val:
                    local, domain = email_val.split("@", 1)
                    preview_val = f"{local[:2]}***@{domain}"
                else:
                    preview_val = email_val
                findings.append(
                    FindingItem(
                        id="PII-001",
                        title="Email Address",
                        category="pii",
                        severity="medium",
                        line=line_idx,
                        preview=preview_val,
                        fix="Avoid sharing customer or personal email addresses in unencrypted logs or public snippets.",
                    )
                )

            for cm in CARD_RE.finditer(line_text):
                cand = cm.group(0).strip()
                if _luhn_valid(cand):
                    digits = re.sub(r"\D", "", cand)
                    preview_val = f"****-****-****-{digits[-4:]}" if redact_preview else cand
                    findings.append(
                        FindingItem(
                            id="PII-002",
                            title="Card Number (Luhn Validated)",
                            category="pii",
                            severity="critical",
                            line=line_idx,
                            preview=preview_val,
                            fix="Never transmit or store raw card numbers outside PCI-compliant payment flows.",
                        )
                    )

            for im in IBAN_RE.finditer(line_text):
                cand = im.group(0).strip()
                if _iban_valid(cand):
                    compact = re.sub(r"\s+", "", cand).upper()
                    preview_val = f"{compact[:4]}...{compact[-4:]}" if redact_preview else cand
                    findings.append(
                        FindingItem(
                            id="PII-003",
                            title="IBAN Identifier (MOD-97 Validated)",
                            category="pii",
                            severity="high",
                            line=line_idx,
                            preview=preview_val,
                            fix="Mask or omit bank account identifiers when sharing logs, tickets, or test payloads.",
                        )
                    )

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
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
            total_findings=len(findings),
            counts=counts,
            processed_chars=len(content),
            retention_policy="zero-retention-in-memory",
            engine="fastapi-in-memory",
        ),
        findings=findings,
    )


@app.get("/health")
def health_check() -> dict:
    return {
        "status": "ok",
        "service": "hushscope-api",
        "retention": "zero-retention-in-memory",
    }


@app.post("/scan", response_model=ScanResponse)
def scan_payload(payload: ScanRequest) -> ScanResponse:
    if not payload.content or not payload.content.strip():
        raise HTTPException(status_code=400, detail="Content must not be empty.")
    if len(payload.content) > MAX_CONTENT_CHARS:
        raise HTTPException(
            status_code=413,
            detail=f"Content exceeds maximum allowed length of {MAX_CONTENT_CHARS} characters.",
        )
    return inspect_content(
        content=payload.content,
        include_pii=payload.include_pii,
        redact_preview=payload.redact_preview,
    )
