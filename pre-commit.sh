#!/usr/bin/env bash
set -euo pipefail

HUSHSCOPE_API_URL="${HUSHSCOPE_API_URL:-https://hushscope-bm1f.onrender.com/scan}"
STAGED_DIFF=$(git diff --cached --unified=0 -- . ':!.git')

if [ -z "$STAGED_DIFF" ]; then
  exit 0
fi

PAYLOAD=$(python3 -c 'import json, sys; print(json.dumps({"content": sys.stdin.read()[:200000], "include_pii": True, "redact_preview": True}))' <<< "$STAGED_DIFF")
RESP=$(curl -sS --max-time 45 -X POST "$HUSHSCOPE_API_URL" \
  -H "Content-Type: application/json" \
  -d "$PAYLOAD" || true)

CRITICAL=$(python3 -c 'import json, sys; raw = sys.stdin.read().strip(); data = json.loads(raw) if raw else {}; print((data.get("summary") or {}).get("counts", {}).get("critical", 0))' <<< "$RESP")

if [ "${CRITICAL:-0}" -gt 0 ]; then
  echo "Hushscope pre-commit blocked commit: $CRITICAL critical secret/PII finding(s) detected in staged changes."
  echo "Remove or rotate exposed secrets, or add known dummy fixtures to your allowlist."
  exit 1
fi
