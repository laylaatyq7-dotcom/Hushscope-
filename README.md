# Hushscope

Zero-retention secret and PII scanner for code snippets, files (`.json`, `.csv`, `.env`, `.txt`, `.log`), and API workflows.

- **Web & API:** [https://hushscope.com](https://hushscope.com)
- **Creator:** LAYLA ATYQ ([LinkedIn](https://www.linkedin.com/in/layla-atq-301567441) · [Peerlist](https://peerlist.io/layla_atyq))

## Key Highlights
- **In-memory processing:** Designed around zero payload retention with masked previews and allowlist support.
- **Developer workflows:** Includes `main.py`, pre-commit hook configuration (`.pre-commit-config.yaml` / `githooks`), CI workflow files (`.github/workflows`), and frontend/deployment configuration (`netlify.toml`).
- **Exports & checks:** Supports structured inspection and report workflows alongside direct API integration.

## Repository Structure
- `main.py` — Backend API entry point
- `.pre-commit-config.yaml` & `githooks/` — Pre-commit and local hook setup
- `.github/workflows/` — Automation workflows
- `netlify.toml` — Frontend deployment configuration
- `requirements.txt` — Python dependencies
