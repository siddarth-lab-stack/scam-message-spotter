# Scam Message Spotter

A small, self-hostable web tool and Python API that labels a pasted SMS, WhatsApp, email, or social media message as **Safe**, **Suspicious**, **Scam**, or **Inconclusive**, and explains why in plain language.

## Features
- **Rule-based detection engine** (`config/rules.yaml`): 14 Indian-context scam signals (`R-01`–`R-14`) + TRAI/mobile sender check (`S-01`), with negation handling (e.g. *"Do not share your OTP"* does not fire) and single-count per signal.
- **Text-only URL analyzer** (`config/domains.yaml`): Checks `U-01`–`U-10` using a bundled Public Suffix List (`publicsuffix2`) with `.bank.in` support. Never opens, fetches, previews, or DNS-resolves links.
- **Calibrated ML classifier** (`ml/`): Word 1–2 gram + char 3–5 gram TF-IDF with calibrated Logistic Regression, verified by SHA-256 before loading. Falls back cleanly to rules + URLs if missing.
- **Mobile-first accessible UI** (`web/`): Works at `360px` and `1280px`, light/dark themes, bidirectional numbered highlights, `textContent`-only rendering (no `innerHTML` on user text), and emergency help (`1930`, `cybercrime.gov.in`, Chakshu).
- **Privacy by default**: Message text is never logged or stored. Optional LLM advisory layer (`ENABLE_LLM_LAYER=true`) is off by default and only receives redacted text.

## Quick Start (Clean Machine)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Optional: generate synthetic Indian seed & train model (uses ml/data/SMSSpamCollection if present)
PYTHONPATH=. python3 ml/data/generate_synthetic_india.py
PYTHONPATH=. python3 ml/train.py
PYTHONPATH=. python3 ml/evaluate.py

# Run tests
python3 -m pytest -v

# Start server
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Open `http://localhost:8000` in your browser.

## API Endpoints
- `GET /api/health` — Returns service status, rules version, and loaded model version.
- `POST /api/analyze` — Analyzes `{ "text": "...", "channel": "sms|whatsapp|email|social", "sender": "...", "subject": "..." }`. Returns `422` for empty/oversized input (`> 10,000` chars) and `429` when rate-limited.

## Configuration & Environment Variables
- `RULES_PATH` (default: `config/rules.yaml`)
- `DOMAINS_PATH` (default: `config/domains.yaml`)
- `RATE_LIMIT_PER_MINUTE` (default: `60`)
- `ENABLE_LLM_LAYER` (default: `false`)

## Deployment (Docker)
```bash
docker build -t scam-message-spotter .
docker run -p 8000:8000 scam-message-spotter
```
In production, place behind a TLS/HTTPS reverse proxy (e.g., Caddy or Nginx) and ensure request bodies are not logged by the proxy.
