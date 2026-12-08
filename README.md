# Phishing Email Analyzer v1

**Paste a suspicious email, get a risk score — before you click anything.**

A defensive Python tool that analyses an email you received for phishing
signs: sender spoofing, Reply-To mismatch, SPF / DKIM / DMARC, suspicious
links, dangerous attachments, urgency language and header anomalies.
Risk score 0–100, with explanations in English and French.

> ⚠️ **Legal warning — read this first.**
> Only analyse emails **you received** in your own mailbox. This tool only
> reads the message — it never sends mail, never follows links and never
> opens attachments. Never click a link or open an attachment in a suspicious
> email: verify through the official website or phone number instead.
> This tool contains no exploit code and no attack features.

## What it checks (risk points sum to 100)

| Check | Points | What it looks for |
|---|---|---|
| Sender spoofing | 20 | Display name mentions a brand (PayPal, Google…) but the sender domain is different |
| Reply-To mismatch | 15 | Reply-To domain differs from the sender domain |
| SPF / DKIM / DMARC | 15 | Failing Authentication-Results header, or missing SPF/DMARC DNS records |
| Suspicious links | 20 | URL shorteners, raw IP addresses, plain http, punycode, lookalike brand domains |
| Dangerous attachment | 15 | Executables, macros, scripts, archives, double extensions |
| Urgency language | 10 | Pressure phrases in English and French ("urgent", "your account will be closed"…) |
| Header anomalies | 5 | Missing Message-ID, Date or Received headers |

## Verdicts

| Risk score | Verdict |
|---|---|
| 0–19 | LOW — no strong phishing signs |
| 20–49 | MEDIUM — suspicious, verify before acting |
| 50–74 | HIGH — very suspicious |
| 75–100 | CRITICAL — almost certainly phishing |

## Run it

```bash
cd phishing-email-analyzer
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
# Open http://127.0.0.1:3131
```

1. Paste the full email (headers + body) or upload its `.eml` file.
2. Click **Analyse**.
3. Read the risk score and the advice for each triggered check.
   Download the Markdown report if you need to keep it.

Tick "Check SPF / DMARC by DNS" only if you are online — offline it is
skipped gracefully and never counted against the score.

## CLI

```bash
python phishing_analyzer.py analyze samples/phishing.eml --no-dns
python phishing_analyzer.py analyze message.eml --report report.md
python phishing_analyzer.py demo        # analyse both sample emails
```

## Demo data

`samples/` contains two emails you can analyse right away:

- `phishing.eml` — fake "PayPal" account-suspension mail: spoofed display
  name, Reply-To mismatch, failing SPF/DKIM/DMARC, lookalike + shortened
  links, a `.zip` attachment, urgency language. Expect **CRITICAL**.
- `legit.eml` — normal maintenance report from Atlas IT Services, Agadir.
  Expect **LOW**.

## Files

| File | What it does |
|---|---|
| `app.py` | Flask web UI (paste / upload .eml, history, reports) |
| `phishing_analyzer.py` | Command-line interface |
| `analyzer.py` | Email parser + 7 phishing checks + 0–100 risk score |
| `db.py` | SQLite analysis history (`phishing.db`) |
| `samples/` | One phishing + one legit demo email |
| `templates/`, `static/` | Web UI |
| `tests/test_analyzer.py` | Unit tests (pytest) |

## Test it

```bash
pip install pytest
pytest -q
python phishing_analyzer.py demo
```

## License

MIT — Mohamed Kadim, 2026. Defensive use only.

---

![Signature — KADIM Mohamed](static/signature.svg)

**BY: KADIM Mohamed**
