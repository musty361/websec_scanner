<<<<<<< HEAD
# WebSec Scanner (Passive, Consent-Based)

A lightweight, **passive** website security scanner for defensive use. It performs non-intrusive checks (headers, TLS certificate, cookies, mixed content, robots/sitemap presence, and basic tech exposure) and produces a human-readable report (Markdown/HTML/JSON).

> **Use responsibly.** Only scan websites you own or have explicit permission to test.

## Features
- Fetches a single URL and runs passive checks (no fuzzing, no brute-force, no exploit attempts).
- Security headers & cookie flags review.
- TLS certificate basics (issuer, expiry, days left).
- Mixed-content detection on HTTPS pages.
- robots.txt and sitemap.xml presence.
- Server & framework exposure hints (from Headers / HTML).
- Reports: Markdown (`.md`), HTML (`.html`), or JSON (`.json`).

## Quick Start
```bash
python -m venv .venv && . .venv/bin/activate  # on Windows: .venv\Scripts\activate
pip install -r requirements.txt

# Run (Markdown report)
python scanner.py --url https://example.com --out report.md --format md

# Run (HTML report)
python scanner.py --url https://example.com --out report.html --format html

# Run (JSON report)
python scanner.py --url https://example.com --out report.json --format json
```
Open the report file from the output path you specified.
## 📊 Report Examples

You can view sample reports in the [`report-examples/`](report-examples) folder:

- [Example.com JSON report](report-examples/example.json)
- [Example.com Markdown report](report-examples/example.md)
- [Httpbin JSON report](report-examples/httpbin.json)


## Notes
- This tool is intentionally **limited** to safe, passive observations (OWASP-friendly hygiene checks).
- Results are best-effort; always confirm with professional testing as needed.
- If you need deeper testing, get written authorization and use a full-featured, professional platform.

## License
MIT
=======
# websec_scanner
>>>>>>> fdd4b7792213cc84cc12eec847da136355d527ba
