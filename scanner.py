#!/usr/bin/env python3
import argparse
import json
import os
#from datetime import datetime
from src.http_client import fetch_url, get_tls_info
from src.checks.headers import check_security_headers, check_cookies
from src.checks.content import check_mixed_content, sniff_technologies
from src.checks.robots import check_robots_txt
from src.checks.sitemap import check_sitemap_xml
from src.reporting.markdown_report import to_markdown
from src.reporting.html_report import to_html
from datetime import datetime, timezone




def main():
    parser = argparse.ArgumentParser(description="Passive website security scanner (consent-based).")
    parser.add_argument("--url", required=True, help="Target URL (include scheme, e.g., https://example.com)")
    parser.add_argument("--out", required=True, help="Output file path, e.g., report.md / report.html / report.json")
    parser.add_argument("--format", choices=["md", "html", "json"], default="md", help="Report format")
    args = parser.parse_args()

    url = args.url.strip()
    out_path = args.out.strip()
    out_fmt = args.format

    result = {"scanned_at": datetime.now(timezone.utc).isoformat(),
        "target": url,
        "http": {},
        "checks": {
            "security_headers": {},
            "cookies": {},
            "mixed_content": {},
            "robots_txt": {},
            "sitemap_xml": {},
            "technologies": {},
            "tls": {}
        },
        "notes": [
            "Passive checks only. Ensure you have permission to test the target."
        ]
    }

    resp = fetch_url(url)
    result["http"] = {
        "ok": resp["ok"],
        "status_code": resp["status_code"],
        "reason": resp["reason"],
        "elapsed_ms": resp["elapsed_ms"],
        "final_url": resp["final_url"],
        "headers": resp["headers"]
    }

    # TLS info if HTTPS
    if url.lower().startswith("https://"):
        result["checks"]["tls"] = get_tls_info(url)

    # Header & cookie checks
    result["checks"]["security_headers"] = check_security_headers(resp["headers"], https=url.lower().startswith("https://"))
    result["checks"]["cookies"] = check_cookies(resp["headers"])

    # --- Security Headers Details Table ---
    sh = result["checks"]["security_headers"]
    headers_table = []

    for h in sh.get("present", []):
        headers_table.append([h, "Present"])
    for h in sh.get("missing", []):
        headers_table.append([h, "Missing"])

    print("\n=== Security Headers (Detailed) ===")
    # Simple table printing without external dependency
    if headers_table:
        print(f"{'Header':<30} {'Status':<15}")
        print("-" * 50)
        for row in headers_table:
            print(f"{row[0]:<30} {row[1]:<15}")
    else:
        print("No security headers data available.")
    print()

    # robots.txt & sitemap.xml (best-effort)
    result["checks"]["robots_txt"] = check_robots_txt(url)
    result["checks"]["sitemap_xml"] = check_sitemap_xml(url)

    # --- Sitemap.xml Status Table ---
    sm = result["checks"]["sitemap_xml"]
    checks_table = []
    checks_table.append(["sitemap.xml", "Present" if sm.get("present") else "Not Found"])

    print("\n=== Sitemap.xml Status ===")
    # Simple table printing without external dependency
    if checks_table:
        print(f"{'Check':<30} {'Status':<15}")
        print("-" * 50)
        for row in checks_table:
            print(f"{row[0]:<30} {row[1]:<15}")
    else:
        print("No sitemap data available.")
    print()

    # Content-based checks (only if body present and HTML)
    if resp["content_type"].startswith("text/html") and resp["text"] is not None:
        result["checks"]["mixed_content"] = check_mixed_content(url, resp["text"])
        result["checks"]["technologies"] = sniff_technologies(resp["headers"], resp["text"])
    else:
        result["checks"]["mixed_content"] = {"skipped": True, "reason": "Non-HTML or empty response"}
        result["checks"]["technologies"] = {"notes": ["Insufficient HTML to infer technologies."]}

    # Output
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    if out_fmt == "md":
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(to_markdown(result))
    elif out_fmt == "html":
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(to_html(result))
    else:
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)

    print(f"Report written to: {out_path}")

if __name__ == "__main__":
    main()

