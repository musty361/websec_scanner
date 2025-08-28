from datetime import datetime
from html import escape

def _bool(v):
    return "Yes" if v else "No"

def to_markdown(data: dict) -> str:
    lines = []
    lines.append(f"# WebSec Scanner Report")
    lines.append("")
    lines.append(f"- **Target:** {data.get('target','')}")
    lines.append(f"- **Scanned at (UTC):** {data.get('scanned_at','')}")
    lines.append("")
    http = data.get("http", {})
    lines.append("## HTTP Result")
    lines.append(f"- OK: {_bool(http.get('ok'))}")
    lines.append(f"- Status: {http.get('status_code')} {http.get('reason', '')}")
    lines.append(f"- Final URL: {http.get('final_url','')}")
    lines.append(f"- Time: {http.get('elapsed_ms','?')} ms")
    lines.append("")
    lines.append("### Response Headers")
    if http.get("headers"):
        for k, v in http["headers"].items():
            lines.append(f"- **{k}:** {escape(str(v))}")
    else:
        lines.append("_No headers received_")
    lines.append("")

    tls = data["checks"].get("tls", {})
    if tls:
        lines.append("## TLS")
        if tls.get("ok"):
            lines.append(f"- TLS version: {tls.get('tls_version','')}")
            lines.append(f"- Issuer: {tls.get('issuer','')}")
            lines.append(f"- Subject: {tls.get('subject','')}")
            lines.append(f"- Not After: {tls.get('not_after','')}")
            lines.append(f"- Days Until Expiry: {tls.get('days_until_expiry','')}")
        else:
            lines.append(f"- _TLS check failed:_ {tls.get('reason','unknown')}")
        lines.append("")

    sh = data["checks"].get("security_headers", {})
    lines.append("## Security Headers")
    lines.append(f"- Present: {', '.join(sh.get('present', [])) or '_none_'}")
    lines.append(f"- Missing: {', '.join(sh.get('missing', [])) or '_none_'}")
    if sh.get("notes"):
        for n in sh["notes"]:
            lines.append(f"- Note: {n}")
    lines.append("")

    ck = data["checks"].get("cookies", {})
    lines.append("## Cookies")
    lines.append(f"- Cookies Found: {ck.get('cookies_found',0)}")
    if ck.get("issues"):
        lines.append("### Cookie Issues")
        for i in ck["issues"]:
            lines.append(f"- {i}")
    lines.append("")

    mc = data["checks"].get("mixed_content", {})
    lines.append("## Mixed Content")
    if mc.get("skipped"):
        lines.append(f"- _Skipped:_ {mc.get('reason','')}")
    else:
        lines.append(f"- Offenders: {mc.get('count',0)}")
        ex = mc.get("examples", [])
        if ex:
            lines.append("### Examples (up to 20)")
            for u in ex:
                lines.append(f"- {u}")
    lines.append("")

    rb = data["checks"].get("robots_txt", {})
    lines.append("## robots.txt")
    lines.append(f"- Present: {_bool(rb.get('present'))}")
    if "status_code" in rb:
        lines.append(f"- Status: {rb.get('status_code')}")
    if "disallow_count" in rb:
        lines.append(f"- Disallow entries: {rb.get('disallow_count')}")
    if "error" in rb:
        lines.append(f"- Error: {rb.get('error')}")
    lines.append("")

    sm = data["checks"].get("sitemap_xml", {})
    lines.append("## sitemap.xml")
    lines.append(f"- Present: {_bool(sm.get('present'))}")
    if "status_code" in sm:
        lines.append(f"- Status: {sm.get('status_code')}")
    if "error" in sm:
        lines.append(f"- Error: {sm.get('error')}")
    lines.append("")

    tech = data["checks"].get("technologies", {})
    lines.append("## Technology Exposure Hints")
    hints = tech.get("hints", [])
    cms = tech.get("cms_clues", [])
    if hints:
        lines.append("### Headers")
        for h in hints:
            lines.append(f"- {h}")
    if cms:
        lines.append("### HTML Clues")
        for c in cms:
            lines.append(f"- {c}")
    if not hints and not cms:
        lines.append("- No notable exposure hints.")
    lines.append("")

    lines.append("## Notes")
    for n in data.get("notes", []):
        lines.append(f"- {n}")
    lines.append("")
    return "\n".join(lines)
