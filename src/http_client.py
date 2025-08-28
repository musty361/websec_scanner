import requests
import time
import ssl, socket
from urllib.parse import urlparse

def fetch_url(url: str):
    s = requests.Session()
    s.headers.update({"User-Agent": "WebSecScanner/1.0 (+passive-checks)"})
    start = time.time()
    try:
        r = s.get(url, timeout=15, allow_redirects=True)
        elapsed_ms = int((time.time() - start) * 1000)
        content_type = r.headers.get("Content-Type", "").lower()
        text = None
        if "text/html" in content_type:
            try:
                r.encoding = r.encoding or "utf-8"
                text = r.text
            except Exception:
                text = None
        return {
            "ok": True,
            "status_code": r.status_code,
            "reason": r.reason,
            "elapsed_ms": elapsed_ms,
            "final_url": str(r.url),
            "headers": dict(r.headers),
            "content_type": content_type,
            "text": text
        }
    except requests.RequestException as e:
        elapsed_ms = int((time.time() - start) * 1000)
        return {
            "ok": False,
            "status_code": None,
            "reason": str(e),
            "elapsed_ms": elapsed_ms,
            "final_url": url,
            "headers": {},
            "content_type": "",
            "text": None
        }

def get_tls_info(url: str):
    """Fetch minimal TLS info (issuer, subject, notAfter, days to expiry, TLS version)."""
    try:
        parsed = urlparse(url)
        host = parsed.hostname
        port = parsed.port or 443
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                tls_version = ssock.version()
        not_after = cert.get('notAfter')
        issuer = dict(x[0] for x in cert.get('issuer', []))
        subject = dict(x[0] for x in cert.get('subject', []))

        # Parse expiry
        from datetime import datetime
        # Example format: 'Aug 12 12:00:00 2026 GMT'
        expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
        days_left = (expiry - datetime.utcnow()).days
        return {
            "ok": True,
            "tls_version": tls_version,
            "issuer": issuer,
            "subject": subject,
            "not_after": not_after,
            "days_until_expiry": days_left
        }
    except Exception as e:
        return {"ok": False, "reason": str(e)}
