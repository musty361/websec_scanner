from bs4 import BeautifulSoup
from urllib.parse import urlparse
import re

def check_mixed_content(base_url: str, html: str):
    """Find http:// resources on an https:// page (mixed content)."""
    if not base_url.lower().startswith("https://"):
        return {"skipped": True, "reason": "Target is not HTTPS; mixed content check not applicable."}
    soup = BeautifulSoup(html, "html.parser")
    offenders = set()
    attrs = ["src", "href", "data", "action"]
    for tag in soup.find_all(True):
        for a in attrs:
            v = tag.get(a)
            if isinstance(v, str) and v.strip().lower().startswith("http://"):
                offenders.add(v.strip())
    return {"count": len(offenders), "examples": sorted(list(offenders))[:20]}

def sniff_technologies(headers: dict, html: str):
    """Very light-touch hints to help reduce unnecessary exposure. No enumeration or exploitation."""
    hints = []
    normalized = {k.lower(): v for k, v in headers.items()}

    server = normalized.get("server")
    xpb = normalized.get("x-powered-by")

    if server:
        hints.append(f"Server header present: '{server}'. Consider removing version details.")
    if xpb:
        hints.append(f"X-Powered-By present: '{xpb}'. Consider removing to reduce fingerprinting.")

    # Simple CMS clues (best-effort, non-invasive)
    clues = []
    if re.search(r'/wp-content/|/wp-includes/', html, re.IGNORECASE):
        clues.append("Possible WordPress (wp-content/wp-includes seen).")
    if re.search(r'/sites/all/modules/|drupal\.settings', html, re.IGNORECASE):
        clues.append("Possible Drupal indicators present.")
    if re.search(r'/static/admin/|django\.js', html, re.IGNORECASE):
        clues.append("Possible Django indicators present.")
    if re.search(r'content="Joomla!|/media/system/js/', html, re.IGNORECASE):
        clues.append("Possible Joomla indicators present.")

    return {"hints": hints, "cms_clues": clues}
