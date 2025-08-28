import requests
from urllib.parse import urlparse, urlunparse

def _origin(url: str):
    p = urlparse(url)
    return urlunparse((p.scheme, p.netloc, "", "", "", ""))

def check_robots_txt(url: str):
    try:
        r = requests.get(_origin(url) + "/robots.txt", timeout=10)
        if r.status_code == 200:
            lines = [ln.strip() for ln in r.text.splitlines() if ln.strip()]
            disallow = [ln for ln in lines if ln.lower().startswith("disallow:")]
            return {"present": True, "status_code": 200, "disallow_count": len(disallow)}
        return {"present": False, "status_code": r.status_code}
    except requests.RequestException as e:
        return {"present": False, "error": str(e)}
