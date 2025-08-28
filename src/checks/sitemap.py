import requests
from urllib.parse import urlparse, urlunparse

def _origin(url: str):
    p = urlparse(url)
    return urlunparse((p.scheme, p.netloc, "", "", "", ""))

def check_sitemap_xml(url: str):
    try:
        r = requests.get(_origin(url) + "/sitemap.xml", timeout=10)
        if r.status_code == 200:
            return {"present": True, "status_code": 200}
        return {"present": False, "status_code": r.status_code}
    except requests.RequestException as e:
        return {"present": False, "error": str(e)}
