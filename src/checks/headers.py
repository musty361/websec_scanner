import json
import os

DATA_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "data", "security_headers.json")
with open(DATA_PATH, "r", encoding="utf-8") as f:
    SECURITY_HEADERS = json.load(f)["recommended"]

def check_security_headers(headers: dict, https: bool):
    present = []
    missing = []
    values = {}
    # Normalize header names to case-insensitive mapping
    normalized = {k.lower(): v for k, v in headers.items()}
    lower_to_actual = {k.lower(): k for k in headers.keys()}

    for h in SECURITY_HEADERS:
        key_l = h.lower()
        if key_l in normalized:
            present.append(h)
            values[h] = normalized[key_l]
        else:
            # HSTS should only be required on HTTPS
            if h == "Strict-Transport-Security" and not https:
                values[h] = "n/a (HTTPS recommended to enable HSTS)"
            else:
                missing.append(h)

    notes = []
    if "server" in normalized:
        notes.append("Server header is exposed: consider minimizing or removing version details.")
    if "x-powered-by" in normalized:
        notes.append("X-Powered-By is exposed: consider removing to reduce fingerprinting.")

    return {
        "present": sorted(present),
        "missing": sorted(missing),
        "values": values,
        "notes": notes
    }

def check_cookies(headers: dict):
    set_cookie = headers.get("Set-Cookie") or headers.get("set-cookie")
    if not set_cookie:
        # Try multiple Set-Cookie headers (some clients combine; others split)
        cookies = [v for k, v in headers.items() if k.lower() == "set-cookie"]
        set_cookie = "\n".join(cookies)
    if not set_cookie:
        return {"cookies_found": 0, "issues": [], "details": []}

    issues = []
    details = []
    for raw in set_cookie.split("\n"):
        parts = [p.strip() for p in raw.split(";")]
        if not parts:
            continue
        name_value = parts[0]
        flags = {p.lower(): True for p in parts[1:]}
        has_secure = any(p.lower() == "secure" for p in parts[1:])
        has_httponly = any(p.lower() == "httponly" for p in parts[1:])
        samesite = next((p.split("=",1)[1] for p in parts[1:] if p.lower().startswith("samesite=")), None)
        if not has_secure:
            issues.append(f"Cookie '{name_value}' missing Secure flag (required on HTTPS).")
        if not has_httponly:
            issues.append(f"Cookie '{name_value}' missing HttpOnly flag.")
        if not samesite:
            issues.append(f"Cookie '{name_value}' missing SameSite flag.")
        details.append({"cookie": name_value, "secure": has_secure, "httponly": has_httponly, "samesite": samesite or "unset"})
    return {"cookies_found": len(details), "issues": issues, "details": details}
