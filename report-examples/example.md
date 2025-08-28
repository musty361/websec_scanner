
# Scan Report: https://example.com

## HTTPS / TLS Details
| Field | Value |
|-------|-------|
| TLS Version | TLSv1.3 |
| Issuer CN | DigiCert TLS RSA SHA256 2020 CA1 |
| Subject CN | example.com |
| Expiry | 2026-08-12T12:00:00+00:00 |
| Days Until Expiry | 710 |

## Vulnerability Hygiene Checks
| Check | Result |
|-------|-------|
| HTTP | 200 OK (ok=True) |
| Security Headers | Present: 2, Missing: 1 |
| Cookies | Found: 1, Issues: 0 |
| Mixed Content | Offenders: 0 |
| robots.txt | Present |
| sitemap.xml | Not Found |

## Security Headers (Detailed)
| Header | Status |
|--------|--------|
| Strict-Transport-Security | Present ✅ |
| X-Content-Type-Options | Present ✅ |
| Content-Security-Policy | Missing ❌ |

## Cookies (Detailed)
| Name | Secure | HttpOnly | SameSite |
|------|--------|----------|----------|
| sessionid | True | True | Lax |
