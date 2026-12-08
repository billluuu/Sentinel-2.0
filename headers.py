"""HTTP security header scanner."""
import urllib.request

CHECKS = {
    "strict-transport-security": "Forces HTTPS. Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
    "content-security-policy": "Limits where scripts and content can load from, which reduces XSS risk.",
    "x-content-type-options": "Stops MIME sniffing. Add: X-Content-Type-Options: nosniff",
    "referrer-policy": "Controls referrer leakage. Add: Referrer-Policy: strict-origin-when-cross-origin",
    "permissions-policy": "Restricts browser features such as camera and location.",
}


def evaluate(headers: dict) -> dict:
    h = {k.lower(): v for k, v in headers.items()}
    results = {name: {"present": name in h, "advice": advice}
               for name, advice in CHECKS.items()}
    csp = h.get("content-security-policy", "").lower()
    framed = "x-frame-options" in h or "frame-ancestors" in csp
    results["clickjacking protection"] = {
        "present": framed,
        "advice": "Add X-Frame-Options: DENY or a CSP frame-ancestors rule."}
    passed = sum(r["present"] for r in results.values())
    return {"checks": results, "score": passed, "total": len(results)}


def scan(url: str, timeout: float = 10.0) -> dict:
    if "://" not in url:
        url = "https://" + url
    req = urllib.request.Request(url, headers={"User-Agent": "sentinel-sec"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        report = evaluate(dict(resp.headers))
    report["url"] = url
    return report
