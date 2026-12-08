"""Inspect a JSON Web Token and flag common weaknesses. Does not verify signatures."""
import base64
import json
import time


def _part(segment: str) -> dict:
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def inspect(token: str, now: float = None) -> dict:
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("A JWT has three dot-separated parts.")
    try:
        header, payload = _part(parts[0]), _part(parts[1])
    except Exception:
        raise ValueError("Header or payload is not valid base64 JSON.") from None
    now = time.time() if now is None else now
    findings = []
    alg = str(header.get("alg", "")).lower()
    if alg == "none" or not parts[2]:
        findings.append("CRITICAL: unsigned token (alg none or empty signature).")
    if alg.startswith("hs"):
        findings.append("Uses a shared-secret algorithm. Make sure the secret is long and random.")
    exp = payload.get("exp")
    if exp is None:
        findings.append("No expiry (exp) claim. Tokens should expire.")
    elif exp < now:
        findings.append("Token has expired.")
    if "iat" not in payload:
        findings.append("No issued-at (iat) claim.")
    return {"header": header, "payload": payload, "findings": findings}
