"""Password strength estimation and breach checking (k-anonymity)."""
import hashlib
import math
import re
import urllib.request

COMMON = ["password", "123456", "12345678", "qwerty", "abc123", "letmein",
          "welcome", "admin", "iloveyou", "monkey", "dragon", "football",
          "login", "princess", "111111", "000000", "passw0rd"]
GUESSES_PER_SECOND = 1e10  # fast offline attack on an unsalted hash


def analyze(password: str) -> dict:
    pool = 0
    if re.search(r"[a-z]", password): pool += 26
    if re.search(r"[A-Z]", password): pool += 26
    if re.search(r"[0-9]", password): pool += 10
    if re.search(r"[^A-Za-z0-9]", password): pool += 33
    bits = len(password) * math.log2(pool) if pool and password else 0.0
    issues = []
    if len(password) < 12:
        issues.append("Use at least 12 characters.")
    if any(c in password.lower() for c in COMMON):
        bits = min(bits, 20.0)
        issues.append("Contains a very common password.")
    if re.search(r"(.)\1{2,}", password):
        bits *= 0.8
        issues.append("Repeats the same character three or more times.")
    if re.search(r"(abc|bcd|cde|123|234|345|456|567|678|789|qwe|wer|ert)", password, re.I):
        bits *= 0.85
        issues.append("Contains a simple sequence.")
    if not (re.search(r"[a-z]", password) and re.search(r"[A-Z]", password)):
        issues.append("Mix uppercase and lowercase letters.")
    if not re.search(r"[0-9]", password):
        issues.append("Add a number.")
    if not re.search(r"[^A-Za-z0-9]", password):
        issues.append("Add a symbol.")
    seconds = (2 ** bits) / 2 / GUESSES_PER_SECOND if bits else 0
    return {"entropy_bits": round(bits, 1), "rating": _rating(bits),
            "crack_seconds": seconds, "issues": issues}


def _rating(bits: float) -> str:
    for limit, name in ((28, "very weak"), (45, "weak"), (60, "fair"), (80, "strong")):
        if bits < limit:
            return name
    return "very strong"


def sha1_parts(password: str):
    digest = hashlib.sha1(password.encode()).hexdigest().upper()
    return digest[:5], digest[5:]


def count_in_range(range_text: str, suffix: str) -> int:
    """Parse a Have I Been Pwned range response and return the match count."""
    for line in range_text.splitlines():
        found, _, count = line.partition(":")
        if found.strip().upper() == suffix:
            return int(count.strip())
    return 0


def breach_count(password: str, timeout: float = 10.0) -> int:
    """How many times a password appears in known breaches.

    Only the first 5 characters of the SHA-1 hash leave this machine, so the
    password itself is never revealed (k-anonymity model).
    """
    prefix, suffix = sha1_parts(password)
    req = urllib.request.Request(
        f"https://api.pwnedpasswords.com/range/{prefix}",
        headers={"User-Agent": "sentinel-sec", "Add-Padding": "true"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return count_in_range(resp.read().decode(), suffix)


def humanize(seconds: float) -> str:
    if seconds < 1:
        return "instantly"
    for name, size in (("year", 31557600), ("day", 86400), ("hour", 3600),
                       ("minute", 60), ("second", 1)):
        if seconds >= size:
            n = int(seconds // size)
            return f"{n:,} {name}{'s' if n != 1 else ''}"
    return "instantly"
