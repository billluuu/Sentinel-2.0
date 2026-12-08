import argparse
import getpass
import json
import sys
from pathlib import Path

from . import __version__, headers, jwtcheck, passwords, totp, vault


def _secret_prompt(label: str, confirm: bool = False) -> str:
    value = getpass.getpass(label)
    if confirm and value != getpass.getpass("Repeat passphrase: "):
        sys.exit("Passphrases do not match.")
    return value


def cmd_password(a):
    pw = a.value or getpass.getpass("Password to check: ")
    r = passwords.analyze(pw)
    print(f"Rating:   {r['rating']}")
    print(f"Entropy:  {r['entropy_bits']} bits")
    print(f"Cracking: about {passwords.humanize(r['crack_seconds'])} at 10 billion guesses/second")
    for issue in r["issues"]:
        print(f"  - {issue}")
    if a.breach:
        try:
            n = passwords.breach_count(pw)
            print(f"Breaches: found {n:,} times in known leaks. Do not use it." if n
                  else "Breaches: not found in the Have I Been Pwned database.")
        except OSError as e:
            print(f"Breaches: lookup failed ({e}).")
    return 1 if r["rating"] in ("very weak", "weak") else 0


def cmd_totp(a):
    if a.new:
        s = totp.new_secret()
        print(f"Secret: {s}\nURI:    {totp.uri(s, a.account)}")
    elif a.verify:
        ok = totp.verify(a.secret, a.verify)
        print("valid" if ok else "invalid")
        return 0 if ok else 1
    else:
        print(totp.code(a.secret))
    return 0


def cmd_encrypt(a):
    src = Path(a.file)
    out = Path(a.out or str(src) + ".sntl")
    out.write_bytes(vault.encrypt(src.read_bytes(), _secret_prompt("Passphrase: ", True)))
    print(f"Encrypted to {out}")


def cmd_decrypt(a):
    src = Path(a.file)
    out = Path(a.out or (str(src)[:-5] if src.suffix == ".sntl" else str(src) + ".dec"))
    try:
        out.write_bytes(vault.decrypt(src.read_bytes(), _secret_prompt("Passphrase: ")))
    except vault.DecryptionError as e:
        sys.exit(str(e))
    print(f"Decrypted to {out}")


def cmd_headers(a):
    try:
        r = headers.scan(a.url)
    except OSError as e:
        sys.exit(f"Could not reach {a.url}: {e}")
    print(f"{r['url']}  score {r['score']}/{r['total']}")
    for name, c in r["checks"].items():
        print(f"  [{'PASS' if c['present'] else 'FAIL'}] {name}")
        if not c["present"]:
            print(f"         {c['advice']}")
    return 0 if r["score"] == r["total"] else 1


def cmd_jwt(a):
    try:
        r = jwtcheck.inspect(a.token)
    except ValueError as e:
        sys.exit(str(e))
    print("Header: ", json.dumps(r["header"]))
    print("Payload:", json.dumps(r["payload"]))
    print("Findings:" if r["findings"] else "No issues found.")
    for f in r["findings"]:
        print(f"  - {f}")


def build_parser():
    p = argparse.ArgumentParser(prog="sentinel", description="Information security toolkit.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("password", help="rate a password, optionally check breaches")
    s.add_argument("value", nargs="?", help="omit to type it hidden")
    s.add_argument("--breach", action="store_true", help="check Have I Been Pwned (needs internet)")
    s.set_defaults(fn=cmd_password)

    s = sub.add_parser("totp", help="two-factor codes (RFC 6238)")
    s.add_argument("--new", action="store_true", help="create a new secret")
    s.add_argument("--secret", help="base32 secret")
    s.add_argument("--verify", metavar="CODE", help="check a code")
    s.add_argument("--account", default="user@example.com")
    s.set_defaults(fn=cmd_totp)

    for name, fn, h in (("encrypt", cmd_encrypt, "encrypt a file"), ("decrypt", cmd_decrypt, "decrypt a file")):
        s = sub.add_parser(name, help=h)
        s.add_argument("file")
        s.add_argument("-o", "--out")
        s.set_defaults(fn=fn)

    s = sub.add_parser("headers", help="scan a site's security headers")
    s.add_argument("url")
    s.set_defaults(fn=cmd_headers)

    s = sub.add_parser("jwt", help="inspect a JWT for weaknesses")
    s.add_argument("token")
    s.set_defaults(fn=cmd_jwt)
    return p


def main(argv=None):
    a = build_parser().parse_args(argv)
    if a.cmd == "totp" and not (a.new or a.secret):
        sys.exit("Provide --secret, or use --new.")
    return a.fn(a) or 0


if __name__ == "__main__":
    raise SystemExit(main())
