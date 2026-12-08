# Sentinel

[![CI](../../actions/workflows/ci.yml/badge.svg)](../../actions/workflows/ci.yml)

A command-line information security toolkit written in Python. It audits passwords, generates two-factor codes, encrypts files, inspects JWTs and scans websites for missing security headers.

## Features

| Command | What it does | Security concept |
|---|---|---|
| `sentinel password` | Rates a password and optionally checks it against known breaches | Entropy, k-anonymity (only 5 characters of a SHA-1 hash are sent) |
| `sentinel totp` | Creates secrets and generates or verifies 6-digit codes | RFC 6238 time-based one-time passwords, HMAC-SHA1 |
| `sentinel encrypt` / `decrypt` | Encrypts any file with a passphrase | AES-256-GCM, scrypt key derivation, tamper detection |
| `sentinel jwt` | Decodes a JWT and flags weaknesses | `alg: none`, missing expiry, shared-secret algorithms |
| `sentinel headers` | Scans a URL for security headers | HSTS, CSP, clickjacking, MIME sniffing, referrer policy |

## Install

Requires Python 3.9 or newer.

```bash
git clone https://github.com/<your-username>/sentinel.git
cd sentinel
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

## Usage

```bash
sentinel password                       # prompts with hidden input
sentinel password "MyP@ss123" --breach  # also checks Have I Been Pwned

sentinel totp --new                     # prints a secret and an otpauth:// URI
sentinel totp --secret JBSWY3DPEHPK3PXP
sentinel totp --secret JBSWY3DPEHPK3PXP --verify 123456

sentinel encrypt notes.txt              # creates notes.txt.sntl
sentinel decrypt notes.txt.sntl         # restores notes.txt

sentinel jwt eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.
sentinel headers example.com
```

You can also run it as `python -m sentinel ...`. The commands exit with a non-zero code on a weak password, a failed header scan or an invalid code, so they work in scripts and CI pipelines.

## Run the tests

```bash
pytest -q
```

The tests include the official RFC 6238 test vector for TOTP and tamper tests for the encryption. GitHub Actions runs them on Python 3.9, 3.11 and 3.12 for every push (see `.github/workflows/ci.yml`).

## Project layout

```
sentinel/
  cli.py        command-line interface
  passwords.py  strength estimation and breach lookup
  totp.py       RFC 6238 one-time passwords
  vault.py      AES-256-GCM file encryption
  jwtcheck.py   JWT inspection
  headers.py    security header scanner
tests/          pytest suite
.github/        CI workflow
```

## Design notes

- **Encryption:** each file gets a fresh random salt and nonce. The key comes from scrypt (N=2^15, r=8, p=1). GCM authenticates the data, so a wrong passphrase or any modification is detected rather than producing garbage.
- **Breach check:** the password never leaves your machine. Only the first 5 hex characters of its SHA-1 hash are sent, and the match is done locally.
- **Limits:** the strength score is an estimate, not a guarantee. JWT inspection does not verify signatures. Only scan sites you own or have permission to test.

## License

MIT. Replace "Your Name" in `LICENSE` with your own name.
