# jwttk

> *"This is my JWT toolkit. There are many like it, but this one is mine."*

`jwttk` (`jwttk.py`) is a lightweight, offline CLI static analyzer and interactive editor for JSON Web Tokens (JWT) written in Python.

Designed for API security assessments and PortSwigger Web Security Academy labs, it requires no external network access and lets you inspect headers/payloads, edit claims and header fields on the fly, sign tokens with HMAC or ephemeral RSA keys, and generate JWKS blocks for `jku` injection workflows right from your terminal.

**Status:** Working and actively evolving. Exploring how to integrate `hashcat` to crack weak HMAC secrets.

## Features

### Offline Static Security Audit
* **Header Inspection:** Flags `alg: none` or missing `alg`, embedded or remote key parameters (`jwk`, `jku`, `x5u`, `x5c`), and suspicious path traversal (`..`, `/`, `\`) or SQL injection patterns in `kid`.
* **Claims & Lifetime Checks:** Validates `exp`, `nbf`, and `iat`, warns on missing expiration or token lifetimes over 24 hours, and checks `aud` and `iss` scoping.
* **Cleartext Data & Privilege Detection:** Recursively inspects nested JSON fields in the payload to flag sensitive keys (`password`, `api_key`, `ssn`, `email`, etc.) and authorization claims (`role`, `is_admin`, `scope`).

### Interactive CLI Menu (`JWTTK Menu`, Enabled by Default on TTY)
* `1` — Edit `sub` in payload and re-encode cleanly to unpadded Base64URL.
* `2` — Edit any header field (`alg`, `kid`, `jku`, etc., with optional signature stripping when setting `alg` to `none`).
* `3` — Re-run static checks and show the updated token.
* `4` — Sign JWT with an HMAC secret key (`HS256`, `HS384`, `HS512`) using the header `alg`.
* `5` — Generate an ephemeral 2048-bit RSA keypair, embed the public JWK into `header.jwk`, sign the JWT (`RS256`, `RS384`, `RS512`), and print a ready-to-paste `JWKS` (`{"keys": [...]}`) block with aligned `kid` for `jku` labs.
* `0` — Exit and display the final JWT string ready to copy.
* **Post-Sign Edit Warning:** Alerts you if header or payload fields are modified after signing so you re-sign before sending the token.
* **Borderless Copy-Friendly Output:** Prints tokens and JWKS blocks without side borders for clean terminal selection.

### Pipeline & Script Friendly
* Supports positional token input, `--file` / `-f`, `stdin` (`-`), and `--no-menu`.
* Clean `--json` mode (prints JSON to `stdout` while routing the `rich` report to `stderr`).
* Standard exit codes (`0` = no critical findings, `1` = at least one critical finding, `2` = invalid input or usage error).

## Installation

```bash
pip install rich cryptography
```

## Usage - Static Audit & Interactive Menu

```bash
python3 jwttk.py "<JWT_TOKEN>"

───────────────────────────────── JWT Auditor — static inspection & interactive editor ─────────────────────────────────
╭─────────────────────────────────────────────────────── Token ────────────────────────────────────────────────────────╮
│ eyJraWQiOiIzMWU0YmQ1Yi05MWY0LTRlMzQtYTZjOS01YWQyYzA3YTMyODZiLCJhbGciOiJub25lIn0.eyJpc3MiOiJwb3J0c3dpZ2dlciIsImV4cCI6 │
│ MTc5NjkxNDQ4Niwic3ViIjoidGVzdC11c2VyIn0.                                                                             │
╰──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────╯
╭────────────────────────────────────────────────── Header (decoded) ──────────────────────────────────────────────────╮
│ {                                                                                                                    │
│   "kid": "31e4bd5b-91f4-4e34-a6c9-5ad2c07a3286",                                                                     │
│   "alg": "none"                                                                                                      │
│ }                                                                                                                    │
╰──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────╯
╭───────────────────────────────────────────────── Payload (decoded) ──────────────────────────────────────────────────╮
│ {                                                                                                                    │
│   "iss": "portswigger",                                                                                              │
│   "exp": 1796914486,                                                                                                 │
│   "sub": "test-user"                                                                                                 │
│ }                                                                                                                    │
╰──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────╯
Note: signature segment is empty (token ends in a trailing dot).
                                                        Findings
┏━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Severity ┃ Area    ┃ Claim           ┃ Detail                                                                        ┃
┡━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ CRITICAL │ header  │ alg             │ alg is 'none' — the 'none' algorithm disables signature verification          │
│          │         │                 │ entirely. If the server honors this, any claim can be forged with zero        │
│          │         │                 │ knowledge of a key. (Lab: JWT authentication bypass via flawed signature      │
│          │         │                 │ verification)                                                                 │
├──────────┼─────────┼─────────────────┼───────────────────────────────────────────────────────────────────────────────┤
│ WARNING  │ header  │ kid             │ kid = '31e4bd5b-91f4-4e34-a6c9-5ad2c07a3286'. Not obviously malicious, but    │
│          │         │                 │ 'kid' is attacker-controlled input on every incoming token — verify           │
│          │         │                 │ server-side that it's validated against an allow-list before being used to    │
│          │         │                 │ look up a key.                                                                │
├──────────┼─────────┼─────────────────┼───────────────────────────────────────────────────────────────────────────────┤
│ WARNING  │ payload │ iat             │ No 'iat' (issued-at) claim — can't audit token age.                           │
├──────────┼─────────┼─────────────────┼───────────────────────────────────────────────────────────────────────────────┤
│ WARNING  │ payload │ aud             │ No 'aud' (audience) claim — token isn't scoped to a specific                  │
│          │         │                 │ recipient/service.                                                            │
├──────────┼─────────┼─────────────────┼───────────────────────────────────────────────────────────────────────────────┤
│ OK       │ header  │ jwk/jku/x5u/x5c │ None of these embedded-key fields are present.                                │
├──────────┼─────────┼─────────────────┼───────────────────────────────────────────────────────────────────────────────┤
│ OK       │ payload │ exp             │ exp = 2026-12-10T14:54:46+00:00 (in the future, reasonable lifetime).         │
├──────────┼─────────┼─────────────────┼───────────────────────────────────────────────────────────────────────────────┤
│ OK       │ payload │ nbf             │ No 'nbf' claim (optional; not required).                                      │
├──────────┼─────────┼─────────────────┼───────────────────────────────────────────────────────────────────────────────┤
│ OK       │ payload │ iss             │ iss = 'portswigger'.                                                          │
├──────────┼─────────┼─────────────────┼───────────────────────────────────────────────────────────────────────────────┤
│ OK       │ payload │ PII/secrets     │ No obviously sensitive field names detected in the payload.                   │
└──────────┴─────────┴─────────────────┴───────────────────────────────────────────────────────────────────────────────┘
╭────────────────────────────────────────────────────── Summary ───────────────────────────────────────────────────────╮
│ 1 critical · 3 warning · 5 ok                                                                                        │
╰──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────╯

╭───────────────────────────────────────── JWTTK Menu ─────────────────────────────────────────╮
│ 1 - Edit sub in payload                                                                      │
│ 2 - Edit header field (alg, kid, jku, ...)                                                   │
│ 3 - Re-run check & show updated token                                                        │
│ 4 - Sign JWT with HMAC secret (HS256/HS384/HS512)                                            │
│ 5 - Inject JWK & sign with generated RSA key (RS256/RS384/RS512)                             │
│ 0 - Exit                                                                                     │
╰──────────────────────────────────────────────────────────────────────────────────────────────╯
