# jwttk

> *"This is my JWT toolkit. There are many like it, but this one is mine."*

**jwttk** (`jwttk.py`) is a lightweight, offline CLI static analyzer and interactive editor for JSON Web Tokens (JWT) written in Python.

Designed for API security assessments and PortSwigger Web Security Academy labs, it requires **no signing secret** and **no external network access**. It inspects token headers and payloads to flag common misconfigurations, weak claims, and sensitive data exposure, while providing an interactive CLI menu to edit `sub` and `alg` on the fly.

---

## Features

* **Offline Static Security Audit:**
  * **Header Inspection:** Flags unsigned tokens (`alg: none` or missing `alg`), embedded or remote key parameters (`jwk`, `jku`, `x5u`, `x5c`), and suspicious path traversal (`..`, `/`, `\`) or SQL injection patterns in `kid`.
  * **Claims & Lifetime Checks:** Validates `exp`, `nbf`, and `iat`, warns on missing expiration or token lifetimes over 24 hours, and checks `aud` and `iss` scoping.
  * **Cleartext Data & Privilege Detection:** Recursively inspects nested JSON fields in the payload to highlight sensitive keys (`password`, `api_key`, `ssn`, `email`, etc.) and authorization claims (`role`, `is_admin`, `scope`).
* **Interactive CLI Menu (Enabled by Default on TTY):**
  * **`1`** — Edit `sub` in the payload and re-encode cleanly to unpadded Base64URL.
  * **`2`** — Edit `alg` in the header (with optional signature stripping when setting `none`).
  * **`3`** — Re-run the static audit on the modified token and inspect the updated output.
  * **`0`** — Exit and display the final JWT string ready to copy.
* **Pipeline & Script Friendly:**
  * Supports positional token input, `--file`, `stdin` (`-`), and `--no-menu`.
  * Clean `--json` mode (prints JSON to `stdout` while routing the `rich` report to `stderr`).
  * Standard exit codes (`0` = no critical findings, `1` = at least one critical finding, `2` = invalid input or usage error).

---

## Installation

```bash
git clone [https://github.com/AmIACatPurr/jwttk.git](https://github.com/AmIACatPurr/jwttk.git)
cd jwttk
pip install -r requirements.txt