#!/usr/bin/env python3
"""
jwttk — JWT Toolkit & Interactive Editor
========================================

"This is my JWT toolkit. There are many like it, but this one is mine."

Offline CLI static analyzer and interactive header/payload editor for JSON
Web Tokens. Decodes header and payload, flags common misconfigurations seen in
real-world APIs and in the PortSwigger Web Security Academy "JWT attacks" labs,
and supports interactive claim editing, HMAC signing (HS256/HS384/HS512), and
JWK header injection with ephemeral RSA key signing (RS256/RS384/RS512).

Usage:
    python3 jwttk.py "<token>"
    python3 jwttk.py --file token.txt
    python3 jwttk.py "<token>" --no-menu
    echo "<token>" | python3 jwttk.py -

Exit codes:
    0 = no critical findings
    1 = at least one critical (red) finding
    2 = malformed input / usage error
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table
from rich.text import Text

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False

# Primary console outputs to stdout; secondary console outputs to stderr
# so --json mode can keep stdout strictly reserved for parseable JSON.
console = Console()
console_err = Console(stderr=True)

# --------------------------------------------------------------------------
# Severity levels & visual styling constants
# --------------------------------------------------------------------------

OK = "ok"          # Green  - secure configuration or valid claim
WARN = "warn"      # Yellow - potential weakness or missing hardening claim
CRIT = "crit"      # Red    - high-impact misconfiguration or vulnerability

SEVERITY_STYLE = {
    OK: "bold green",
    WARN: "bold yellow",
    CRIT: "bold red",
}

SEVERITY_LABEL = {
    OK: "OK",
    WARN: "WARNING",
    CRIT: "CRITICAL",
}

HMAC_ALGS = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}

RSA_ALGS = {
    "RS256": hashes.SHA256 if HAS_CRYPTOGRAPHY else None,
    "RS384": hashes.SHA384 if HAS_CRYPTOGRAPHY else None,
    "RS512": hashes.SHA512 if HAS_CRYPTOGRAPHY else None,
}


# --------------------------------------------------------------------------
# Core data models
# --------------------------------------------------------------------------

@dataclass
class Finding:
    """Represents a single security observation from token inspection."""
    severity: str   # One of OK, WARN, CRIT
    area: str       # Token section inspected ("header" or "payload")
    claim: str      # Specific field or claim name (e.g., "alg", "exp", "kid")
    message: str    # Detailed explanation and security context


@dataclass
class InspectionResult:
    """Holds decoded token segments and accumulates inspection findings."""
    header: dict[str, Any]
    payload: dict[str, Any]
    signature_b64: str
    findings: list[Finding] = field(default_factory=list)

    def add(self, severity: str, area: str, claim: str, message: str) -> None:
        """Helper method to append a new Finding instance."""
        self.findings.append(Finding(severity, area, claim, message))

    @property
    def worst_severity(self) -> str:
        """Returns the highest severity level among all recorded findings."""
        if any(f.severity == CRIT for f in self.findings):
            return CRIT
        if any(f.severity == WARN for f in self.findings):
            return WARN
        return OK


# --------------------------------------------------------------------------
# Base64URL encoding/decoding & JWT structure/signing helpers
# --------------------------------------------------------------------------

def b64url_decode(segment: str) -> bytes:
    """Decode a Base64URL segment by restoring omitted '=' padding characters."""
    padding_str = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding_str)


def b64url_encode_bytes(raw: bytes) -> str:
    """Encode raw bytes as unpadded Base64URL."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_encode(data: dict[str, Any]) -> str:
    """Serialize a dictionary to compact JSON and encode as unpadded Base64URL."""
    raw = json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return b64url_encode_bytes(raw)


def int_to_b64url(val: int) -> str:
    """Convert a positive integer (e.g. RSA modulus/exponent) to unpadded Base64URL."""
    byte_len = (val.bit_length() + 7) // 8
    return b64url_encode_bytes(val.to_bytes(byte_len, "big"))


def build_jwt(header: dict[str, Any], payload: dict[str, Any], signature_b64: str) -> str:
    """Reassemble a complete JWT string from header, payload, and signature."""
    return f"{b64url_encode(header)}.{b64url_encode(payload)}.{signature_b64}"


def sign_jwt_hmac(header: dict[str, Any], payload: dict[str, Any], secret: str) -> str:
    """Sign header and payload using HMAC-SHA and return unpadded Base64URL signature."""
    alg = str(header.get("alg", "")).upper()
    digest_fn = HMAC_ALGS.get(alg)
    if digest_fn is None:
        raise ValueError(f"Unsupported HMAC algorithm {alg!r}. Supported: {', '.join(HMAC_ALGS)}.")

    signing_input = f"{b64url_encode(header)}.{b64url_encode(payload)}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, digest_fn).digest()
    return b64url_encode_bytes(sig)


def inject_jwk_and_sign_rsa(
    header: dict[str, Any],
    payload: dict[str, Any],
) -> tuple[str, dict[str, Any], dict[str, Any]]:
    """
    Generate an ephemeral 2048-bit RSA keypair, embed its public JWK into
    header['jwk'], sign the JWT using RS256/RS384/RS512, and return
    (signature_b64, public_jwk, jwks_dict).
    """
    if not HAS_CRYPTOGRAPHY:
        raise RuntimeError(
            "The 'cryptography' package is required for RSA JWK injection. "
            "Install it with: pip install cryptography"
        )

    alg = str(header.get("alg", "")).upper()
    if alg not in RSA_ALGS:
        alg = "RS256"
        header["alg"] = alg

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_numbers = private_key.public_key().public_numbers()

    jwk: dict[str, Any] = {
        "kty": "RSA",
        "use": "sig",
        "alg": alg,
        "e": int_to_b64url(public_numbers.e),
        "n": int_to_b64url(public_numbers.n),
    }
    if "kid" in header and header["kid"] is not None:
        jwk["kid"] = str(header["kid"])

    header["jwk"] = dict(jwk)
    jwks: dict[str, Any] = {"keys": [dict(jwk)]}

    signing_input = f"{b64url_encode(header)}.{b64url_encode(payload)}".encode("ascii")
    hash_cls = RSA_ALGS[alg]
    sig = private_key.sign(signing_input, padding.PKCS1v15(), hash_cls())
    return b64url_encode_bytes(sig), jwk, jwks


def split_jwt(token: str) -> tuple[str, str, str]:
    """Strip optional 'Bearer ' prefix and split JWT into its 3 dot-separated parts."""
    token = token.strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()

    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError(
            f"Expected a JWT with 3 dot-separated parts (header.payload.signature), "
            f"got {len(parts)} part(s)."
        )
    return parts[0], parts[1], parts[2]


def decode_json_segment(segment: str, name: str) -> dict[str, Any]:
    """Decode a Base64URL segment and parse it into a JSON dictionary."""
    try:
        raw = b64url_decode(segment)
    except Exception as e:
        raise ValueError(f"Could not base64url-decode the {name}: {e}")
    try:
        data = json.loads(raw)
    except Exception as e:
        raise ValueError(f"The {name} did not decode to valid JSON: {e}")
    if not isinstance(data, dict):
        raise ValueError(f"The {name} JSON is not an object ({type(data).__name__}).")
    return data


def print_copyable_token(label: str, token: str, style: str = "bold green", out: Console = console) -> None:
    """Print a JWT or raw text without side borders so terminal mouse selection copies cleanly."""
    out.print(f"\n[{style}]── {label} ──[/{style}]")
    out.print(token, soft_wrap=True)


# --------------------------------------------------------------------------
# Static Header Security Checks
# --------------------------------------------------------------------------

DANGEROUS_HEADER_KEYS = ("jwk", "jku", "x5u", "x5c")


def check_header(result: InspectionResult) -> None:
    """Inspect JWT header fields for algorithm weaknesses and injection vectors."""
    header = result.header
    alg = header.get("alg")

    # 1. Check for 'alg: none' or missing algorithm
    if isinstance(alg, str) and alg.strip().lower() == "none":
        result.add(
            CRIT, "header", "alg",
            f"alg is '{alg}' — the 'none' algorithm disables signature "
            f"verification entirely. If the server honors this, any claim "
            f"can be forged with zero knowledge of a key. "
            f"(Lab: JWT authentication bypass via flawed signature verification)",
        )
    elif alg is None:
        result.add(CRIT, "header", "alg", "No 'alg' field present in the header at all.")
    else:
        result.add(OK, "header", "alg", f"alg = '{alg}' (not 'none').")

    # 2. Check for inline or remote key-loading parameters (jwk, jku, x5u, x5c)
    present_dangerous = [k for k in DANGEROUS_HEADER_KEYS if k in header]
    if "jwk" in header:
        result.add(
            CRIT, "header", "jwk",
            "Header embeds a JSON Web Key directly ('jwk'). If the server "
            "trusts this key to verify the signature instead of using its "
            "own known key, an attacker can embed their own keypair and "
            "self-sign any token. (Lab: JWT authentication bypass via jwk "
            "header injection)",
        )
    if "jku" in header:
        result.add(
            CRIT, "header", "jku",
            f"Header points to an external JWK Set URL: {header.get('jku')!r}. "
            f"If the server fetches and trusts whatever key is hosted there, "
            f"an attacker who controls that URL controls the verification "
            f"key. (Lab: JWT authentication bypass via jku header injection)",
        )
    if "x5u" in header or "x5c" in header:
        result.add(
            WARN, "header", "x5u/x5c",
            "Header references an X.509 certificate / URL for key material. "
            "Same trust-boundary risk class as jwk/jku if not pinned "
            "server-side.",
        )
    if not present_dangerous:
        result.add(OK, "header", "jwk/jku/x5u/x5c", "None of these embedded-key fields are present.")

    # 3. Inspect 'kid' (Key ID) for Path Traversal or SQL Injection patterns
    kid = header.get("kid")
    if kid is not None:
        suspicious = any(s in str(kid) for s in ("..", "/", "\\"))
        looks_sql = any(ch in str(kid) for ch in ("'", '"', ";", "--"))
        if suspicious:
            result.add(
                CRIT, "header", "kid",
                f"kid = {kid!r} looks like a filesystem path (contains '..' or "
                f"a slash). If the server uses 'kid' to build a file path for "
                f"key lookup without sanitizing it, this is a path traversal "
                f"primitive — e.g. pointing at a predictable file like "
                f"/dev/null to use as an HMAC key. (Lab: JWT authentication "
                f"bypass via kid header path traversal)",
            )
        elif looks_sql:
            result.add(
                CRIT, "header", "kid",
                f"kid = {kid!r} contains characters common in SQL injection "
                f"payloads. If 'kid' is used in a query to fetch the signing "
                f"key, this needs parameterized queries, not string "
                f"concatenation.",
            )
        else:
            result.add(
                WARN, "header", "kid",
                f"kid = {kid!r}. Not obviously malicious, but 'kid' is "
                f"attacker-controlled input on every incoming token — verify "
                f"server-side that it's validated against an allow-list "
                f"before being used to look up a key.",
            )
    else:
        result.add(OK, "header", "kid", "No 'kid' field present.")

    # 4. Sanity check on 'typ' header
    typ = header.get("typ")
    if typ and typ.upper() != "JWT":
        result.add(WARN, "header", "typ", f"typ = {typ!r} (unusual; expected 'JWT').")


# --------------------------------------------------------------------------
# Static Payload Security & Privacy Checks
# --------------------------------------------------------------------------

MAX_REASONABLE_LIFETIME_SECONDS = 24 * 60 * 60

SENSITIVE_KEY_HINTS = (
    "password", "pwd", "secret", "ssn", "social_security", "credit_card",
    "card_number", "cvv", "api_key", "apikey", "private_key", "token",
    "email", "phone", "address", "dob", "date_of_birth",
)

ROLE_KEY_HINTS = ("role", "roles", "is_admin", "isadmin", "admin", "permissions", "scope")


def fmt_ts(ts: Any) -> str:
    """Convert a Unix epoch timestamp into a human-readable UTC ISO-8601 string."""
    try:
        return datetime.fromtimestamp(int(ts), tz=timezone.utc).isoformat()
    except Exception:
        return f"<unparseable: {ts!r}>"


def check_payload(result: InspectionResult) -> None:
    """Inspect JWT payload claims for expiration, scoping, PII, and privilege flags."""
    payload = result.payload
    now = int(time.time())

    # 1. Check expiration ('exp') and overall token lifetime ('exp' - 'iat')
    exp = payload.get("exp")
    if exp is None:
        result.add(
            WARN, "payload", "exp",
            "No 'exp' (expiration) claim. Tokens without an expiry are "
            "valid forever once issued — if one leaks, it never stops "
            "working.",
        )
    else:
        try:
            exp_i = int(exp)
            delta = exp_i - now
            if delta < 0:
                result.add(OK, "payload", "exp", f"Token is expired (exp = {fmt_ts(exp)}).")
            else:
                lifetime_from_iat = None
                iat = payload.get("iat")
                if iat is not None:
                    try:
                        lifetime_from_iat = exp_i - int(iat)
                    except Exception:
                        pass
                if lifetime_from_iat is not None and lifetime_from_iat > MAX_REASONABLE_LIFETIME_SECONDS:
                    hours = lifetime_from_iat / 3600
                    result.add(
                        WARN, "payload", "exp",
                        f"Token lifetime (iat→exp) is {hours:.1f}h, over the "
                        f"24h rule-of-thumb. Long-lived tokens widen the "
                        f"window an attacker can use a stolen one.",
                    )
                else:
                    result.add(OK, "payload", "exp", f"exp = {fmt_ts(exp)} (in the future, reasonable lifetime).")
        except Exception:
            result.add(WARN, "payload", "exp", f"exp claim is present but not a valid timestamp: {exp!r}.")

    # 2. Check not-before ('nbf') timestamp
    nbf = payload.get("nbf")
    if nbf is not None:
        try:
            nbf_i = int(nbf)
            if nbf_i > now:
                result.add(WARN, "payload", "nbf", f"Token is not valid yet (nbf = {fmt_ts(nbf)}).")
            else:
                result.add(OK, "payload", "nbf", f"nbf = {fmt_ts(nbf)} (already valid).")
        except Exception:
            result.add(WARN, "payload", "nbf", f"nbf claim present but not a valid timestamp: {nbf!r}.")
    else:
        result.add(OK, "payload", "nbf", "No 'nbf' claim (optional; not required).")

    # 3. Check issued-at ('iat') timestamp
    iat = payload.get("iat")
    if iat is not None:
        try:
            iat_i = int(iat)
            if iat_i > now + 60:
                result.add(WARN, "payload", "iat", f"iat = {fmt_ts(iat)} is in the future.")
            else:
                result.add(OK, "payload", "iat", f"iat = {fmt_ts(iat)}.")
        except Exception:
            result.add(WARN, "payload", "iat", f"iat claim present but not a valid timestamp: {iat!r}.")
    else:
        result.add(WARN, "payload", "iat", "No 'iat' (issued-at) claim — can't check token age.")

    # 4. Check audience ('aud') and issuer ('iss') scoping claims
    if "aud" not in payload:
        result.add(WARN, "payload", "aud", "No 'aud' (audience) claim — token isn't scoped to a specific recipient/service.")
    else:
        result.add(OK, "payload", "aud", f"aud = {payload['aud']!r}.")

    if "iss" not in payload:
        result.add(WARN, "payload", "iss", "No 'iss' (issuer) claim.")
    else:
        result.add(OK, "payload", "iss", f"iss = {payload['iss']!r}.")

    # 5. Recursively traverse nested dicts/lists to find cleartext PII and role claims
    found_sensitive: list[str] = []
    found_roles: list[str] = []

    def walk(obj: Any, path: str) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                key_lower = str(k).lower()
                full_path = f"{path}.{k}" if path else str(k)
                if any(h in key_lower for h in SENSITIVE_KEY_HINTS):
                    found_sensitive.append(f"{full_path} = {v!r}")
                if any(h in key_lower for h in ROLE_KEY_HINTS):
                    found_roles.append(f"{full_path} = {v!r}")
                walk(v, full_path)
        elif isinstance(obj, list):
            for i, item in enumerate(obj):
                walk(item, f"{path}[{i}]")

    walk(payload, "")

    if found_sensitive:
        result.add(
            CRIT, "payload", "PII/secrets",
            "Potentially sensitive data exposed in clear text in the payload "
            "(remember: JWT payloads are base64-encoded, NOT encrypted — "
            "anyone holding the token can read this): " + "; ".join(found_sensitive),
        )
    else:
        result.add(OK, "payload", "PII/secrets", "No obviously sensitive field names detected in the payload.")

    if found_roles:
        result.add(
            WARN, "payload", "roles/privileges",
            "Authorization-relevant claims found in the payload: " + "; ".join(found_roles) +
            ". Verify the server re-validates these server-side on every request rather than "
            "trusting them at face value (classic privilege-escalation-via-claim-tampering surface "
            "if signature verification is ever flawed).",
        )


# --------------------------------------------------------------------------
# Terminal UI Rendering (Rich)
# --------------------------------------------------------------------------

def render(result: InspectionResult, raw_token: str, out: Console = console) -> None:
    """Render decoded JWT panels, sorted findings table, and severity summary."""
    out.rule("[bold]jwttk[/bold] — static inspection & interactive editor")

    print_copyable_token("Token", raw_token, style="dim", out=out)
    out.print()

    header_json = json.dumps(result.header, indent=2, ensure_ascii=False)
    payload_json = json.dumps(result.payload, indent=2, ensure_ascii=False)
    out.print(Panel(header_json, title="Header (decoded)", border_style="blue"))
    out.print(Panel(payload_json, title="Payload (decoded)", border_style="magenta"))

    if not result.signature_b64:
        out.print("[bold red]Note:[/bold red] signature segment is empty (token ends in a trailing dot).")

    table = Table(title="Findings", show_lines=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Area")
    table.add_column("Claim")
    table.add_column("Detail")

    order = {CRIT: 0, WARN: 1, OK: 2}
    for f in sorted(result.findings, key=lambda f: order[f.severity]):
        style = SEVERITY_STYLE[f.severity]
        table.add_row(
            Text(SEVERITY_LABEL[f.severity], style=style),
            f.area,
            f.claim,
            f.message,
        )
    out.print(table)

    crit_count = sum(1 for f in result.findings if f.severity == CRIT)
    warn_count = sum(1 for f in result.findings if f.severity == WARN)
    ok_count = sum(1 for f in result.findings if f.severity == OK)

    summary_style = SEVERITY_STYLE[result.worst_severity]
    out.print(
        Panel(
            Text(
                f"{crit_count} critical · {warn_count} warning · {ok_count} ok",
                style=summary_style,
            ),
            title="Summary",
            border_style=summary_style,
        )
    )


# --------------------------------------------------------------------------
# Interactive Editing Menu
# --------------------------------------------------------------------------

def interactive_menu(result: InspectionResult, current_token: str) -> tuple[InspectionResult, str]:
    """Provide an interactive CLI loop to edit claims, sign with HMAC/RSA, and re-encode the JWT."""
    modified_after_sign = False
    has_signed = False

    while True:
        console.print()
        console.print(
            Panel(
                "[bold cyan]1[/bold cyan] - Edit [bold]sub[/bold] in payload\n"
                "[bold cyan]2[/bold cyan] - Edit header field ([bold]alg[/bold], [bold]kid[/bold], [bold]jku[/bold], ...)\n"
                "[bold cyan]3[/bold cyan] - Re-run check & show updated token\n"
                "[bold cyan]4[/bold cyan] - Sign JWT with HMAC secret (HS256/HS384/HS512)\n"
                "[bold cyan]5[/bold cyan] - Inject JWK & sign with generated RSA key (RS256/RS384/RS512)\n"
                "[bold cyan]0[/bold cyan] - Exit",
                title="JWTTK Menu",
                expand=False,
                border_style="cyan",
            )
        )

        if has_signed and modified_after_sign:
            console.print(
                "[bold yellow]Warning:[/bold yellow] header/payload was modified after signing — "
                "re-run option 4 or 5 before sending the token."
            )

        choice = Prompt.ask("Select an option", choices=["1", "2", "3", "4", "5", "0"], default="0")

        if choice == "1":
            current_sub = result.payload.get("sub", "<not set>")
            new_sub = Prompt.ask(f"New 'sub' value (current: {current_sub!r})")
            result.payload["sub"] = new_sub
            current_token = build_jwt(result.header, result.payload, result.signature_b64)
            if has_signed:
                modified_after_sign = True
            console.print(f"[green]Updated payload.sub = {new_sub!r}[/green]")
            print_copyable_token("Updated JWT", current_token, style="bold green")

        elif choice == "2":
            field_name = Prompt.ask("Header field to edit (example: alg)").strip()
            if not field_name:
                console.print("[bold red]Error:[/bold red] header field name cannot be empty.")
                continue

            current_val = result.header.get(field_name, "<not set>")
            hint = " (e.g. none / HS256 / RS256)" if field_name.lower() == "alg" else ""
            new_val = Prompt.ask(f"New '{field_name}' value (current: {current_val!r}{hint})")
            result.header[field_name] = new_val

            if field_name.lower() == "alg" and new_val.strip().lower() == "none":
                strip_sig = Prompt.ask(
                    "alg is 'none' — strip signature segment (recommended)?",
                    choices=["y", "n"],
                    default="y",
                )
                if strip_sig == "y":
                    result.signature_b64 = ""

            current_token = build_jwt(result.header, result.payload, result.signature_b64)
            if has_signed:
                modified_after_sign = True
            console.print(f"[green]Updated header.{field_name} = {new_val!r}[/green]")
            print_copyable_token("Updated JWT", current_token, style="bold green")

        elif choice == "3":
            result = inspect_token(current_token)
            render(result, current_token)

        elif choice == "4":
            secret = Prompt.ask("HMAC secret key")
            try:
                result.signature_b64 = sign_jwt_hmac(result.header, result.payload, secret)
                current_token = build_jwt(result.header, result.payload, result.signature_b64)
                has_signed = True
                modified_after_sign = False
                console.print(f"[green]Signed JWT with {result.header.get('alg')}[/green]")
                print_copyable_token("Signed JWT", current_token, style="bold green")
            except ValueError as e:
                console.print(f"[bold red]Error:[/bold red] {e}")

        elif choice == "5":
            try:
                sig_b64, _jwk, jwks = inject_jwk_and_sign_rsa(result.header, result.payload)
                result.signature_b64 = sig_b64
                current_token = build_jwt(result.header, result.payload, result.signature_b64)
                has_signed = True
                modified_after_sign = False
                console.print(
                    f"[green]Embedded RSA public JWK into header and signed JWT with "
                    f"{result.header.get('alg')}[/green]"
                )
                print_copyable_token("Forged JWK JWT", current_token, style="bold green")
                print_copyable_token(
                    "JWKS (paste into Exploit Server body for jku labs)",
                    json.dumps(jwks, indent=2),
                    style="bold cyan",
                )
            except RuntimeError as e:
                console.print(f"[bold red]Error:[/bold red] {e}")

        elif choice == "0":
            result = inspect_token(current_token)
            print_copyable_token("Final JWT", current_token, style="bold cyan")
            break

    return result, current_token


# --------------------------------------------------------------------------
# Pipeline & CLI Entrypoint
# --------------------------------------------------------------------------

def inspect_token(token: str) -> InspectionResult:
    """Parse raw JWT string and execute all header and payload checks."""
    header_b64, payload_b64, sig_b64 = split_jwt(token)
    header = decode_json_segment(header_b64, "header")
    payload = decode_json_segment(payload_b64, "payload")
    result = InspectionResult(header=header, payload=payload, signature_b64=sig_b64)
    check_header(result)
    check_payload(result)
    return result


def main() -> int:
    """Parse CLI arguments, execute inspection/menu workflow, and return exit code."""
    parser = argparse.ArgumentParser(
        description="Offline JWT toolkit & interactive editor: decode, flag risky patterns, "
                    "edit 'sub' or header fields ('alg', 'kid', 'jku', ...), sign with HMAC, "
                    "and inject JWK + RSA sign interactively."
    )
    parser.add_argument(
        "token", nargs="?",
        help="The JWT itself, or '-' to read it from stdin. Omit if using --file.",
    )
    parser.add_argument(
        "--file", "-f",
        help="Read the token from a file instead of the command line.",
    )
    parser.add_argument(
        "--no-menu", action="store_true",
        help="Skip the interactive menu and exit immediately after static inspection.",
    )
    parser.add_argument(
        "--json", action="store_true",
        help="Print machine-readable JSON findings to stdout, keeping it pipe-clean "
             "(e.g. for `| jq`). The rich report still prints, but to stderr.",
    )
    args = parser.parse_args()

    # Load raw JWT from file, stdin, or positional argument
    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8") as fh:
                token = fh.read().strip()
        except OSError as e:
            console_err.print(f"[bold red]Error:[/bold red] could not read '{args.file}': {e.strerror or e}")
            return 2
    elif args.token == "-":
        token = sys.stdin.read().strip()
    elif args.token:
        token = args.token.strip()
    else:
        parser.print_help()
        return 2

    # Parse and inspect initial token
    try:
        result = inspect_token(token)
    except ValueError as e:
        err_out = console_err if args.json else console
        err_out.print(f"[bold red]Error:[/bold red] {e}")
        return 2

    if args.json:
        # Route visual report to stderr so stdout remains clean JSON for pipelines
        render(result, token, out=console_err)
        payload_out = {
            "header": result.header,
            "payload": result.payload,
            "findings": [
                {"severity": f.severity, "area": f.area, "claim": f.claim, "message": f.message}
                for f in result.findings
            ],
        }
        print(json.dumps(payload_out, indent=2, ensure_ascii=False))
    else:
        render(result, token)
        # Launch interactive menu automatically when running in an interactive terminal
        if not args.no_menu and sys.stdin.isatty() and args.token != "-":
            result, token = interactive_menu(result, token)

    # Return exit code 1 if any CRITICAL finding is present, otherwise 0
    return 1 if result.worst_severity == CRIT else 0


if __name__ == "__main__":
    sys.exit(main())
