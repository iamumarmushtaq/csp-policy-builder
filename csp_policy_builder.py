"""csp-policy-builder: build a Content-Security-Policy header from a safe preset, with a note on every directive."""
from __future__ import annotations

import argparse
import html
import json
import re
import secrets
import sys

__version__ = "0.1.0"

NONCE_PLACEHOLDER = "{NONCE}"

PRESETS: dict[str, list[tuple[str, list[str]]]] = {
    "strict": [
        ("default-src", ["'none'"]),
        ("script-src", ["'nonce-" + NONCE_PLACEHOLDER + "'", "'strict-dynamic'"]),
        ("style-src", ["'self'"]),
        ("img-src", ["'self'"]),
        ("font-src", ["'self'"]),
        ("connect-src", ["'self'"]),
        ("object-src", ["'none'"]),
        ("base-uri", ["'none'"]),
        ("form-action", ["'self'"]),
        ("frame-ancestors", ["'none'"]),
        ("upgrade-insecure-requests", []),
    ],
    "spa": [
        ("default-src", ["'self'"]),
        ("script-src", ["'self'"]),
        ("style-src", ["'self'"]),
        ("img-src", ["'self'", "data:"]),
        ("font-src", ["'self'"]),
        ("connect-src", ["'self'"]),
        ("object-src", ["'none'"]),
        ("base-uri", ["'self'"]),
        ("form-action", ["'self'"]),
        ("frame-ancestors", ["'none'"]),
        ("upgrade-insecure-requests", []),
    ],
    "static-site": [
        ("default-src", ["'self'"]),
        ("img-src", ["'self'", "data:"]),
        ("object-src", ["'none'"]),
        ("base-uri", ["'self'"]),
        ("form-action", ["'self'"]),
        ("frame-ancestors", ["'self'"]),
        ("upgrade-insecure-requests", []),
    ],
    "api": [
        ("default-src", ["'none'"]),
        ("base-uri", ["'none'"]),
        ("form-action", ["'none'"]),
        ("frame-ancestors", ["'none'"]),
        ("sandbox", []),
    ],
}

NOTES = {
    "default-src": "fallback for every fetch directive that is not listed",
    "script-src": "where JavaScript may load from",
    "style-src": "where stylesheets may load from",
    "img-src": "where images may load from",
    "font-src": "where web fonts may load from",
    "connect-src": "where fetch, XHR, WebSocket and EventSource may connect",
    "frame-src": "which pages this site may embed in an iframe",
    "media-src": "where audio and video may load from",
    "object-src": "plugins such as <object> and <embed>; 'none' blocks them",
    "base-uri": "which URLs a <base> tag may set; stops base-tag hijacking",
    "form-action": "where forms may submit to",
    "frame-ancestors": "who may frame this page; replaces X-Frame-Options",
    "upgrade-insecure-requests": "rewrites http:// subresources to https://",
    "sandbox": "treats the response like a sandboxed iframe (no scripts, no forms)",
    "report-uri": "where browsers POST violation reports (older, widely supported)",
    "report-to": "Reporting API group for violation reports (newer)",
}

ALLOW_FLAGS = ("script", "style", "img", "connect", "font", "frame", "media")

KEYWORDS = {"'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'", "'strict-dynamic'",
            "'unsafe-hashes'", "'wasm-unsafe-eval'", "'report-sample'"}
SCHEMES = {"https:", "http:", "wss:", "ws:", "data:", "blob:", "mediastream:", "filesystem:"}
HOST_RE = re.compile(
    r"^(?:(?:https?|wss?)://)?(?:\*\.)?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*"
    r"(?::(?:\d{1,5}|\*))?(?:/[A-Za-z0-9._~%!$&()*+=:@/-]*)?$",
    re.I,
)
HASH_NONCE_RE = re.compile(r"^'(?:nonce-[A-Za-z0-9+/_={}-]+|sha(?:256|384|512)-[A-Za-z0-9+/_=-]+)'$")
NONCE_VALUE_RE = re.compile(r"^[A-Za-z0-9+/_=-]{16,}$")
REPORT_GROUP_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
ALWAYS_UNSAFE = {
    "*": "allows any host on the internet",
    "'unsafe-inline'": "allows inline <script> and on* handlers, the main thing CSP is meant to stop",
    "'unsafe-eval'": "allows eval() and new Function() on attacker-controlled strings",
    "'unsafe-hashes'": "allows inline event handlers that match a hash",
    "http:": "allows any host over plain HTTP",
    "https:": "allows any HTTPS host on the internet",
}
SCRIPT_UNSAFE = {"data:", "blob:"}


class CspError(ValueError):
    pass


def normalize_source(src: str) -> str:
    """Quote bare keywords like self, lowercase schemes, and reject anything that is not a valid source."""
    s = src.strip()
    if not s or any(c in s for c in ";,\"\n\r\t "):
        raise CspError(f"invalid source {src!r}")
    if f"'{s.lower()}'" in KEYWORDS:
        s = f"'{s.lower()}'"
    low = s.lower()
    if low in KEYWORDS or low in SCHEMES or s == "*":
        return low
    if HASH_NONCE_RE.match(s):
        return s
    if HOST_RE.match(s):
        return s
    raise CspError(f"invalid source {src!r} (expected a host like cdn.example.com, a scheme like https:, or a keyword like 'self')")


def risk_of(directive: str, src: str) -> str | None:
    """Return a reason string when a source weakens the policy, else None."""
    if src in ALWAYS_UNSAFE:
        return ALWAYS_UNSAFE[src]
    if directive in ("script-src", "default-src") and src in SCRIPT_UNSAFE:
        return "lets injected content run as script"
    if src.lower().startswith(("http://", "ws://")):
        return "loads over plain HTTP, so it can be tampered with in transit"
    return None


def build(preset: str, allow: dict[str, list[str]] | None = None, nonce: str | None = None,
          report_uri: str | None = None, report_to: str | None = None,
          allow_unsafe: bool = False) -> dict:
    """Build the policy. Returns {directives: [(name, sources)], warnings: [...]}."""
    if preset not in PRESETS:
        raise CspError(f"unknown preset {preset!r} (choose from {', '.join(PRESETS)})")
    directives = [(name, list(srcs)) for name, srcs in PRESETS[preset]]
    warnings: list[str] = []
    default = dict(directives).get("default-src", [])

    def get(name: str) -> list[str]:
        for n, srcs in directives:
            if n == name:
                return srcs
        # A new directive starts from default-src so adding a host never drops 'self'.
        srcs = [s for s in default if s != "'none'"]
        pos = next((i for i, (n, _) in enumerate(directives) if n == "object-src" or not n.endswith("-src")),
                   len(directives))
        directives.insert(pos, (name, srcs))
        return srcs

    for kind, hosts in (allow or {}).items():
        if kind not in ALLOW_FLAGS:
            raise CspError(f"unknown allow type {kind!r} (choose from {', '.join(ALLOW_FLAGS)})")
        name = f"{kind}-src"
        for raw in hosts:
            src = normalize_source(raw)
            reason = risk_of(name, src)
            if reason and not allow_unsafe:
                warnings.append(f"skipped {src} in {name}: {reason} (pass --allow-unsafe to keep it)")
                continue
            if reason:
                warnings.append(f"kept {src} in {name} because of --allow-unsafe: {reason}")
            srcs = get(name)
            if "'none'" in srcs:
                srcs.remove("'none'")
            if src not in srcs:
                srcs.append(src)

    if nonce is not None:
        if nonce != NONCE_PLACEHOLDER and not NONCE_VALUE_RE.match(nonce):
            raise CspError("nonce must be at least 16 base64 characters")
        srcs = get("script-src")
        srcs[:] = [s for s in srcs if not s.startswith("'nonce-")]
        srcs.insert(0, f"'nonce-{nonce}'")
        if "'strict-dynamic'" not in srcs:
            srcs.append("'strict-dynamic'")
        if "'self'" in srcs:
            srcs.remove("'self'")
    script = dict(directives).get("script-src", [])
    if "'strict-dynamic'" in script and any(HOST_RE.match(s) and not s.startswith("'") for s in script):
        warnings.append("script-src uses 'strict-dynamic', so modern browsers ignore its host allowlist; "
                        "load those scripts with the nonce instead")

    if report_uri:
        if not (report_uri.startswith("https://") or report_uri.startswith("/")) or any(c in report_uri for c in " ;,\"'"):
            raise CspError("--report-uri must be an https:// URL or a path starting with /")
        directives.append(("report-uri", [report_uri]))
    if report_to:
        if not REPORT_GROUP_RE.match(report_to):
            raise CspError("--report-to must be a group name of letters, digits, - or _")
        directives.append(("report-to", [report_to]))
    return {"preset": preset, "directives": directives, "warnings": warnings}


def policy_string(directives: list[tuple[str, list[str]]]) -> str:
    return "; ".join(" ".join([name, *srcs]) for name, srcs in directives)


META_IGNORED = {"frame-ancestors", "report-uri", "report-to", "sandbox"}


def render(result: dict, fmt: str, report_only: bool = False, report_uri: str | None = None,
           report_to: str | None = None) -> tuple[list[str], list[str], list[str]]:
    """Return (lines to emit, extra notes, directive names emitted) for the chosen output format."""
    name = "Content-Security-Policy-Report-Only" if report_only else "Content-Security-Policy"
    directives = result["directives"]
    notes: list[str] = []
    if fmt == "meta":
        if report_only:
            raise CspError("browsers ignore report-only policies in a <meta> tag; use a header format")
        dropped = [n for n, _ in directives if n in META_IGNORED]
        if dropped:
            notes.append(f"left out {', '.join(dropped)}: browsers ignore these in a <meta> tag, so send them as a header")
        directives = [(n, s) for n, s in directives if n not in META_IGNORED]
    policy = policy_string(directives)
    endpoints = f'{report_to}="{report_uri}"' if report_to and report_uri and report_uri.startswith("https://") else None
    if fmt == "header":
        lines = [f"{name}: {policy}"] + ([f"Reporting-Endpoints: {endpoints}"] if endpoints else [])
    elif fmt == "nginx":
        lines = [f'add_header {name} "{policy}" always;']
        if endpoints:
            lines.append(f"add_header Reporting-Endpoints '{endpoints}' always;")
    elif fmt == "apache":
        lines = [f'Header always set {name} "{policy}"']
        if endpoints:
            lines.append(f"Header always set Reporting-Endpoints '{endpoints}'")
    elif fmt == "meta":
        content = html.escape(policy, quote=False).replace('"', "&quot;")
        lines = [f'<meta http-equiv="Content-Security-Policy" content="{content}">']
    else:
        raise CspError(f"unknown format {fmt!r}")
    if report_to and not endpoints and fmt != "meta":
        notes.append(f"report-to {report_to} needs a Reporting-Endpoints header; pass an https:// --report-uri to generate one")
    if NONCE_PLACEHOLDER in policy:
        notes.append(f"replace {NONCE_PLACEHOLDER} with a fresh random value on every response and add "
                     f'nonce="..." to each <script> tag')
    return lines, notes, [n for n, _ in directives]


def load_config(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        cfg = json.load(fh)
    if not isinstance(cfg, dict):
        raise CspError("config must be a JSON object")
    return cfg


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="csp-policy-builder", description=__doc__)
    p.add_argument("--config", help="JSON file with preset, allow lists and report settings")
    p.add_argument("--preset", choices=sorted(PRESETS), help="starting policy (default spa)")
    for kind in ALLOW_FLAGS:
        p.add_argument(f"--allow-{kind}", action="append", default=[], metavar="SOURCE",
                       help=f"add a source to {kind}-src (repeatable)")
    p.add_argument("--nonce", nargs="?", const="", metavar="VALUE",
                   help="add a script nonce; with no value a random one is generated")
    p.add_argument("--report-uri", help="https:// URL or /path that receives violation reports")
    p.add_argument("--report-to", metavar="GROUP", help="Reporting API group name")
    p.add_argument("--report-only", action="store_true", help="emit Content-Security-Policy-Report-Only")
    p.add_argument("--format", choices=("header", "nginx", "apache", "meta"), default="header")
    p.add_argument("--allow-unsafe", action="store_true", help="keep *, 'unsafe-inline', http: and similar sources")
    p.add_argument("--quiet", action="store_true", help="print only the policy line(s)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    try:
        cfg = load_config(a.config) if a.config else {}
        allow = {k: list(v) for k, v in (cfg.get("allow") or {}).items()}
        for kind in ALLOW_FLAGS:
            allow.setdefault(kind, []).extend(getattr(a, f"allow_{kind}"))
        allow = {k: v for k, v in allow.items() if v}
        nonce = a.nonce if a.nonce is not None else cfg.get("nonce")
        if nonce == "":
            nonce = secrets.token_urlsafe(18)
        report_uri = a.report_uri or cfg.get("report_uri")
        report_to = a.report_to or cfg.get("report_to")
        result = build(a.preset or cfg.get("preset", "spa"), allow, nonce, report_uri, report_to,
                       a.allow_unsafe or bool(cfg.get("allow_unsafe")))
        lines, notes, emitted = render(result, a.format, a.report_only or bool(cfg.get("report_only")), report_uri, report_to)
    except (OSError, ValueError) as exc:
        print(f"csp-policy-builder: {exc}", file=sys.stderr)
        return 2
    warnings = result["warnings"]
    if a.json:
        print(json.dumps({
            "preset": result["preset"],
            "policy": policy_string(result["directives"]),
            "output": lines,
            "directives": [{"name": n, "sources": s, "note": NOTES.get(n, "")} for n, s in result["directives"]],
            "warnings": warnings,
            "notes": notes,
        }, indent=2))
    elif a.quiet:
        print("\n".join(lines))
    else:
        print("\n".join(lines))
        print(f"\nPreset {result['preset']}, {len(emitted)} directives:")
        width = max(len(n) for n in emitted)
        for n in emitted:
            print(f"  {n:<{width}}  {NOTES.get(n, '')}")
        for w in warnings:
            print(f"[WARN] {w}")
        for n in notes:
            print(f"[NOTE] {n}")
    return 1 if warnings else 0


if __name__ == "__main__":
    raise SystemExit(main())
