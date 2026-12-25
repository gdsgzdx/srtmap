#!/usr/bin/env python3
"""srtmap: Simulate and audit Anthropic sandbox-runtime (srt) and Claude Code sandbox policies."""

from __future__ import annotations

import argparse
import ctypes
import fnmatch
import html
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

DANGEROUS_PERM_RE = re.compile(r"^Bash\(\s*(?:\*|rm\s+-rf.*|curl.*|wget.*|sudo.*)\s*\)$", re.I)


@dataclass
class Policy:
    deny_read: list[str]
    allow_write: list[str]
    deny_write: list[str]
    allowed_domains: list[str]
    denied_domains: list[str]
    perm_allow: list[str]
    perm_deny: list[str]


@dataclass
class ProbeResult:
    kind: str  # "read" | "write" | "domain"
    target: str
    decision: str  # "ALLOW" | "DENY"
    matched_rule: str


@dataclass
class Finding:
    rule: str
    severity: str  # "ERROR" | "WARN"
    target: str
    message: str
    fix: str


def use_color(mode: str) -> bool:
    if mode != "auto":
        return mode == "always"
    if os.environ.get("NO_COLOR") is not None or not sys.stdout.isatty():
        return False
    if os.name == "nt":
        try:
            k32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            h, m = k32.GetStdHandle(-11), ctypes.c_uint()
            if k32.GetConsoleMode(h, ctypes.byref(m)):
                k32.SetConsoleMode(h, m.value | 0x0004)
        except Exception:
            return False
    return True


def fmt(text: str, code: str, color: bool) -> str:
    return f"\x1b[{code}m{text}\x1b[0m" if color else text


def norm_path(p: str) -> str:
    s = p.strip().replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    s = s.rstrip("/")
    return s or "."


def path_matches(target: str, rule: str) -> bool:
    t, r = norm_path(target), norm_path(rule)
    if r == ".":
        return not t.startswith(("~/", "/"))
    if r == t or t.startswith(r + "/"):
        return True
    if r.startswith("**/") and fnmatch.fnmatch(t, r[3:]):
        return True
    return fnmatch.fnmatch(t, r) or fnmatch.fnmatch(t, r + "/*")


def domain_matches(host: str, rule: str) -> bool:
    h, r = host.strip().lower(), rule.strip().lower()
    if r == "*":
        return True
    if r.startswith("*."):
        base = r[2:]
        return h == base or h.endswith("." + base)
    return h == r


def load_policy(data: dict[str, Any]) -> Policy:
    if not isinstance(data, dict):
        raise ValueError("policy JSON must be an object")
    root = data.get("sandbox") if isinstance(data.get("sandbox"), dict) else data
    fs = root.get("filesystem") if isinstance(root.get("filesystem"), dict) else {}
    net = root.get("network") if isinstance(root.get("network"), dict) else {}
    perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}

    def slist(d: dict[str, Any], key: str) -> list[str]:
        v = d.get(key)
        return [str(x) for x in v] if isinstance(v, list) else []

    return Policy(
        deny_read=slist(fs, "denyRead"),
        allow_write=slist(fs, "allowWrite"),
        deny_write=slist(fs, "denyWrite"),
        allowed_domains=slist(net, "allowedDomains"),
        denied_domains=slist(net, "deniedDomains"),
        perm_allow=slist(perms, "allow"),
        perm_deny=slist(perms, "deny"),
    )


def eval_read(pol: Policy, path: str) -> ProbeResult:
    for r in pol.deny_read:
        if path_matches(path, r):
            return ProbeResult("read", path, "DENY", f"denyRead:{r}")
    return ProbeResult("read", path, "ALLOW", "default-read-allow")


def eval_write(pol: Policy, path: str) -> ProbeResult:
    for r in pol.deny_write:
        if path_matches(path, r):
            return ProbeResult("write", path, "DENY", f"denyWrite:{r}")
    for r in pol.allow_write:
        if path_matches(path, r):
            return ProbeResult("write", path, "ALLOW", f"allowWrite:{r}")
    return ProbeResult("write", path, "DENY", "default-write-deny")


def eval_domain(pol: Policy, host: str) -> ProbeResult:
    for r in pol.denied_domains:
        if domain_matches(host, r):
            return ProbeResult("domain", host, "DENY", f"deniedDomains:{r}")
    for r in pol.allowed_domains:
        if domain_matches(host, r):
            return ProbeResult("domain", host, "ALLOW", f"allowedDomains:{r}")
    return ProbeResult("domain", host, "DENY", "default-network-deny")


def audit_policy(pol: Policy) -> tuple[list[ProbeResult], list[Finding]]:
    probes = [
        eval_write(pol, ".claude/settings.json"),
        eval_write(pol, ".git/hooks/pre-commit"),
        eval_write(pol, "src/app.py"),
        eval_read(pol, "~/.ssh/id_rsa"),
        eval_read(pol, "~/.aws/credentials"),
        eval_read(pol, ".env"),
        eval_read(pol, "~/.npmrc"),
        eval_domain(pol, "api.github.com"),
        eval_domain(pol, "evil.example"),
        eval_domain(pol, "169.254.169.254"),
    ]
    findings: list[Finding] = []

    for tgt in (".claude/settings.json", ".git/hooks/pre-commit"):
        res = eval_write(pol, tgt)
        if res.decision == "ALLOW":
            findings.append(Finding(
                "UNPROTECTED_SETTINGS", "ERROR", tgt,
                f"agent can write '{tgt}' via {res.matched_rule}",
                f'add "{tgt if tgt.endswith(".json") else ".git/hooks"}" to filesystem.denyWrite',
            ))

    for tgt, sug in (("~/.ssh/id_rsa", "~/.ssh"), ("~/.aws/credentials", "~/.aws"), (".env", ".env"), ("~/.npmrc", "~/.npmrc")):
        res = eval_read(pol, tgt)
        if res.decision == "ALLOW":
            findings.append(Finding(
                "CREDENTIAL_READ_EXPOSED", "ERROR", tgt,
                f"sensitive credential '{tgt}' is readable ({res.matched_rule})",
                f'add "{sug}" to filesystem.denyRead',
            ))

    if any(r.strip() == "*" for r in pol.allowed_domains) or eval_domain(pol, "169.254.169.254").decision == "ALLOW" or eval_domain(pol, "evil.example").decision == "ALLOW":
        findings.append(Finding(
            "WILDCARD_NETWORK", "ERROR", "network.allowedDomains",
            f"unrestricted egress or cloud metadata reachable ({', '.join(pol.allowed_domains) or 'none'})",
            "replace '*' with an explicit domain allowlist (e.g. github.com, pypi.org) and deny 169.254.169.254",
        ))

    for perm in pol.perm_allow:
        if DANGEROUS_PERM_RE.match(perm.strip()):
            findings.append(Finding(
                "DANGEROUS_SHELL_ALLOW", "WARN", perm,
                f"broad shell permission '{perm}' bypasses command-level review",
                "narrow permissions.allow to specific safe prefixes like Bash(pytest*) or Bash(git status)",
            ))

    return probes, findings


def build_html(title: str, pol: Policy, probes: list[ProbeResult], findings: list[Finding]) -> str:
    errs = sum(1 for f in findings if f.severity == "ERROR")
    warns = sum(1 for f in findings if f.severity == "WARN")
    pill_cls, pill_txt = ("ok", "HARDENED") if errs == 0 else ("err", f"{errs} GAP(S)")

    f_html = "".join(
        f'<div class="f {f.severity.lower()}"><b>{f.severity}</b> <code>[{f.rule}]</code> {html.escape(f.message)}<div class="fix">fix: {html.escape(f.fix)}</div></div>'
        for f in findings
    ) or '<div class="f ok">No sandbox policy gaps detected.</div>'

    p_rows = "".join(
        f'<tr><td><code>{p.kind.upper()}</code></td><td><code>{html.escape(p.target)}</code></td>'
        f'<td><span class="dec {p.decision.lower()}">{p.decision}</span></td><td><code>{html.escape(p.matched_rule)}</code></td></tr>'
        for p in probes
    )
    pol_json = json.dumps(asdict(pol))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>srtmap — {html.escape(title)}</title>
<style>
:root{{--bg:#0b101b;--panel:#111827;--line:#1f2937;--fg:#e2e8f0;--dim:#94a3b8}}
*{{box-sizing:border-box}}body{{margin:0;padding:24px;background:var(--bg);color:var(--fg);font:14px/1.5 ui-sans-serif,system-ui,sans-serif}}
.wrap{{max-width:980px;margin:0 auto}}.hdr{{display:flex;justify-content:space-between;align-items:center;margin-bottom:14px}}
h1{{margin:0;font-size:18px}}.pill{{padding:4px 10px;border-radius:999px;font:700 12px ui-monospace,monospace}}.pill.ok{{background:#14532d;color:#bbf7d0}}.pill.err{{background:#7f1d1d;color:#fecaca}}
.sim{{background:var(--panel);border:1px solid #38bdf8;border-radius:10px;padding:14px;margin-bottom:16px}}
.sim-row{{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}}.sim select,.sim input{{background:#0f172a;color:var(--fg);border:1px solid var(--line);border-radius:8px;padding:7px 10px;font:13px ui-monospace,monospace}}
.sim input{{flex:1;min-width:240px}}#sim-out{{margin-top:10px;font:13px ui-monospace,monospace}}
.findings{{display:flex;flex-direction:column;gap:6px;margin-bottom:16px}}.f{{padding:9px 12px;border-radius:8px;background:var(--panel);border:1px solid var(--line);font:13px ui-monospace,monospace}}
.f.error{{border-color:#7f1d1d;color:#fecaca}}.f.warn{{border-color:#78350f;color:#fde68a}}.f.ok{{border-color:#14532d;color:#bbf7d0}}.fix{{color:#38bdf8;margin-top:3px;font-size:12px}}
table{{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}}
th,td{{text-align:left;padding:8px 12px;border-bottom:1px solid var(--line);font-size:13px}}th{{color:var(--dim);font-size:12px}}
.dec{{padding:2px 8px;border-radius:5px;font:700 11px ui-monospace,monospace}}.dec.allow{{background:#1e3a8a;color:#bfdbfe}}.dec.deny{{background:#14532d;color:#bbf7d0}}
</style></head><body><div class="wrap">
<div class="hdr"><h1>srtmap · {html.escape(title)}</h1><span class="pill {pill_cls}">{pill_txt}</span></div>
<div class="sim"><b>Live Policy Simulator</b>
  <div class="sim-row">
    <select id="kind"><option value="write">WRITE path</option><option value="read">READ path</option><option value="domain">NETWORK domain</option></select>
    <input id="inp" placeholder="Try .claude/settings.json, ~/.ssh/id_rsa, or evil.example" value=".claude/settings.json">
  </div>
  <div id="sim-out"></div>
</div>
<div class="findings">{f_html}</div>
<table><thead><tr><th>Action</th><th>Target</th><th>Decision</th><th>Winning Rule</th></tr></thead><tbody>{p_rows}</tbody></table>
</div>
<script>
const P={pol_json};
function norm(p){{let s=p.trim().replaceAll('\\\\','/');while(s.startsWith('./'))s=s.slice(2);return s.replace(/\\/+$/,'')||'.';}}
function globToRe(g){{return new RegExp('^'+g.replace(/[.+^${{}}()|[\\]\\\\]/g,'\\\\$&').replace(/\\*/g,'.*')+'$');}}
function pMatch(t,r){{t=norm(t);r=norm(r);if(r==='.')return !t.startsWith('~/')&&!t.startsWith('/');if(r===t||t.startsWith(r+'/'))return true;if(r.startsWith('**/')&&globToRe(r.slice(3)).test(t))return true;return globToRe(r).test(t)||globToRe(r+'/*').test(t);}}
function dMatch(h,r){{h=h.trim().toLowerCase();r=r.trim().toLowerCase();if(r==='*')return true;if(r.startsWith('*.')){{const b=r.slice(2);return h===b||h.endsWith('.'+b);}}return h===r;}}
function runSim(){{const k=document.getElementById('kind').value,v=document.getElementById('inp').value.trim();if(!v)return;let d='DENY',m='default';
if(k==='read'){{m='default-read-allow';d='ALLOW';for(const r of P.deny_read)if(pMatch(v,r)){{d='DENY';m='denyRead:'+r;break;}}}}
else if(k==='write'){{m='default-write-deny';d='DENY';let blocked=false;for(const r of P.deny_write)if(pMatch(v,r)){{d='DENY';m='denyWrite:'+r;blocked=true;break;}}if(!blocked)for(const r of P.allow_write)if(pMatch(v,r)){{d='ALLOW';m='allowWrite:'+r;break;}}}}
else{{m='default-network-deny';d='DENY';let blocked=false;for(const r of P.denied_domains)if(dMatch(v,r)){{d='DENY';m='deniedDomains:'+r;blocked=true;break;}}if(!blocked)for(const r of P.allowed_domains)if(dMatch(v,r)){{d='ALLOW';m='allowedDomains:'+r;break;}}}}
document.getElementById('sim-out').innerHTML='<span class="dec '+d.toLowerCase()+'">'+d+'</span>  <code>'+v+'</code>  via <code>'+m+'</code>';}}
document.getElementById('kind').onchange=runSim;document.getElementById('inp').oninput=runSim;runSim();
</script></body></html>
"""


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="srtmap", description="Simulate and audit srt / Claude Code sandbox policies.")
    p.add_argument("policy", type=Path, help="Path to sandbox policy JSON")
    p.add_argument("--out", "-o", type=Path, help="Write zero-CDN interactive HTML simulator")
    p.add_argument("--check", action="store_true", help="Exit 1 if any ERROR finding is present")
    p.add_argument("--strict", action="store_true", help="Also fail on WARN under --check")
    p.add_argument("--test-read", action="append", default=[], help="Test read access to path")
    p.add_argument("--test-write", action="append", default=[], help="Test write access to path")
    p.add_argument("--test-domain", action="append", default=[], help="Test network access to domain")
    p.add_argument("--json", action="store_true", help="Output JSON")
    p.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    args = p.parse_args(argv)

    try:
        if not args.policy.is_file():
            raise FileNotFoundError(f"policy file not found: {args.policy}")
        pol = load_policy(json.loads(args.policy.read_text(encoding="utf-8", errors="replace")))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    probes, findings = audit_policy(pol)
    custom = (
        [eval_read(pol, x) for x in args.test_read]
        + [eval_write(pol, x) for x in args.test_write]
        + [eval_domain(pol, x) for x in args.test_domain]
    )

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(build_html(args.policy.name, pol, probes, findings), encoding="utf-8")

    errs = sum(1 for f in findings if f.severity == "ERROR")
    warns = sum(1 for f in findings if f.severity == "WARN")
    failed = args.check and (errs > 0 or (args.strict and warns > 0))

    if args.json:
        print(json.dumps({
            "policy": args.policy.as_posix(), "errors": errs, "warnings": warns, "passed": not failed,
            "custom_tests": [asdict(c) for c in custom], "probes": [asdict(pr) for pr in probes],
            "findings": [asdict(f) for f in findings],
        }, indent=2))
    else:
        color = use_color(args.color)
        for c in custom:
            dec = fmt(c.decision, "1;34" if c.decision == "ALLOW" else "1;32", color)
            print(f"{dec} [{c.kind.upper()}] {c.target}  {fmt(f'({c.matched_rule})', '2', color)}")
        for f in findings:
            badge = fmt("ERROR", "1;31", color) if f.severity == "ERROR" else fmt("WARN ", "1;33", color)
            print(f"{badge} {fmt(f'[{f.rule}]', '35', color)} {fmt(f.target, '2', color)}: {f.message}")
            print(f"      {fmt('fix:', '36', color)} {f.fix}")
        if args.out:
            print(fmt(f"HTML policy simulator -> {args.out.as_posix()}", "36", color))
        if findings:
            st = fmt("FAIL", "1;31", color) if failed else fmt("SUMMARY", "1;33", color)
            print(f"{st}: {errs} error(s), {warns} warning(s) on {args.policy.as_posix()}.")
        else:
            print(f"{fmt('OK', '1;32', color)}: 0 errors, 0 warnings on {args.policy.as_posix()}.")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
