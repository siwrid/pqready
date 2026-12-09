from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .models import Finding
from .output import cbom, report, sarif
from .risk import load_config, readiness, score_all
from .scanners import deps, source, ssh, tls

COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}
ORDER = ["info", "low", "medium", "high", "critical"]


def _endpoint(value: str, default_port: int) -> tuple[str, int]:
    if value.count(":") > 1 and not value.startswith("["):
        return value, default_port          # bare IPv6 address, no port
    host, sep, port = value.rpartition(":")
    if sep and port.isdigit():
        return host.strip("[]"), int(port)
    return value.strip("[]"), default_port


def _sarif_prefix(root: Path | None) -> str:
    """SARIF paths must be relative to the repo root. Assume we run from it (as in CI)."""
    if not root or not root.is_dir():
        return ""
    rel = os.path.relpath(root.resolve(), Path.cwd().resolve())
    return "" if rel == "." or rel.startswith("..") else Path(rel).as_posix()


def _print_table(findings: list[Finding], summary: dict, color: bool) -> None:
    def c(sev: str, text: str) -> str:
        return f"{COLORS[sev]}{text}\033[0m" if color else text

    actionable = [f for f in findings if f.severity != "info"]
    print(f"\n{'SEV':<9} {'SCORE':>5}  {'ALGORITHM':<16} {'WHERE':<44} CONTEXT")
    for f in actionable:
        where = f.location + (f":{f.line}" if f.line else "")
        print(f"{c(f.severity, f'{f.severity:<9}')} {f.priority:>5.1f}  {f.algorithm.name:<16} {where[:44]:<44} {f.context}")
    safe = len(findings) - len(actionable)
    s = summary["by_severity"]
    print(f"\n{summary['total']} crypto usages | {summary['percent_safe']}% quantum-safe | "
          f"{s['critical']} critical, {s['high']} high, {s['medium']} medium, {s['low']} low, {safe} safe (inventory only)")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pqready", description="Find quantum-vulnerable cryptography and rank what to migrate first.")
    ap.add_argument("--version", action="version", version=f"pqready {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)
    sc = sub.add_parser("scan", help="scan a code path and/or live endpoints")
    sc.add_argument("path", nargs="?", help="directory or file to scan (source code and dependency manifests)")
    sc.add_argument("--tls", action="append", default=[], metavar="HOST[:PORT]", help="probe a TLS endpoint (repeatable)")
    sc.add_argument("--ssh", action="append", default=[], metavar="HOST[:PORT]", help="probe an SSH endpoint (repeatable)")
    sc.add_argument("--config", type=Path, help="risk profile file (default: <path>/.pqready.toml)")
    sc.add_argument("--shelf-life", type=float, dest="shelf_life_years", help="years data must stay secret (x)")
    sc.add_argument("--migration-years", type=float, help="years migration will take (y)")
    sc.add_argument("--crqc-year", type=int, help="estimated year of a cryptographically relevant quantum computer")
    sc.add_argument("--cbom", type=Path, help="write CycloneDX 1.6 CBOM JSON")
    sc.add_argument("--sarif", type=Path, help="write SARIF 2.1.0")
    sc.add_argument("--html", type=Path, help="write HTML report")
    sc.add_argument("--json", action="store_true", help="print findings as JSON instead of a table")
    sc.add_argument("--fail-on", choices=ORDER[1:] + ["never"], default="never",
                    help="exit 1 if any finding is at or above this severity")
    sc.add_argument("--timeout", type=float, default=5.0, help="network timeout in seconds")
    args = ap.parse_args(argv)

    if not args.path and not args.tls and not args.ssh:
        ap.error("give a path, --tls or --ssh")

    findings: list[Finding] = []
    root = Path(args.path) if args.path else None
    if root:
        if not root.exists():
            ap.error(f"{root} does not exist")
        findings += source.scan(root) + deps.scan(root)
    errors = 0
    for value, mod, port in [(v, tls, 443) for v in args.tls] + [(v, ssh, 22) for v in args.ssh]:
        host, p = _endpoint(value, port)
        try:
            findings += mod.scan(host, p, args.timeout)
        except (OSError, ValueError, ConnectionError) as e:
            errors += 1
            print(f"warning: could not probe {mod.__name__.rsplit('.', 1)[-1]} {host}:{p}: {e}", file=sys.stderr)

    cfg_path = args.config or (root / ".pqready.toml" if root and root.is_dir() else None)
    cfg = load_config(cfg_path, {"shelf_life_years": args.shelf_life_years,
                                 "migration_years": args.migration_years, "crqc_year": args.crqc_year})
    findings = score_all(findings, cfg)
    summary = readiness(findings)
    target = root.resolve().name if root else ", ".join(args.tls + args.ssh)

    if args.cbom:
        args.cbom.write_text(json.dumps(cbom.build(findings, target), indent=2))
    if args.sarif:
        args.sarif.write_text(json.dumps(sarif.build(findings, _sarif_prefix(root)), indent=2))
    if args.html:
        args.html.write_text(report.build(findings, summary, cfg, target))

    if args.json:
        print(json.dumps({"summary": summary, "findings": [
            {"id": f.id, "algorithm": f.algorithm.name, "scanner": f.scanner, "location": f.location,
             "line": f.line, "context": f.context, "evidence": f.evidence, "priority": f.priority,
             "severity": f.severity, "reasons": f.reasons, "replacement": f.algorithm.replacement}
            for f in findings]}, indent=2))
    else:
        _print_table(findings, summary, sys.stdout.isatty())
        for label, path in (("CBOM", args.cbom), ("SARIF", args.sarif), ("HTML report", args.html)):
            if path:
                print(f"{label}: {path}")

    if args.fail_on != "never":
        threshold = ORDER.index(args.fail_on)
        if any(ORDER.index(f.severity) >= threshold for f in findings):
            return 1
    return 2 if errors and not findings else 0


if __name__ == "__main__":
    sys.exit(main())
