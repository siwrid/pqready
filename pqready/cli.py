from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .models import Finding
from .output import cbom
from .risk import Settings, score_all, summary
from .scanners import source, ssh, tls

COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}


def _endpoint(value: str, default_port: int) -> tuple[str, int]:
    """'host', 'host:port' or '[ipv6]:port' -> (host, port)"""
    if value.count(":") > 1 and not value.startswith("["):
        return value, default_port          # bare IPv6 address
    host, sep, port = value.rpartition(":")
    if sep and port.isdigit():
        return host.strip("[]"), int(port)
    return value.strip("[]"), default_port


def _print_table(findings: list[Finding], color: bool) -> None:
    def c(sev: str, text: str) -> str:
        return f"{COLORS[sev]}{text}\033[0m" if color else text

    shown = [f for f in findings if f.severity != "info"]
    print(f"\n{'SEV':<9} {'SCORE':>5}  {'ALGORITHM':<16} {'WHERE':<44} CONTEXT")
    for f in shown:
        where = f.location + (f":{f.line}" if f.line else "")
        print(f"{c(f.severity, f'{f.severity:<9}')} {f.priority:>5.1f}  {f.algorithm.name:<16} {where[:44]:<44} {f.context}")
    s = summary(findings)
    n = s["by_severity"]
    print(f"\n{s['total']} crypto usages | {s['percent_safe']}% quantum-safe | {n['critical']} critical, "
          f"{n['high']} high, {n['medium']} medium, {n['low']} low, {len(findings) - len(shown)} safe")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pqready", description="Find quantum-vulnerable crypto and rank what to fix first.")
    ap.add_argument("--version", action="version", version=f"pqready {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)
    sc = sub.add_parser("scan", help="scan code and/or servers")
    sc.add_argument("path", nargs="?", help="folder or file with source code")
    sc.add_argument("--tls", action="append", default=[], metavar="HOST[:PORT]", help="check a TLS server (repeatable)")
    sc.add_argument("--ssh", action="append", default=[], metavar="HOST[:PORT]", help="check an SSH server (repeatable)")
    sc.add_argument("--shelf-life", type=float, default=10, help="x: years the data must stay secret (default 10)")
    sc.add_argument("--migration-years", type=float, default=5, help="y: years the migration takes (default 5)")
    sc.add_argument("--crqc-year", type=int, default=2035, help="year a quantum computer can break RSA (default 2035)")
    sc.add_argument("--cbom", type=Path, help="also write a CycloneDX 1.6 CBOM to this file")
    sc.add_argument("--json", action="store_true", help="print JSON instead of a table")
    sc.add_argument("--timeout", type=float, default=5.0, help="network timeout in seconds")
    args = ap.parse_args(argv)

    if not args.path and not args.tls and not args.ssh:
        ap.error("give a path, --tls or --ssh")

    findings: list[Finding] = []
    if args.path:
        root = Path(args.path)
        if not root.exists():
            ap.error(f"{root} does not exist")
        findings += source.scan(root)
    for value, mod, port in [(v, tls, 443) for v in args.tls] + [(v, ssh, 22) for v in args.ssh]:
        host, p = _endpoint(value, port)
        try:
            findings += mod.scan(host, p, args.timeout)
        except (OSError, ValueError, ConnectionError) as e:
            print(f"warning: could not check {host}:{p}: {e}", file=sys.stderr)

    findings = score_all(findings, Settings(args.shelf_life, args.migration_years, args.crqc_year))
    target = Path(args.path).resolve().name if args.path else ", ".join(args.tls + args.ssh)

    if args.cbom:
        args.cbom.write_text(json.dumps(cbom.build(findings, target), indent=2))
    if args.json:
        print(json.dumps({"summary": summary(findings), "findings": [
            {"algorithm": f.algorithm.name, "scanner": f.scanner, "location": f.location, "line": f.line,
             "context": f.context, "evidence": f.evidence, "priority": f.priority, "severity": f.severity,
             "reasons": f.reasons, "replacement": f.algorithm.replacement} for f in findings]}, indent=2))
    else:
        _print_table(findings, sys.stdout.isatty())
        if args.cbom:
            print(f"CBOM: {args.cbom}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
