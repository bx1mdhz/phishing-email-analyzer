#!/usr/bin/env python3
"""Phishing Email Analyzer v1 — command-line interface.

Defensive / legal only. Analyse emails YOU received. Never click links or
open attachments from a suspicious message — this tool only reads them.

Usage:
    python phishing_analyzer.py analyze samples/phishing.eml
    python phishing_analyzer.py analyze samples/legit.eml --no-dns
    python phishing_analyzer.py analyze message.eml --report report.md
    python phishing_analyzer.py demo        # analyse both sample emails
"""
import argparse
import sys
from pathlib import Path

from analyzer import analyze_email, report_markdown


def _print_result(result):
    print(f"Subject      : {result.subject}")
    print(f"Sender       : {result.sender}")
    print(f"Sender domain: {result.sender_domain or '(unknown)'}")
    print(f"Risk score   : {result.risk_score}/100")
    print(f"Verdict      : {result.verdict}")
    print(f"             : {result.verdict_fr}")
    print()
    for f in result.findings:
        mark = "!!!" if f.triggered else " ok"
        print(f"[{mark}] {f.title} ({f.points} pts)")
        print(f"      {f.evidence}")
        if f.triggered:
            print(f"      -> {f.advice}")
    if result.links:
        print("\nLinks found:")
        for url in result.links:
            print(f"  - {url}")
    if result.attachments:
        print("\nAttachments:")
        for a in result.attachments:
            print(f"  - {a['filename']} ({a['size']} bytes, sha256 {a['sha256'][:16]}...)")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Phishing Email Analyzer v1")
    sub = parser.add_subparsers(dest="command", required=True)

    p_analyze = sub.add_parser("analyze", help="Analyse one .eml file")
    p_analyze.add_argument("file", help="Path to a .eml file")
    p_analyze.add_argument("--no-dns", action="store_true",
                           help="Skip SPF/DMARC DNS lookups (offline)")
    p_analyze.add_argument("--report", help="Write a Markdown report to this file")

    sub.add_parser("demo", help="Analyse both bundled sample emails")

    args = parser.parse_args(argv)

    if args.command == "demo":
        base = Path(__file__).parent / "samples"
        for name in ("phishing.eml", "legit.eml"):
            print(f"\n===== {name} =====")
            result = analyze_email((base / name).read_bytes(), check_dns=False)
            _print_result(result)
        return 0

    path = Path(args.file)
    if not path.is_file():
        print(f"Error: file not found: {path}", file=sys.stderr)
        return 1
    result = analyze_email(path.read_bytes(), check_dns=not args.no_dns)
    _print_result(result)
    if args.report:
        Path(args.report).write_text(report_markdown(result), encoding="utf-8")
        print(f"\nReport written to {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
