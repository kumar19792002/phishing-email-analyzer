"""Command line entry point.

    python -m phishcheck samples/paypal_lookalike.eml
    python -m phishcheck suspicious.eml --report report.md --json result.json
    python -m phishcheck samples/*.eml          (checks several emails)
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from .analyzer import analyze
from .report import to_markdown

COLORS = {"LIKELY PHISHING": "\033[1;31m", "SUSPICIOUS": "\033[33m", "PROBABLY SAFE": "\033[32m"}
RESET = "\033[0m"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="phishcheck",
                                description="Check a saved email (.eml) for phishing signs.")
    p.add_argument("emails", nargs="+", help=".eml file(s) to analyze")
    p.add_argument("--report", help="save a Markdown report (single email only)")
    p.add_argument("--json", dest="json_out", help="save results as JSON")
    p.add_argument("--vt", action="store_true",
                   help="also look up links and attachment hashes on VirusTotal (needs VT_API_KEY)")
    args = p.parse_args(argv)
    color = sys.stdout.isatty()

    results, worst = [], 0
    for path in args.emails:
        r = analyze(path)
        vt = None
        if args.vt:
            from .virustotal import lookup
            vt = lookup(r.urls, [a.sha256 for a in r.attachments])
        verdict = f"{COLORS[r.verdict]}{r.verdict}{RESET}" if color else r.verdict
        print(f"\n=== {Path(path).name} ===")
        print(f"From:    {r.from_display} <{r.from_address}>")
        print(f"Subject: {r.subject}")
        print(f"SPF={r.auth['spf']}  DKIM={r.auth['dkim']}  DMARC={r.auth['dmarc']}  "
              f"links={len(r.urls)}  attachments={len(r.attachments)}")
        print(f"Verdict: {verdict}  (risk score {r.score})")
        for f in sorted(r.findings, key=lambda f: -f.points):
            print(f"  +{f.points:>2}  {f.check}: {f.detail}")
        if vt:
            print("  VirusTotal:")
            for k, v in vt.items():
                print(f"    {k[:70]}: {v}")
        results.append({**asdict(r), "score": r.score, "verdict": r.verdict, "virustotal": vt})
        worst = max(worst, r.score)
        if args.report and len(args.emails) == 1:
            Path(args.report).write_text(to_markdown(r, vt), encoding="utf-8")
            print(f"\nReport written to {args.report}")

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(results, indent=2), encoding="utf-8")
        print(f"Results written to {args.json_out}")
    return 2 if worst >= 60 else (1 if worst >= 25 else 0)


if __name__ == "__main__":
    raise SystemExit(main())
