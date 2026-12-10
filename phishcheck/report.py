"""Markdown report for one analyzed email."""
from __future__ import annotations

from datetime import datetime

from .analyzer import Report

ADVICE = {
    "LIKELY PHISHING": [
        "Do not click links, open attachments or reply.",
        "Report it to the security team and delete it.",
        "If anyone clicked or entered a password, reset that password and enable MFA right away.",
        "Block the sender domain and the link domains at the email gateway.",
    ],
    "SUSPICIOUS": [
        "Do not click links until the sender is confirmed through another channel (phone, Teams).",
        "Forward it to the security team for review.",
    ],
    "PROBABLY SAFE": [
        "No strong phishing signs. Still be careful with unexpected links or attachments.",
    ],
}


def to_markdown(r: Report, vt: dict | None = None) -> str:
    lines = [
        "# Email Analysis Report",
        "",
        f"*Generated {datetime.now():%Y-%m-%d %H:%M}*",
        "",
        f"## Verdict: {r.verdict} (risk score {r.score})",
        "",
        "## Email details",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| From | {r.from_display} &lt;{r.from_address}&gt; |",
        f"| Reply-To | {r.reply_to or '-'} |",
        f"| Return-Path | {r.return_path or '-'} |",
        f"| Subject | {r.subject} |",
        f"| Date | {r.date} |",
        f"| SPF / DKIM / DMARC | {r.auth['spf']} / {r.auth['dkim']} / {r.auth['dmarc']} |",
        f"| Mail server hops | {r.received_hops} |",
        f"| Origin IP | {r.origin_ip or '-'} |",
        "",
        "## Findings",
        "",
    ]
    if r.findings:
        lines += ["| Points | Check | Detail |", "|---|---|---|"]
        lines += [f"| {f.points} | {f.check} | {f.detail} |"
                  for f in sorted(r.findings, key=lambda f: -f.points)]
    else:
        lines.append("No phishing indicators found.")
    lines += ["", "## Links found", ""]
    lines += [f"- `{u}`" for u in r.urls] or ["- none"]
    lines += ["", "## Attachments", ""]
    if r.attachments:
        lines += ["| File | Type | Size | SHA-256 | Risky type |", "|---|---|---|---|---|"]
        lines += [f"| {a.filename} | {a.content_type} | {a.size} B | `{a.sha256[:16]}...` | "
                  f"{'yes' if a.risky else 'no'} |" for a in r.attachments]
    else:
        lines.append("- none")
    if vt:
        lines += ["", "## VirusTotal", ""]
        lines += [f"- `{k}`: {v}" for k, v in vt.items()]
    lines += ["", "## What to do", ""]
    lines += [f"1. {s}" for s in ADVICE[r.verdict]]
    return "\n".join(lines) + "\n"
