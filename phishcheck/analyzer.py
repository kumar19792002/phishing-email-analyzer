"""Analyze a saved email (.eml) for common phishing signs.

Everything here uses only the Python standard library.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse

BRANDS = ["paypal", "microsoft", "office365", "outlook", "apple", "amazon", "google", "netflix",
          "docusign", "dropbox", "linkedin", "chase", "wellsfargo", "bankofamerica", "citibank",
          "fedex", "ups", "usps", "dhl", "irs", "zoom", "adobe", "instagram", "facebook"]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rb.gy",
              "cutt.ly", "shorturl.at", "tiny.cc", "rebrand.ly"}
RISKY_TLDS = {"zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "work",
              "support", "rest", "cam", "lol"}
RISKY_EXTENSIONS = {"exe", "scr", "js", "jse", "vbs", "vbe", "wsf", "bat", "cmd", "ps1", "hta",
                    "lnk", "iso", "img", "msi", "jar", "html", "htm", "shtml", "svg", "one",
                    "docm", "xlsm", "pptm", "xlam"}
URGENT_PHRASES = ["urgent", "immediately", "verify your account", "account will be suspended",
                  "suspended", "unusual activity", "confirm your identity", "password expires",
                  "password will expire", "final notice", "action required", "within 24 hours",
                  "wire transfer", "gift card", "invoice attached", "payment failed",
                  "update your payment", "click here", "login to keep", "reactivate"]
DIGIT_SWAPS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"})
INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
URL_RE = re.compile(r"""https?://[^\s<>"'\)\]]+""", re.IGNORECASE)


@dataclass
class Finding:
    check: str
    detail: str
    points: int
    severity: str  # info / low / medium / high


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str
    risky: bool


@dataclass
class Report:
    file: str
    subject: str
    from_display: str
    from_address: str
    reply_to: str
    return_path: str
    date: str
    auth: dict
    received_hops: int
    origin_ip: str
    urls: list[str]
    attachments: list[Attachment]
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        return sum(f.points for f in self.findings)

    @property
    def verdict(self) -> str:
        if self.score >= 60:
            return "LIKELY PHISHING"
        if self.score >= 25:
            return "SUSPICIOUS"
        return "PROBABLY SAFE"


class _LinkParser(HTMLParser):
    """Collect <a href> targets together with the visible link text."""

    def __init__(self):
        super().__init__()
        self.links: list[tuple[str, str]] = []
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


def domain_of(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower().strip(" >") if "@" in address else ""


def registered_domain(host: str) -> str:
    """Rough 'example.co.uk' style registered domain without external libraries."""
    host = host.lower().strip(".")
    parts = host.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "ac", "gov", "org"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def lookalike_brand(domain: str) -> str | None:
    """Return the brand a domain seems to imitate, e.g. 'paypa1-support.example' -> 'paypal'."""
    if not domain:
        return None
    label = registered_domain(domain).split(".")[0]
    normalized = label.translate(DIGIT_SWAPS).replace("rn", "m")
    for brand in BRANDS:
        if label == brand:
            return None  # the real brand domain (still subject to SPF/DKIM checks)
        if brand in normalized and label != brand:
            return brand
        if len(label) >= 4 and levenshtein(normalized, brand) <= 1:
            return brand
    return None


def parse_auth_results(msg: EmailMessage) -> dict:
    text = " ".join(str(v) for v in msg.get_all("Authentication-Results", []) or [])
    result = {}
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}=(\w+)", text, re.IGNORECASE)
        result[mech] = m.group(1).lower() if m else "none"
    if result["spf"] == "none":
        rs = str(msg.get("Received-SPF", ""))
        m = re.match(r"\s*(\w+)", rs)
        if m:
            result["spf"] = m.group(1).lower()
    return result


def origin_ip(msg: EmailMessage) -> tuple[int, str]:
    hops = [str(h) for h in msg.get_all("Received", []) or []]
    ips = []
    for h in hops:
        for cand in re.findall(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]", h):
            try:
                ip = ipaddress.ip_address(cand)
            except ValueError:
                continue
            if not (ip.is_loopback or any(ip in n for n in INTERNAL_NETS)):
                ips.append(cand)
    # The last Received header is the first hop (closest to the sender).
    return len(hops), (ips[-1] if ips else "")


def collect_urls(msg: EmailMessage) -> tuple[list[str], list[tuple[str, str]]]:
    urls: list[str] = []
    anchors: list[tuple[str, str]] = []
    for part in msg.walk():
        ctype = part.get_content_type()
        if part.is_multipart() or part.get_filename():
            continue
        if ctype not in ("text/plain", "text/html"):
            continue
        try:
            body = part.get_content()
        except (LookupError, ValueError):
            body = part.get_payload(decode=True).decode("utf-8", "replace")
        urls += URL_RE.findall(body)
        if ctype == "text/html":
            lp = _LinkParser()
            lp.feed(body)
            anchors += lp.links
            urls += [h for h, _ in lp.links if h and h.lower().startswith("http")]
    seen, unique = set(), []
    for u in urls:
        u = u.rstrip(".,;")
        if u not in seen:
            seen.add(u)
            unique.append(u)
    return unique, anchors


def body_text(msg: EmailMessage) -> str:
    chunks = []
    for part in msg.walk():
        if part.get_content_type() in ("text/plain", "text/html") and not part.get_filename():
            try:
                chunks.append(part.get_content())
            except (LookupError, ValueError):
                pass
    return re.sub(r"<[^>]+>", " ", " ".join(chunks)).lower()


def collect_attachments(msg: EmailMessage) -> list[Attachment]:
    out = []
    for part in msg.iter_attachments():
        name = part.get_filename() or "(no name)"
        data = part.get_payload(decode=True) or b""
        exts = name.lower().split(".")[1:]
        risky = bool(exts) and (exts[-1] in RISKY_EXTENSIONS or
                                (len(exts) >= 2 and exts[-2] in ("pdf", "doc", "docx", "xlsx", "jpg")))
        out.append(Attachment(name, part.get_content_type(), len(data),
                              hashlib.sha256(data).hexdigest(), risky))
    return out


def analyze(path: str | Path) -> Report:
    raw = Path(path).read_bytes()
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(raw)

    display, from_addr = parseaddr(str(msg.get("From", "")))
    reply_to = ", ".join(a for _, a in getaddresses([str(msg.get("Reply-To", ""))]) if a)
    return_path = parseaddr(str(msg.get("Return-Path", "")))[1]
    auth = parse_auth_results(msg)
    hops, ip = origin_ip(msg)
    urls, anchors = collect_urls(msg)
    attachments = collect_attachments(msg)

    r = Report(file=str(path), subject=str(msg.get("Subject", "")), from_display=display,
               from_address=from_addr, reply_to=reply_to, return_path=return_path,
               date=str(msg.get("Date", "")), auth=auth, received_hops=hops, origin_ip=ip,
               urls=urls, attachments=attachments)
    add = r.findings.append
    from_dom = domain_of(from_addr)
    from_reg = registered_domain(from_dom) if from_dom else ""

    # 1. Sender authentication
    if auth["spf"] in ("fail", "softfail"):
        add(Finding("SPF", f"SPF result is '{auth['spf']}': the sending server is not "
                           f"authorized for {from_dom}.", 20, "high"))
    elif auth["spf"] in ("none", "neutral", "temperror", "permerror"):
        add(Finding("SPF", f"SPF result is '{auth['spf']}' (no clear pass).", 5, "low"))
    if auth["dkim"] == "fail":
        add(Finding("DKIM", "DKIM signature failed: the message may have been altered "
                            "or forged.", 15, "high"))
    elif auth["dkim"] == "none":
        add(Finding("DKIM", "No DKIM signature.", 5, "low"))
    if auth["dmarc"] == "fail":
        add(Finding("DMARC", f"DMARC failed for {from_dom}.", 20, "high"))

    # 2. Sender identity tricks
    brand = lookalike_brand(from_dom)
    if brand:
        add(Finding("Lookalike domain", f"Sender domain '{from_dom}' imitates '{brand}'.",
                    30, "high"))
    if from_dom.startswith("xn--") or ".xn--" in from_dom:
        add(Finding("Punycode domain", f"Sender domain '{from_dom}' uses punycode, often "
                                       f"used to fake look-alike letters.", 20, "high"))
    if display:
        shown = re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", display)
        if shown and registered_domain(domain_of(shown.group(0))) != from_reg:
            add(Finding("Display-name spoofing", f"Display name shows '{shown.group(0)}' but "
                                                 f"the real sender is {from_addr}.", 25, "high"))
        else:
            for b in BRANDS:
                if b in display.lower().replace(" ", "") and b not in from_reg:
                    add(Finding("Display-name spoofing", f"Display name says '{display}' but "
                                f"the email comes from {from_dom}.", 15, "medium"))
                    break
    if reply_to and registered_domain(domain_of(reply_to)) != from_reg:
        add(Finding("Reply-To mismatch", f"Replies go to {reply_to}, not to the sender's "
                                         f"domain {from_dom}.", 15, "medium"))
    if return_path and registered_domain(domain_of(return_path)) != from_reg:
        add(Finding("Return-Path mismatch", f"Bounce address {return_path} is a different "
                                            f"domain from {from_dom}.", 5, "low"))

    # 3. Links
    for u in urls:
        host = (urlparse(u).hostname or "").lower()
        if not host:
            continue
        try:
            ipaddress.ip_address(host)
            add(Finding("IP-address link", f"Link points to a raw IP address: {u}", 20, "high"))
            continue
        except ValueError:
            pass
        if host in SHORTENERS:
            add(Finding("Shortened link", f"Link uses a URL shortener that hides the real "
                                          f"destination: {u}", 10, "medium"))
        if host.split(".")[-1] in RISKY_TLDS:
            add(Finding("Risky domain ending", f"Link uses a domain ending often abused in "
                                               f"phishing: {host}", 10, "medium"))
        if "xn--" in host:
            add(Finding("Punycode link", f"Link host uses punycode: {host}", 15, "high"))
        lb = lookalike_brand(host)
        if lb:
            add(Finding("Lookalike link", f"Link host '{host}' imitates '{lb}'.", 25, "high"))
        if "@" in urlparse(u).netloc:
            add(Finding("Obfuscated link", f"Link contains '@' to hide the real host: {u}",
                        15, "high"))
    for href, text in anchors:
        shown = URL_RE.search(text) or re.search(r"\b[\w-]+\.(com|net|org|edu|gov)\b", text)
        if shown and href.lower().startswith("http"):
            shown_host = urlparse(shown.group(0) if "://" in shown.group(0)
                                  else "http://" + shown.group(0)).hostname or ""
            real_host = urlparse(href).hostname or ""
            if shown_host and registered_domain(shown_host) != registered_domain(real_host):
                add(Finding("Link text mismatch", f"Link text shows '{text}' but goes to "
                                                  f"{real_host}.", 25, "high"))

    # 4. Attachments
    for a in attachments:
        if a.risky:
            add(Finding("Risky attachment", f"'{a.filename}' is a file type often used to "
                                            f"deliver malware.", 25, "high"))

    # 5. Pressure language
    text = (r.subject + " " + body_text(msg)).lower()
    hits = [p for p in URGENT_PHRASES if p in text]
    if hits:
        pts = min(15, 5 * len(hits))
        add(Finding("Urgent language", "Uses pressure phrases: " + ", ".join(hits[:5]), pts,
                    "medium" if pts >= 10 else "low"))

    return r
