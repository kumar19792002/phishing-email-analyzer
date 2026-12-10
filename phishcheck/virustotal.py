"""Optional VirusTotal lookups (free API key from virustotal.com, set VT_API_KEY).

Only hashes and URLs are looked up. Files are never uploaded.
"""
from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.request

API = "https://www.virustotal.com/api/v3"


def _get(path: str, key: str) -> dict | None:
    req = urllib.request.Request(f"{API}/{path}", headers={"x-apikey": key})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None  # VirusTotal has never seen it
        raise


def _stats(data: dict | None) -> str:
    if not data:
        return "not seen by VirusTotal"
    s = data["data"]["attributes"].get("last_analysis_stats", {})
    return f"{s.get('malicious', 0)} malicious, {s.get('suspicious', 0)} suspicious, " \
           f"{s.get('harmless', 0)} harmless"


def lookup(urls: list[str], hashes: list[str]) -> dict[str, str]:
    key = os.environ.get("VT_API_KEY")
    if not key:
        return {"error": "Set the VT_API_KEY environment variable to use --vt."}
    results = {}
    for u in urls[:4]:  # the free API allows 4 requests per minute
        uid = base64.urlsafe_b64encode(u.encode()).decode().strip("=")
        results[u] = _stats(_get(f"urls/{uid}", key))
    for h in hashes[: max(0, 4 - len(results))]:
        results[h] = _stats(_get(f"files/{h}", key))
    return results
