"""WhatWeb brief output -> technology fingerprint on the HTTP service.

Line shape: `http://10.0.0.5:8080 [200 OK] Apache[2.4.41], Title[Shop], WordPress[5.8]`
Only plugin names and short, plain values are kept; Title/Email/Cookies and
other free text are dropped (untrusted and not useful for the next step).
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from .nxc import _ANSI
from .store import Engagement

_LINE = re.compile(r"^(https?://[^\s\[\]]{1,300})\s+\[(\d{3})[^\]]{0,40}\]\s*(.*)$")
_PLUGIN = re.compile(r"([A-Za-z][A-Za-z0-9 ._-]{0,40}?)((?:\[[^\]]{0,200}\])*)(?:,\s*|$)")
_VALUE = re.compile(r"^[A-Za-z0-9 ._/()+:-]{1,60}$")
# free text, network identity or noise: never stored
_DROP = {"title", "email", "country", "ip", "cookies", "httponly", "uncommonheaders", "meta-author",
         "script", "x-frame-options", "x-xss-protection", "strict-transport-security", "html5",
         "redirectlocation", "meta-refresh-redirect", "frame", "passwordfield", "x-ua-compatible", "via-proxy"}
# CMS with a dedicated note in Pentest-Note
CMS_NOTES = {"WordPress": "02-Web/CMS/WordPress.md", "Drupal": "02-Web/CMS/Drupal.md"}
# names worth calling out in the import summary
CMS = {"wordpress": "WordPress", "drupal": "Drupal", "joomla": "Joomla", "tomcat": "Tomcat",
       "jenkins": "Jenkins", "gitlab": "GitLab", "splunk": "Splunk", "prtg": "PRTG"}


def tech_lines(svc, limit: int = 12) -> list[str]:
    """Fingerprint facts for reports: WhatWeb technologies, then the WPScan summary."""
    out = []
    ww = [ln for ln in svc.scripts.get("whatweb", "").splitlines() if ln]
    if ww:
        out.append("WhatWeb:" + "、".join(ww[:limit]) + ("…" if len(ww) > limit else ""))
    wp = [ln for ln in svc.scripts.get("wpscan", "").splitlines() if ln]
    if wp:
        out.append("WPScan:" + "、".join(wp[:limit]) + ("…" if len(wp) > limit else ""))
    return out


def parse(text: str) -> list[dict]:
    """[{url, status, tech: [(name, value)]}]"""
    out = []
    for raw in text.splitlines():
        m = _LINE.match(_ANSI.sub("", raw).strip())
        if not m:
            continue
        tech, rest, pos = [], m.group(3), 0
        while pos < len(rest):
            pm = _PLUGIN.match(rest, pos)
            if not pm or pm.end() == pos:
                break
            pos = pm.end()
            groups = re.findall(r"\[([^\]]*)\]", pm.group(2))
            name, val = pm.group(1).strip(), (groups[-1] if groups else "").strip()
            if not name or name.lower() in _DROP:
                continue
            if val and not _VALUE.match(val):
                val = ""
            if (name, val) not in tech:
                tech.append((name, val))
        out.append({"url": m.group(1), "status": int(m.group(2)), "tech": tech[:40]})
    return out


def looks_like(text: str) -> bool:
    rows = parse("\n".join(text.splitlines()[:300]))  # a sample is enough to decide
    return bool(rows) and any(t for r in rows for t in r["tech"])


def merge(eng: Engagement, rows: list[dict]) -> dict:
    st = {"attached": 0, "skipped_scope": 0, "unknown": [], "cms": []}
    for r in rows:
        try:
            u = urlsplit(r["url"])
            host, port = (u.hostname or "").lower(), u.port or (443 if u.scheme == "https" else 80)
        except ValueError:
            st["skipped_scope"] += 1
            continue
        if not host or not eng.in_scope(host):
            st["skipped_scope"] += 1
            continue
        ip = host if eng.host(host) else next((h.ip for h in eng.hosts if host in (n.lower() for n in h.hostnames)), None)
        svc = eng.host(ip).service(port) if ip else None
        if svc is None:
            if f"{host}:{port}" not in st["unknown"]:
                st["unknown"].append(f"{host}:{port}")
            continue
        lines = [f"{n} {v}".strip() for n, v in r["tech"]]
        old = svc.scripts.get("whatweb", "").splitlines()
        svc.scripts["whatweb"] = "\n".join(old + [ln for ln in lines if ln not in old])
        st["attached"] += 1
        for n, _v in r["tech"]:
            label = CMS.get(n.lower())
            if label and label not in st["cms"]:
                st["cms"].append(label)
    return st
