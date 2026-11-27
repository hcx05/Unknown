"""Nuclei JSONL output (`-jsonl` / `-json-export`): results are attached to the
matching service and proposed as findings by `observe` (info-level results are
kept but not proposed).

Untrusted text: template ids, names and URLs are validated and clipped.
"""

from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from .store import Engagement

SEVERITIES = ("critical", "high", "medium", "low", "info")
_ID = re.compile(r"^[A-Za-z0-9._:-]{1,120}$")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
MAX_TEXT = 8000


def _rows(text: str) -> list[dict]:
    t = text.strip()
    if t.startswith("["):  # -json-export writes a JSON array
        data = json.loads(t)
        return [x for x in data if isinstance(x, dict)] if isinstance(data, list) else []
    out = []
    for line in t.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def parse(text: str) -> list[dict]:
    """[{id, name, severity, ip, port, url}]."""
    out = []
    for r in _rows(text):
        tid = r.get("template-id") or r.get("templateID")
        info = r.get("info") if isinstance(r.get("info"), dict) else {}
        if not isinstance(tid, str) or not _ID.match(tid):
            continue
        sev = str(info.get("severity", "info")).lower()
        sev = sev if sev in SEVERITIES else "info"
        name = info.get("name") if isinstance(info.get("name"), str) else tid
        name = _CTRL.sub(" ", name)[:120]
        where = r.get("matched-at") or r.get("matched") or r.get("host") or ""
        where = _CTRL.sub("", where)[:300] if isinstance(where, str) else ""
        target = where if "://" in where else "tcp://" + where
        try:
            u = urlsplit(target)
            host, port = u.hostname or "", u.port
        except ValueError:
            continue
        if port is None:
            port = {"https": 443, "http": 80}.get(u.scheme)
        ip = r.get("ip") if isinstance(r.get("ip"), str) else host
        out.append({"id": tid, "name": name, "severity": sev, "ip": ip, "host": host, "port": port, "url": where})
    return out


def looks_like(text: str) -> bool:
    head = text.lstrip()[:3000]
    return head.startswith(("{", "[")) and ('"template-id"' in head or '"templateID"' in head)


def merge(eng: Engagement, rows: list[dict]) -> dict:
    st = {"added": 0, "skipped_scope": 0, "unknown": 0}
    for r in rows:
        ip = r["ip"]
        if not eng.in_scope(ip):
            st["skipped_scope"] += 1
            continue
        h = eng.host(ip) or next((x for x in eng.hosts if r["host"].lower() in (n.lower() for n in x.hostnames)), None)
        svc = h.service(r["port"]) if h and r["port"] else None
        if svc is None:
            st["unknown"] += 1
            continue
        # fields come from JSON: drop control characters (incl. tab/newline, our separators)
        line = "\t".join(re.sub(r"[\x00-\x1f\x7f]", " ", str(r[k])) for k in ("severity", "id", "name", "url"))
        cur = svc.scripts.get("nuclei", "")
        lines = cur.splitlines() if cur else []
        if any(l.split("\t")[1:2] == [r["id"]] and l.split("\t")[3:4] == [r["url"]] for l in lines):
            continue
        if len(cur) + len(line) >= MAX_TEXT:
            continue
        lines.append(line)
        svc.scripts["nuclei"] = "\n".join(lines)
        st["added"] += 1
    return st


def results(svc) -> list[tuple[str, str, str, str]]:
    out = []
    for l in (svc.scripts or {}).get("nuclei", "").splitlines():
        p = l.split("\t")
        if len(p) == 4:
            out.append((p[0], p[1], p[2], p[3]))
    return out
