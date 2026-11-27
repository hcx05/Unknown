"""Import web content-discovery output (feroxbuster, gobuster dir, ffuf JSON)
and turn interesting paths into hints that point at the user's notes.

Discovered paths are untrusted strings: stored as text, never fetched.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from .store import Engagement

MAX_PATHS_PER_SERVICE = 500


@dataclass(frozen=True)
class Hit:
    url: str
    status: int
    size: int = -1


# ---------------- parsers ----------------

_FEROX = re.compile(r"^(\d{3})\s+\w+\s+\S+\s+\S+\s+(\d+)c\s+(https?://\S+)")
_GOBUSTER = re.compile(r"^(/\S*)\s+\(Status:\s*(\d{3})\)(?:\s+\[Size:\s*(\d+)\])?")


def parse_ferox(text: str) -> list[Hit]:
    out = []
    for line in text.splitlines():
        m = _FEROX.match(line.strip())
        if m:
            out.append(Hit(url=m.group(3), status=int(m.group(1)), size=int(m.group(2))))
    return out


def parse_gobuster(text: str, base: str) -> list[Hit]:
    base = base.rstrip("/")
    out = []
    for line in text.splitlines():
        m = _GOBUSTER.match(line.strip())
        if m:
            out.append(Hit(url=base + m.group(1), status=int(m.group(2)), size=int(m.group(3) or -1)))
    return out


def parse_ffuf_json(text: str) -> list[Hit]:
    data = json.loads(text)
    out = []
    results = data.get("results", []) if isinstance(data, dict) else []
    for r in results if isinstance(results, list) else []:
        if not isinstance(r, dict):
            continue
        url = r.get("url")
        try:
            status, size = int(r.get("status", 0)), int(r.get("length", -1))
        except (TypeError, ValueError):
            continue  # one malformed record must not drop the rest
        if isinstance(url, str) and url.startswith(("http://", "https://")):
            out.append(Hit(url=url, status=status, size=size))
    return out


_VHOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+$")


def parse_ffuf_vhosts(text: str) -> list[tuple[str, int, str]]:
    """[(target host, port, vhost)] from an ffuf JSON run that fuzzed the Host
    header (`-H "Host: FUZZ.example.htb"`). Empty for ordinary path fuzzing."""
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        return []
    cmd = data.get("commandline") if isinstance(data.get("commandline"), str) else ""
    fuzz_host = bool(re.search(r"(?i)host:\s*\S*FUZZ", cmd))
    out = []
    for r in data["results"]:
        if not isinstance(r, dict) or not isinstance(r.get("url"), str) or not isinstance(r.get("host"), str):
            continue
        try:
            u = urlsplit(r["url"])
            target, port = u.hostname or "", u.port or (443 if u.scheme == "https" else 80)
        except ValueError:
            continue
        vhost = r["host"].split(":")[0].strip().lower().rstrip(".")
        if (fuzz_host or vhost != target.lower()) and _VHOST_RE.match(vhost) and vhost != target.lower():
            if (target, port, vhost) not in out:
                out.append((target, port, vhost))
    return out


_GOBUSTER_VHOST = re.compile(r"^Found:\s+([A-Za-z0-9.-]{1,253}?)(?::\d{1,5})?\s+Status:\s*(\d{3})")


def parse_gobuster_vhosts(text: str, base: str | None) -> list[tuple[str, int, str]]:
    """`gobuster vhost` lines ("Found: admin.example.htb Status: 200 [Size: 0]");
    the target comes from --url because gobuster does not print it per line."""
    names = []
    for raw in text.splitlines():
        m = _GOBUSTER_VHOST.match(raw.strip())
        if m and _VHOST_RE.match(m.group(1).lower()) and m.group(1).lower() not in names:
            names.append(m.group(1).lower())
    if not names:
        return []
    if not base:
        raise ValueError("gobuster vhost 輸出沒有目標資訊,請加 --url http://<IP>:<port>")
    u = urlsplit(base)
    target, port = u.hostname or "", u.port or (443 if u.scheme == "https" else 80)
    return [(target, port, n) for n in names]


def merge_vhosts(eng: Engagement, rows: list[tuple[str, int, str]]) -> dict:
    st = {"added": 0, "skipped_scope": 0, "unknown_host": set(), "names": []}
    for target, _port, vhost in rows:
        if not eng.in_scope(target):
            st["skipped_scope"] += 1
            continue
        ip = _resolve_host(eng, target)
        if ip is None:
            st["unknown_host"].add(target)
            continue
        h = eng.host(ip)
        if vhost not in h.hostnames:
            h.hostnames.append(vhost)
            st["added"] += 1
            st["names"].append(vhost)
    return st


def parse(text: str, base: str | None = None) -> tuple[str, list[Hit]]:
    """Auto-detect the format. Returns (format name, hits)."""
    stripped = text.lstrip()
    if stripped.startswith("{"):
        return "ffuf", parse_ffuf_json(text)
    ferox = parse_ferox(text)
    if ferox:
        return "feroxbuster", ferox
    if _GOBUSTER.search(text) or any(_GOBUSTER.match(l.strip()) for l in text.splitlines()):
        if not base:
            raise ValueError("gobuster 輸出沒有主機資訊,請加 --url http://<host>:<port>")
        return "gobuster", parse_gobuster(text, base)
    raise ValueError("看不出格式;支援 feroxbuster、gobuster dir、ffuf -of json")


# ---------------- merge ----------------


def _resolve_host(eng: Engagement, netloc_host: str) -> str | None:
    if eng.host(netloc_host):
        return netloc_host
    for h in eng.hosts:
        if netloc_host.lower() in (n.lower() for n in h.hostnames):
            return h.ip
    return None


def merge(eng: Engagement, hits: list[Hit]) -> dict:
    stats = {"added": 0, "skipped_scope": 0, "unknown_host": set()}
    for hit in hits:
        if re.search(r"[\x00-\x1f\x7f]", hit.url):  # escape/control chars: never echo to the terminal
            stats["skipped_scope"] += 1
            continue
        try:
            u = urlsplit(hit.url)
            host = u.hostname or ""
            explicit_port = u.port
        except ValueError:  # malformed URL / port out of range in tool output
            stats["skipped_scope"] += 1
            continue
        if not eng.in_scope(host):
            stats["skipped_scope"] += 1
            continue
        ip = _resolve_host(eng, host)
        if ip is None:
            stats["unknown_host"].add(host)
            continue
        port = explicit_port or (443 if u.scheme == "https" else 80)
        svc = eng.host(ip).service(port)
        if svc is None:
            stats["unknown_host"].add(f"{host}:{port}")
            continue
        path = u.path or "/"
        if u.query:
            path += "?" + u.query
        entry = {"path": path, "status": hit.status, "size": hit.size, "vhost": host if host != ip else ""}
        if any(p["path"] == path and p.get("vhost", "") == entry["vhost"] for p in svc.paths):
            continue
        if len(svc.paths) >= MAX_PATHS_PER_SERVICE:
            continue
        svc.paths.append(entry)
        stats["added"] += 1
    stats["unknown_host"] = sorted(stats["unknown_host"])
    return stats


# ---------------- hints ----------------

# (regex on path, hint text, note path within Pentest-Note)
PATH_HINTS: tuple[tuple[str, str, str], ...] = (
    (r"/\.git(/|$)", "發現 .git:原始碼外洩候選", "02-Web/Vulnerabilities/Git-Exposure.md"),
    (r"/wp-(admin|content|login|includes)", "WordPress 站台", "02-Web/CMS/WordPress.md"),
    (r"/(core/|sites/default|user/login)", "Drupal 特徵路徑", "02-Web/CMS/Drupal.md"),
    (r"/(api|graphql|swagger|openapi)(/|\.|$)", "API 端點:列舉路由與參數", "02-Web/Fundamentals/API-Enumeration.md"),
    (r"upload", "上傳功能:檢查副檔名與內容過濾", "02-Web/Vulnerabilities/File-Upload/File-Upload-Overview.md"),
    (r"[?&](file|page|path|include|template|lang)=", "檔案類參數:路徑遍歷/包含候選", "02-Web/Vulnerabilities/File-Inclusion/Path-Traversal.md"),
    (r"\.(bak|old|swp|zip|tar|gz|sql)$|~$", "備份/封存檔:可能含原始碼或帳密", "02-Web/README.md"),
    (r"/(admin|manager|login|dashboard)(/|$)", "管理/登入入口", "02-Web/README.md"),
)
_COMPILED = tuple((re.compile(p, re.I), t, n) for p, t, n in PATH_HINTS)


def hints(eng: Engagement) -> list[tuple[str, str, str, str]]:
    """[(host:port, path, hint text, note)] for interesting, reachable paths."""
    out = []
    for h in eng.hosts:
        for s in h.services:
            for p in s.paths:
                if p.get("status", 0) in (404,) or p.get("status", 0) >= 500:
                    continue
                for rx, text, note in _COMPILED:
                    if rx.search(p["path"]):
                        out.append((f"{h.ip}:{s.port}", p["path"], text, note))
                        break
    return out
