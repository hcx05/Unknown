"""WPScan output (console text or `--format json`) -> WordPress summary on the
HTTP service, enumerated users, and valid logins from a password attack.

Everything here is untrusted tool output: slugs, versions and names are
validated against narrow patterns before being stored, and nothing is fetched.
"""

from __future__ import annotations

import ipaddress
import json
import re
from urllib.parse import urlsplit

from . import users
from .nxc import _ANSI
from .store import Credential, Engagement

_SLUG = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}$")
_VER = re.compile(r"^[0-9][0-9A-Za-z.+-]{0,30}$")
_URL = re.compile(r"^\[\+\]\s+URL:\s+(https?://\S{1,300}?)/?(?:\s+\[(\d{1,3}(?:\.\d{1,3}){3})\])?\s*$")
_CORE = re.compile(r"^\[\+\]\s+WordPress version\s+(\S{1,32})\s+identified(?:\s+\((Insecure|Latest|Outdated)\b)?", re.I)
_THEME = re.compile(r"^\[\+\]\s+WordPress theme in use:\s+(\S{1,100})")
_ITEM = re.compile(r"^\[\+\]\s+([a-z0-9][a-z0-9._-]{0,99})\s*$")
_VERSION = re.compile(r"^\|\s+Version:\s+(\S{1,32})")
_VULNS = re.compile(r"^\|\s+\[!\]\s+(\d{1,4})\s+vulnerabilit(?:y|ies)\s+identified", re.I)
_COMBO = re.compile(r"^\|\s+Username:\s+(\S{1,64}),\s+Password:\s?(.{0,300})$")
_SUCCESS = re.compile(r"^\[SUCCESS\]\s+-\s+(\S{1,64})\s+/\s+(.{0,300})$")
_SECTION = re.compile(r"^\[i\]\s+(Plugin|Theme|User|Config Backup|Db Export|Medias?)\(?s?\)?", re.I)
_LISTING = re.compile(r"(?i)upload directory has listing enabled")
_XMLRPC = re.compile(r"(?i)xml-rpc seems to be enabled")


def _empty() -> dict:
    return {"url": "", "ip": "", "core": "", "core_status": "", "theme": "", "plugins": {}, "themes": {},
            "users": [], "combos": [], "listing": False, "xmlrpc": False}


def looks_like(text: str) -> bool:
    head = text.lstrip()[:4000]
    if head.startswith("{"):
        return '"target_url"' in text[:20000] and ('"plugins"' in text or '"version"' in text or '"users"' in text)
    return "WordPress" in text and bool(re.search(r"(?m)^\[\+\]\s+URL:\s+https?://", text))


def _ok_ver(v) -> str:
    return v if isinstance(v, str) and _VER.match(v) else ""


def parse_json(text: str) -> dict:
    out = _empty()
    try:
        d = json.loads(text)
    except ValueError:
        return out
    if not isinstance(d, dict):
        return out
    url = str(d.get("target_url") or "")[:300]
    out["url"] = url if re.fullmatch(r"https?://[^\x00-\x20\x7f]{1,292}", url) else ""
    ip = d.get("target_ip")
    if isinstance(ip, str):
        try:
            out["ip"] = str(ipaddress.ip_address(ip))
        except ValueError:
            pass
    v = d.get("version")
    if isinstance(v, dict):
        out["core"] = _ok_ver(v.get("number"))
        st = v.get("status")
        out["core_status"] = st if st in ("insecure", "latest", "outdated") else ""
    mt = d.get("main_theme")
    if isinstance(mt, dict) and isinstance(mt.get("slug"), str) and _SLUG.match(mt["slug"]):
        out["theme"] = mt["slug"]
    for key in ("plugins", "themes"):
        items = d.get(key)
        if not isinstance(items, dict):
            continue
        for slug, info in list(items.items())[:200]:
            if not (isinstance(slug, str) and _SLUG.match(slug)):
                continue
            info = info if isinstance(info, dict) else {}
            ver = info.get("version")
            vulns = info.get("vulnerabilities")
            out[key][slug] = {"version": _ok_ver(ver.get("number")) if isinstance(ver, dict) else "",
                              "vulns": len(vulns) if isinstance(vulns, list) else 0}
    us = d.get("users")
    if isinstance(us, dict):
        out["users"] = [u for u in list(us)[:500] if isinstance(u, str) and users.valid(u)]
    pa = d.get("password_attack")
    if isinstance(pa, dict):
        for u, info in pa.items():
            pw = info.get("password") if isinstance(info, dict) else None
            if isinstance(u, str) and users.valid(u) and isinstance(pw, str) and len(pw) <= 300:
                out["combos"].append((u, pw))
    for f in d.get("interesting_findings") or []:
        if isinstance(f, dict):
            s = str(f.get("to_s") or "")
            out["listing"] |= bool(_LISTING.search(s))
            out["xmlrpc"] |= bool(_XMLRPC.search(s))
    return out


def parse_text(text: str) -> dict:
    out = _empty()
    section, current = "", None
    for raw in text.splitlines():
        line = _ANSI.sub("", raw).strip()
        if not line:
            continue
        m = _URL.match(line)
        if m and not out["url"]:
            out["url"], out["ip"] = m.group(1), m.group(2) or ""
            continue
        if _LISTING.search(line):
            out["listing"] = True
        if _XMLRPC.search(line):
            out["xmlrpc"] = True
        m = _CORE.match(line)
        if m:
            out["core"] = _ok_ver(m.group(1).rstrip("."))
            out["core_status"] = (m.group(2) or "").lower()
            section, current = "", None
            continue
        m = _THEME.match(line)
        if m:
            slug = m.group(1).lower()
            if _SLUG.match(slug):
                out["theme"] = slug
                current = out["themes"].setdefault(slug, {"version": "", "vulns": 0})
            section = ""
            continue
        m = _SECTION.match(line)
        if m:
            section = m.group(1).lower()
            current = None
            continue
        if line.startswith("[+]") and section in ("plugin", "theme", "user"):
            if line.startswith("[+] Finished") or line.startswith("[+] Performing"):
                section, current = "", None
                continue
            m = _ITEM.match(line)
            if not m:
                current = None
                continue
            name = m.group(1)
            if section == "user":
                if users.valid(name) and name not in out["users"]:
                    out["users"].append(name)
                current = None
            else:
                current = out["plugins" if section == "plugin" else "themes"].setdefault(name, {"version": "", "vulns": 0})
            continue
        if current is not None:
            m = _VERSION.match(line)
            if m and not current["version"]:
                current["version"] = _ok_ver(m.group(1))
            m = _VULNS.match(line)
            if m:
                current["vulns"] = int(m.group(1))
        m = _COMBO.match(line) or _SUCCESS.match(line)
        if m and users.valid(m.group(1)) and (m.group(1), m.group(2)) not in out["combos"]:
            out["combos"].append((m.group(1), m.group(2)))
    return out


def parse(text: str) -> dict:
    return parse_json(text) if text.lstrip().startswith("{") else parse_text(text)


def summary(p: dict) -> str:
    """Stored on the service as scripts["wpscan"] (one fact per line)."""
    lines = []
    if p["core"]:
        lines.append(f"core {p['core']}" + (f" ({p['core_status']})" if p["core_status"] else ""))
    if p["theme"]:
        lines.append(f"theme-in-use {p['theme']}")
    for key, label in (("plugins", "plugin"), ("themes", "theme")):
        for slug, info in sorted(p[key].items()):
            extra = f" {info['version']}" if info["version"] else ""
            extra += f" [{info['vulns']} known vulns]" if info["vulns"] else ""
            lines.append(f"{label} {slug}{extra}")
    if p["listing"]:
        lines.append("upload directory listing enabled")
    if p["xmlrpc"]:
        lines.append("xml-rpc enabled")
    return "\n".join(lines)


def merge(eng: Engagement, p: dict) -> dict:
    st = {"target": "", "attached": False, "users": 0, "new_creds": 0, "skipped_scope": False, "unknown": ""}
    try:
        u = urlsplit(p["url"])
        host, port = (u.hostname or "").lower(), u.port or (443 if u.scheme == "https" else 80)
    except ValueError:
        return st
    if not host:
        return st
    st["target"] = f"{host}:{port}"
    if not eng.in_scope(host) and not (p["ip"] and eng.in_scope(p["ip"])):
        st["skipped_scope"] = True
        return st
    ip = None
    if eng.host(host):
        ip = host
    elif p["ip"] and eng.host(p["ip"]):
        ip = p["ip"]
    else:
        for h in eng.hosts:
            if host in (n.lower() for n in h.hostnames):
                ip = h.ip
                break
    st["users"] = users.merge(eng, p["users"], "wpscan")
    if ip is None:
        st["unknown"] = host
        return st
    h = eng.host(ip)
    if host != ip and re.fullmatch(r"[a-z0-9.-]{1,253}", host) and host not in (n.lower() for n in h.hostnames):
        h.hostnames.append(host)
    svc = h.service(port)
    text = summary(p)
    if svc is not None and text:
        svc.scripts["wpscan"] = text
        st["attached"] = True
    for user, pw in p["combos"]:
        before = len(eng.creds)
        c = eng.add_cred(Credential(user=user, secret=pw, kind="password", source="wpscan"))
        st["new_creds"] += len(eng.creds) - before
        where = f"{ip}:wordpress"
        if where not in c.valid_on:
            c.valid_on.append(where)
    return st
