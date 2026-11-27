"""enum4linux-ng JSON output (`-oJ file`): users, shares, password policy.

Parsed defensively: unknown or malformed parts are skipped. Values are
untrusted strings and validated like the other importers.
"""

from __future__ import annotations

import json
import re

from . import users
from .nxc import ANON, add_shares
from .store import Engagement

_SHARE_RE = re.compile(r"^[^\x00-\x1f\x7f\t]{1,80}$")
# membership in any of these means the account is privileged (tag as admincount)
PRIV_GROUPS = {"domain admins", "enterprise admins", "administrators",
               "schema admins", "backup operators", "account operators"}


def looks_like(text: str) -> bool:
    head = text.lstrip()[:4000]
    return head.startswith("{") and '"target"' in text[:200000] and any(
        k in text for k in ('"users"', '"shares"', '"policy"'))


def _int(v):
    if isinstance(v, int):
        return v
    if isinstance(v, str) and v.strip().isdigit():
        return int(v.strip())
    if isinstance(v, str) and v.strip().lower() == "none":
        return 0
    return None


def parse(text: str) -> dict:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("不是 enum4linux-ng JSON")
    target = data.get("target") if isinstance(data.get("target"), dict) else {}
    creds = data.get("credentials") if isinstance(data.get("credentials"), dict) else {}
    who = creds.get("user") if isinstance(creds.get("user"), str) and creds.get("user") else ANON
    out = {"host": target.get("host", "") if isinstance(target.get("host"), str) else "",
           "users": [], "shares": [], "policy": {}}
    u = data.get("users")
    if isinstance(u, dict):
        for entry in u.values():
            if isinstance(entry, dict) and isinstance(entry.get("username"), str):
                desc = entry.get("description") if isinstance(entry.get("description"), str) else ""
                out["users"].append((entry["username"], ["desc-pw"] if users.desc_has_password(desc) else []))
    g = data.get("groups")
    if isinstance(g, dict):
        for info in g.values():
            if not isinstance(info, dict):
                continue
            gname = info.get("groupname") or info.get("name")
            if not isinstance(gname, str) or gname.strip().lower() not in PRIV_GROUPS:
                continue
            members = info.get("members")
            if isinstance(members, dict):
                members = list(members.values())
            if not isinstance(members, list):
                continue
            for mem in members:
                mname = mem if isinstance(mem, str) else (mem.get("username") or mem.get("name")) if isinstance(mem, dict) else None
                if isinstance(mname, str):
                    mname = mname.split("\\")[-1].strip()
                    if users.valid(mname) and not mname.endswith("$"):
                        out["users"].append((mname, ["admincount"]))
    s = data.get("shares")
    if isinstance(s, dict):
        for name, info in s.items():
            if not isinstance(name, str) or not _SHARE_RE.match(name) or not isinstance(info, dict):
                continue
            acc = info.get("access") if isinstance(info.get("access"), dict) else {}
            if str(acc.get("listing", "")).lower() == "ok":
                out["shares"].append((name, "READ", who))
    pol = data.get("policy")
    if isinstance(pol, dict):
        flat = {}
        for section in pol.values():
            if isinstance(section, dict):
                flat.update({str(k).lower(): v for k, v in section.items()})
        p = {}
        if _int(flat.get("minimum password length")) is not None:
            p["min_length"] = _int(flat["minimum password length"])
        if _int(flat.get("lockout threshold")) is not None:
            p["lockout_threshold"] = _int(flat["lockout threshold"])
        for src, key in (("lockout observation window", "lockout_reset"), ("lockout duration", "lockout_duration")):
            v = flat.get(src)
            if isinstance(v, str) and re.match(r"^[0-9A-Za-z ]{1,40}$", v.strip()):
                p[key] = v.strip()
        if isinstance(flat.get("domain_password_complex"), bool):
            p["complexity"] = flat["domain_password_complex"]
        out["policy"] = p
    return out


def merge(eng: Engagement, parsed: dict) -> dict:
    st = {"users": 0, "shares": 0, "policy": bool(parsed["policy"]), "out_of_scope": False}
    if parsed["host"] and not eng.in_scope(parsed["host"]):
        st["out_of_scope"] = True
        return st
    st["users"] = users.merge(eng, parsed["users"], "enum4linux-ng")
    if parsed["policy"]:
        eng.policy.update(parsed["policy"])
    h = eng.host(parsed["host"]) if parsed["host"] else None
    if h is not None and parsed["shares"]:
        st["shares"] = add_shares(h, parsed["shares"])
    return st
