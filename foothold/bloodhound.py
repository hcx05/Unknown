"""BloodHound computers.json: enrich hosts already in the engagement.

BloodHound has no IP addresses, so a computer is only used when its name
matches a known host (FQDN or short name). Matching hosts get the OS (if
unknown), the FQDN as a hostname, and tags for notable properties.
"""

from __future__ import annotations

import json
import re

from .nxc import _ANSI
from .store import Engagement

_FQDN = re.compile(r"^(?=.{1,253}$)[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})*$")
HOST_TAGS = {"unconstraineddelegation": "unconstrained-delegation", "haslaps": "laps"}


def bh_type(text: str) -> str:
    data = json.loads(text)
    meta = data.get("meta") if isinstance(data, dict) and isinstance(data.get("meta"), dict) else {}
    return str(meta.get("type") or "users")


def parse_computers(text: str) -> list[dict]:
    data = json.loads(text)
    if not isinstance(data, dict) or not isinstance(data.get("data"), list):
        raise ValueError("不是 BloodHound JSON")
    out = []
    for obj in data["data"]:
        props = obj.get("Properties") if isinstance(obj, dict) else None
        if not isinstance(props, dict) or not isinstance(props.get("name"), str):
            continue
        name = props["name"].strip().rstrip(".").lower()
        if not _FQDN.match(name):
            continue
        os_ = props.get("operatingsystem")
        out.append({
            "name": name,
            "os": _ANSI.sub("", os_).strip()[:80] if isinstance(os_, str) else "",
            "tags": [tag for key, tag in HOST_TAGS.items() if props.get(key) is True],
            "enabled": props.get("enabled") is not False,
        })
    return out


def merge_computers(eng: Engagement, comps: list[dict]) -> dict:
    st = {"matched": 0, "unmatched": 0, "tags": 0}
    for comp in comps:
        short = comp["name"].split(".")[0]
        host = None
        for h in eng.hosts:
            names = {n.lower() for n in h.hostnames}
            if comp["name"] in names or short in names or short in {n.split(".")[0] for n in names}:
                host = h
                break
        if host is None or not eng.in_scope(host.ip):
            st["unmatched"] += 1
            continue
        st["matched"] += 1
        if "." in comp["name"] and comp["name"] not in (n.lower() for n in host.hostnames):
            host.hostnames.append(comp["name"])
        if comp["os"] and not host.os:
            host.os = comp["os"]
        for t in comp["tags"]:
            if t not in host.tags:
                host.tags.append(t)
                st["tags"] += 1
    return st
