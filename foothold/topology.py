"""Networks and pivots.

A pivot is a recorded fact: "from host X we can reach network N" (via some
tunnel the operator set up). Both X and N must be inside scope. Foothold uses
this to group hosts by network, to show how each network is reached, and to
nudge when an in-scope network has no hosts yet.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from .store import Engagement, ip_sort_key, now_iso

PIVOT_NOTE = "06-Lateral-Movement/Pivot-Networking.md"
REUSE_NOTE = "06-Lateral-Movement/Credential-Reuse.md"


def _net(s: str):
    try:
        return ipaddress.ip_network(s, strict=False)
    except ValueError:
        return None


def network_in_scope(eng: Engagement, cidr: str) -> bool:
    """True when every address of cidr is covered by one scope network."""
    n = _net(cidr)
    if n is None:
        return False
    for entry in eng.scope:
        s = _net(entry)
        if s is not None and s.version == n.version and n.subnet_of(s):
            return True
    return False


def add_pivot(eng: Engagement, host: str, cidr: str, via: str = "") -> dict:
    if eng.host(host) is None:
        raise ValueError(f"{host} 不是已知主機;先 import 或記錄它")
    if not eng.in_scope(host):
        raise ValueError(f"{host} 不在 scope 內")
    n = _net(cidr)
    if n is None:
        raise ValueError(f"不是合法網段:{cidr}")
    if not network_in_scope(eng, str(n)):
        raise ValueError(f"{n} 不完全在 scope 內;樞紐只能指向授權網段")
    for p in eng.pivots:
        if p["host"] == host and p["network"] == str(n):
            if via:
                p["via"] = via
            return p
    p = {"host": host, "network": str(n), "via": via, "added": now_iso()}
    eng.pivots.append(p)
    return p


def remove_pivot(eng: Engagement, host: str, cidr: str) -> bool:
    n = _net(cidr)
    key = str(n) if n else cidr
    before = len(eng.pivots)
    eng.pivots[:] = [p for p in eng.pivots if not (p["host"] == host and p["network"] == key)]
    return len(eng.pivots) != before


@dataclass
class Segment:
    network: str
    hosts: list = field(default_factory=list)
    via: list = field(default_factory=list)  # pivots reaching it: [{"host","via"}]

    @property
    def reach(self) -> str:
        if self.via:
            return "經 " + ", ".join(p["host"] + (f"({p['via']})" if p.get("via") else "") for p in self.via)
        return "直連/未標記"


def segments(eng: Engagement) -> list[Segment]:
    """One segment per scope network (plus 'other' for hosts outside any CIDR entry)."""
    nets = []
    for entry in eng.scope:
        n = _net(entry)
        if n is not None and n.num_addresses > 1 and n not in nets:
            nets.append(n)
    # pivot networks narrower than a scope entry get their own segment
    for p in eng.pivots:
        n = _net(p["network"])
        if n is not None and n not in nets:
            nets.append(n)
    # most specific first so a host lands in the narrowest segment
    nets.sort(key=lambda n: (-n.prefixlen, int(n.network_address)))
    segs = {str(n): Segment(network=str(n)) for n in nets}
    other = Segment(network="其他")
    for h in sorted(eng.hosts, key=lambda x: ip_sort_key(x.ip)):
        addr = ipaddress.ip_address(h.ip)
        for n in nets:
            if addr.version == n.version and addr in n:
                segs[str(n)].hosts.append(h.ip)
                break
        else:
            other.hosts.append(h.ip)
    for p in eng.pivots:
        pn = _net(p["network"])
        for n in nets:
            if pn is not None and pn.version == n.version and n.subnet_of(pn):
                segs[str(n)].via.append(p)
    out = sorted(segs.values(), key=lambda s: (_net(s.network).version, int(_net(s.network).network_address), _net(s.network).prefixlen))
    if other.hosts:
        out.append(other)
    return out


def gaps(eng: Engagement) -> list[str]:
    g = []
    segs = [s for s in segments(eng) if s.network != "其他"]
    if len(segs) < 2:
        return g
    empty = [s for s in segs if not s.hosts]
    if not empty:
        return g
    owned = sorted({v.rsplit(":", 1)[0] for c in eng.creds for v in c.valid_on})
    names = ", ".join(s.network for s in empty)
    if owned:
        g.append(f"scope 內網段 {names} 還沒有主機;已有立足點 {', '.join(owned)},可規劃樞紐並用 `foothold pivot add` 記錄(見 {PIVOT_NOTE})。")
    else:
        g.append(f"scope 內網段 {names} 還沒有主機;多半要先在可達網段取得立足點再樞紐(見 {PIVOT_NOTE})。")
    return g


def reuse_candidates(eng: Engagement) -> list[tuple[int, str, str, str]]:
    """[(cred id, user, host, service)] where a verified credential has not been
    tried on another in-scope host that exposes the same kind of service."""
    from . import kb
    out = []
    for c in eng.creds:
        if not c.valid_on:
            continue
        proven = {v.rsplit(":", 1)[1] for v in c.valid_on}
        tried = set(c.valid_on) | set(getattr(c, "invalid_on", []) or [])
        for h in eng.hosts:
            for s in h.services:
                pb = kb.for_service(s.port, s.name)
                if pb is None:
                    continue
                if pb.key in proven and f"{h.ip}:{pb.key}" not in tried:
                    out.append((c.id, c.user, h.ip, pb.key))
    return out
