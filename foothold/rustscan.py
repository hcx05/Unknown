"""RustScan output: the `Open IP:PORT` lines it prints while scanning, and the
greppable `-g` form `IP -> [22,80]`. RustScan only knows a port is open, so
services get no name; when RustScan pipes into nmap, the nmap part of the same
file carries the service detail and wins on merge.

Output is untrusted data; colour codes are stripped and nothing is executed.
"""

from __future__ import annotations

import re

from .store import Host, Service

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
# `Open 10.10.10.5:22` / `Open [dead::beef]:22` (older builds print the same token)
_OPEN = re.compile(r"^Open\s+\[?([0-9a-fA-F:.]+?)\]?:(\d{1,5})\s*$")
# greppable: `10.10.10.5 -> [22,80,443]`
_GREP = re.compile(r"^([0-9a-fA-F:.]+)\s*->\s*\[([0-9,\s]*)\]\s*$")


def _lines(text: str):
    for raw in text.splitlines():
        yield _ANSI.sub("", raw).strip()


def parse(text: str) -> list[Host]:
    hosts: dict[str, Host] = {}
    for line in _lines(text):
        m = _OPEN.match(line)
        pairs: list[tuple[str, int]] = []
        if m:
            pairs = [(m.group(1), int(m.group(2)))]
        else:
            g = _GREP.match(line)
            if g:
                pairs = [(g.group(1), int(p)) for p in g.group(2).replace(" ", "").split(",") if p.isdigit()]
        for ip, port in pairs:
            if not (0 < port < 65536) or ("." not in ip and ":" not in ip):
                continue
            h = hosts.setdefault(ip, Host(ip=ip))
            if h.service(port) is None:
                h.services.append(Service(port=port, proto="tcp"))
    for h in hosts.values():
        h.services.sort(key=lambda s: s.port)
    return list(hosts.values())


def looks_like(text: str) -> bool:
    return bool(parse(text[:200_000]))
