"""Import the operator's own shell history (zsh extended, bash with
HISTTIMEFORMAT, fish) and keep only timed commands that touch an in-scope
target. Used to pre-fill the command blocks of `writeup`.

History is read, never executed. Commands are stored as text on the
engagement (which is a private file); writeup masks known secrets.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone

from .store import Engagement

MAX_CMD = 1000
MAX_STORED = 3000

_ZSH = re.compile(r"^: (\d{9,11}):\d+;(.*)$")
_BASH_TS = re.compile(r"^#(\d{9,11})$")
_FISH_CMD = re.compile(r"^- cmd: (.*)$")
_FISH_WHEN = re.compile(r"^\s+when: (\d{9,11})$")
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,2})?(?![\d.])")


def parse(text: str) -> list[tuple[int | None, str]]:
    """[(epoch or None, command)] in file order."""
    lines = text.splitlines()
    out: list[tuple[int | None, str]] = []
    if any(_ZSH.match(l) for l in lines[:50]):
        cur: list | None = None
        for l in lines:
            m = _ZSH.match(l)
            if m:
                if cur:
                    out.append((cur[0], "\n".join(cur[1])))
                cur = [int(m.group(1)), [m.group(2)]]
            elif cur is not None and cur[1][-1].endswith("\\"):
                cur[1].append(l)
        if cur:
            out.append((cur[0], "\n".join(cur[1])))
        return out
    if any(_FISH_CMD.match(l) for l in lines[:50]):
        for i, l in enumerate(lines):
            m = _FISH_CMD.match(l)
            if m:
                w = _FISH_WHEN.match(lines[i + 1]) if i + 1 < len(lines) else None
                out.append((int(w.group(1)) if w else None, m.group(1).replace("\\n", "\n")))
        return out
    ts = None
    for l in lines:
        m = _BASH_TS.match(l)
        if m:
            ts = int(m.group(1))
            continue
        if l.strip():
            out.append((ts, l))
            ts = None
    return out


def target_of(eng: Engagement, cmd: str) -> str | None:
    """The in-scope host a command touches ('' = in scope but not a known host), else None."""
    for m in _IPV4.finditer(cmd):
        ip = m.group(1)
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        if eng.in_scope(ip):
            return ip if eng.host(ip) else ""
    low = cmd.lower()
    for h in eng.hosts:
        for n in h.hostnames:
            if re.search(r"(?<![a-z0-9.-])" + re.escape(n.lower()) + r"(?![a-z0-9-])", low):
                return h.ip
    if eng.domain and re.search(r"(?<![a-z0-9-])" + re.escape(eng.domain.lower()) + r"(?![a-z0-9-])", low):
        return ""
    return None


def _iso(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).astimezone().isoformat(timespec="seconds")


def merge(eng: Engagement, entries: list[tuple[int | None, str]]) -> dict:
    st = {"added": 0, "untimed": 0, "unrelated": 0, "dup": 0}
    seen = {(c["at"], c["cmd"]) for c in eng.shell}
    for epoch, cmd in entries:
        cmd = cmd.strip()[:MAX_CMD]
        if not cmd:
            continue
        host = target_of(eng, cmd)
        if host is None:
            st["unrelated"] += 1
            continue
        if epoch is None:
            st["untimed"] += 1
            continue
        key = (_iso(epoch), cmd)
        if key in seen:
            st["dup"] += 1
            continue
        if len(eng.shell) >= MAX_STORED:
            break
        seen.add(key)
        eng.shell.append({"at": key[0], "cmd": cmd, "host": host})
        st["added"] += 1
    eng.shell.sort(key=lambda c: _ts(c["at"]))
    return st


def _ts(iso: str) -> float:
    try:
        return datetime.fromisoformat(iso).timestamp()
    except ValueError:
        return 0.0


def between(eng: Engagement, start: str | None, end: str | None) -> list[dict]:
    """Commands with start < at <= end (None = open bound)."""
    lo = _ts(start) if start else float("-inf")
    hi = _ts(end) if end else float("inf")
    return [c for c in eng.shell if lo < _ts(c["at"]) <= hi]
