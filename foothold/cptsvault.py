"""Fill the Exam section of the cpts-prep-vault Obsidian vault from an engagement.

The vault keeps one note per target in `Exam/Targets/` and one per finding in
`Exam/Findings/`, each with frontmatter that the vault's Bases views
(`Targets.base`, `Findings.base`) read as columns. This module writes notes in
that same shape, so the Bases tables fill themselves from what Foothold already
knows. Tables that the vault keeps as single hand-written notes (credentials,
flags) and the network map are written beside them under `Exam/Foothold/`
instead of over the user's notes.

Files the user created or edited are never overwritten or deleted. A manifest
(`Exam/Foothold/.foothold-vault.json`) records what this tool wrote last time
(path -> sha256); only a file listed there and still byte-identical is ours to
replace or delete. An edited target or finding note is left exactly as it is
(not moved aside), because the vault's Bases would otherwise show it twice.

Secrets and flag values are masked unless `reveal` is set.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from pathlib import Path

from .mdsafe import cell, code
from .report import mask
from .store import Engagement, write_output

MANIFEST = ".foothold-vault.json"
GENERATED = "<!-- 由 foothold vault 產生。改了這個檔之後，foothold 就不會再覆寫它。 -->"

SEVERITY = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
_UNSAFE = re.compile(r'[\\/:*?"<>|#^\[\]\x00-\x1f]+')


def _yaml(value) -> str:
    """A YAML scalar for frontmatter. JSON strings and numbers are valid YAML,
    so json.dumps keeps quotes, colons and newlines from breaking the block."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if value in (None, ""):
        return ""
    return json.dumps(str(value), ensure_ascii=False)


def _frontmatter(fields: list[tuple[str, object]], tags: str) -> str:
    lines = ["---"]
    for k, v in fields:
        y = _yaml(v)
        lines.append(f"{k}: {y}" if y != "" else f"{k}:")
    lines.append(f"tags: {tags}")
    lines.append("---")
    return "\n".join(lines)


def ip_key(ip: str):
    """Sort IPv4 before IPv6, each in numeric order; anything else last.
    (ipaddress cannot compare the two versions with each other.)"""
    try:
        a = ipaddress.ip_address(ip)
        return (a.version, int(a), "")
    except ValueError:
        return (99, 0, str(ip))


def note_name(text: str) -> str:
    """A file name Obsidian accepts and a wikilink can point to."""
    name = _UNSAFE.sub("-", str(text)).strip(" .-")
    return name[:120] or "untitled"


def ip_note(ip: str) -> str:
    """Note name for a host. Every ':' of an IPv6 address becomes '-' on its
    own, so two different addresses never share a name."""
    return note_name(str(ip).replace(":", "-"))


def target_name(h) -> str:
    return ip_note(h.ip)


def _link(name: str, label: str | None = None) -> str:
    return f"[[{name}|{label}]]" if label and label != name else f"[[{name}]]"


def _host_hits(eng: Engagement, ip: str, kind: str, words: tuple[str, ...] = ()) -> list:
    out = []
    for ev in eng.timeline:
        if ev.kind != kind:
            continue
        if ev.host == ip or (not ev.host and ip in ev.text):
            if not words or any(w in ev.text for w in words):
                out.append(ev)
    return out


def _cred_hosts(entries: list) -> set[str]:
    return {e.rsplit(":", 1)[0] for e in entries}


def access_of(eng: Engagement, ip: str) -> str:
    """none / user / admin, from what Foothold recorded (never guessed)."""
    if _host_hits(eng, ip, "milestone", ("管理員", "admin", "Pwn3d", "root")):
        return "admin"
    if any(ip in _cred_hosts(c.valid_on) for c in eng.creds):
        return "user"
    return "none"


def status_of(h, access: str) -> str:
    if access == "admin":
        return "root"
    if access == "user":
        return "foothold"
    return "enumerating" if h.services else "todo"


def is_dc(h) -> bool:
    ports = {s.port for s in h.services}
    return 88 in ports and (389 in ports or 636 in ports)


def subnet_of(eng: Engagement, ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    best = None
    for entry in list(eng.scope) + [p.get("network", "") for p in eng.pivots]:
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if net.num_addresses > 1 and net.version == addr.version and addr in net:
            if best is None or net.prefixlen > best.prefixlen:
                best = net
    return str(best) if best else ""


def _target(eng: Engagement, h, reveal: bool) -> str:
    access = access_of(eng, h.ip)
    flags = len(_host_hits(eng, h.ip, "flag"))
    domain = eng.domain if (eng.domain and (is_dc(h) or any(n.lower().endswith(eng.domain.lower()) for n in h.hostnames))) else ""
    fm = _frontmatter([
        ("ip", h.ip),
        ("hostname", h.hostnames[0] if h.hostnames else ""),
        ("os", h.os),
        ("domain", domain),
        ("is_dc", is_dc(h)),
        ("subnet", subnet_of(eng, h.ip)),
        ("status", status_of(h, access)),
        ("access", access),
        ("flags", flags),
    ], "[cpts, target]")
    L = [fm, "", GENERATED, "",
         "> [!info] At a glance",
         f"> Status: {status_of(h, access)}. Access: {access}. 由 Foothold 記錄推出，改了就不會被覆寫。",
         "> Creds go in [[04 - Credentials|Credentials]], flags in [[07 - Flags|Flags]], changes in [[08 - Cleanup|Cleanup]].",
         "", "## Access So Far",
         "| Account | Privilege | How you got it |", "| --- | --- | --- |"]
    rows = 0
    for c in eng.creds:
        hits = [e for e in c.valid_on if e.rsplit(":", 1)[0] == h.ip]
        if hits:
            who = f"{c.domain}\\{c.user}" if c.domain else c.user
            priv = "admin" if access == "admin" and _host_hits(eng, h.ip, "milestone", (c.user,)) else "user"
            L.append(f"| {cell(who)} | {priv} | {cell(c.source or '')} ({cell(', '.join(sorted(hits)))}) |")
            rows += 1
    if not rows:
        L.append("| | | |")
    L += ["", "## Ports & Services",
          "| Port | Service | Version | Notes |", "| --- | --- | --- | --- |"]
    for s in sorted(h.services, key=lambda s: (s.port, s.proto)):
        ver = " ".join(x for x in (s.product, s.version) if x)
        notes = f"{len(s.paths)} paths" if s.paths else ""
        L.append(f"| {s.port}/{s.proto} | {cell(s.name)} | {cell(ver)} | {cell(notes)} |")
    if not h.services:
        L.append("| | | | |")
    L += ["", "## Next Up"]
    try:
        from .advisor import suggest
        sugg = suggest(eng, h.ip)[:8]
    except Exception:  # an advisor problem must not stop the export
        sugg = []
    for sg in sugg:
        L.append(f"- [ ] {cell(sg.service)}: {cell(sg.text)}")
    if not sugg:
        L.append("- [ ] ")
    findings = [f for f in eng.findings if f.host == h.ip]
    if findings:
        L += ["", "## Findings"]
        for f in findings:
            L.append(f"- {_link(finding_name(f))}")
    L += ["", "---", "[[00 - Exam (MOC)|Exam]] · [[Home]]", ""]
    return "\n".join(L)


def finding_name(f) -> str:
    return note_name(f"F{f.id} {f.title}")


def _finding(eng: Engagement, f) -> str:
    host = next((h for h in eng.hosts if h.ip == f.host), None)
    fm = _frontmatter([
        ("host", f"[[{target_name(host)}]]" if host else f.host),
        ("severity", SEVERITY.get((f.severity or "").lower(), "")),
        ("cvss", ""),
        ("cvss_vector", ""),
        ("cwe", ""),
        ("status", "draft"),
        ("evidence", bool(f.evidence)),
        ("in_report", False),
    ], "[cpts, finding]")
    L = [fm, "", GENERATED, "",
         "> [!info] At a glance",
         "> 從 Foothold 的 finding 產生。Severity 照 Foothold 的分級，CVSS、CWE 要你補。",
         "", "## Description", f"- {cell(f.title)}"]
    if f.detail:
        L += ["", f.detail.strip()]
    L += ["", "## Root Cause", "- ", "", "## Impact", "- ",
          "", "## Affected", f"- {_link(target_name(host)) if host else cell(f.host)}",
          "", "## Reproduction", "1. "]
    if f.evidence:
        L += ["", "**Evidence**", "```text", f.evidence.replace("```", "'''"), "```"]
    L += ["", "---", "[[05 - Findings|Findings]] · [[00 - Exam (MOC)|Exam]]", ""]
    return "\n".join(L)


def _creds(eng: Engagement, reveal: bool) -> str:
    L = ["---", "tags: [cpts, exam]", "---", "", GENERATED, "",
         "> [!info] 由 Foothold 產生",
         "> 欄位和 [[04 - Credentials|Credentials]] 一樣，要用就整列複製過去。" + ("" if reveal else " Secret 已遮蔽，加 `--reveal` 才會顯示原值。"),
         "", "| Username | Type | Secret | Found on | Method | Notes |", "| --- | --- | --- | --- | --- | --- |"]
    for c in eng.creds:
        who = f"{c.domain}\\{c.user}" if c.domain else c.user
        secret = c.secret if reveal else mask(c.secret)
        found = ", ".join(sorted(_cred_hosts(c.valid_on)))
        L.append(f"| {cell(who)} | {cell(c.kind)} | {code(secret) if secret else ''} | {cell(found)} | {cell(c.source)} | #{c.id} |")
    if not eng.creds:
        L.append("| | | | | | |")
    hosts = sorted({h.ip for h in eng.hosts}, key=ip_key)
    L += ["", "## Reuse Matrix", "Legend: ✓ works, ✗ fails, ? not tested yet.", ""]
    if eng.creds and hosts:
        L.append("| Username | " + " | ".join(_link(ip_note(ip)) for ip in hosts) + " |")
        L.append("| --- | " + " | ".join("---" for _ in hosts) + " |")
        for c in eng.creds:
            ok, bad = _cred_hosts(c.valid_on), _cred_hosts(c.invalid_on)
            who = f"{c.domain}\\{c.user}" if c.domain else c.user
            marks = ["✓" if ip in ok else "✗" if ip in bad else "?" for ip in hosts]
            L.append(f"| {cell(who)} | " + " | ".join(marks) + " |")
    L += ["", "---", "[[00 - Exam (MOC)|Exam]] · [[Home]]", ""]
    return "\n".join(L)


def _flags(eng: Engagement, reveal: bool) -> str:
    L = ["---", "tags: [cpts, exam]", "---", "", GENERATED, "",
         "> [!info] 由 Foothold 產生",
         "> 欄位和 [[07 - Flags|Flags]] 一樣。Host 只在 Foothold 的時間線記了主機時才會填。",
         "", "| # | Host | Flag Value | Flag Location | Method Used |", "| --- | --- | --- | --- | --- |"]
    flag_events = [e for e in eng.timeline if e.kind == "flag"]
    for i, (label, value) in enumerate(eng.flags.items(), 1):
        host = next((e.host for e in flag_events if label in e.text and e.host), "")
        shown = value if reveal else mask(value)
        L.append(f"| {i} | {_link(ip_note(host)) if host else ''} | {code(shown) if shown else ''} | {cell(label)} | |")
    if not eng.flags:
        L.append("| 1 | | | | |")
    L += ["", "---", "[[00 - Exam (MOC)|Exam]] · [[Home]]", ""]
    return "\n".join(L)


def _canvas(eng: Engagement) -> str:
    """Obsidian canvas: one group per network segment, a file card per target
    note, an arrow for each recorded pivot."""
    groups: dict[str, list[str]] = {}
    for h in sorted(eng.hosts, key=lambda h: ip_key(h.ip)):
        groups.setdefault(subnet_of(eng, h.ip) or "其他", []).append(h.ip)
    nodes, edges = [], []
    card_w, card_h, gap, pad = 260, 70, 20, 30
    x = 0
    nodes.append({"id": "attacker", "type": "text", "color": "4",
                  "text": f"**Attack box**\n{eng.attacker_ip or ''}".strip(),
                  "x": x + pad, "y": pad + 30, "width": card_w, "height": card_h})
    nodes.insert(0, {"id": "g-attacker", "type": "group", "label": "Attacker", "color": "4",
                     "x": x, "y": 0, "width": card_w + 2 * pad, "height": card_h + 2 * pad + 30})
    x += card_w + 2 * pad + 80
    node_of = {}
    colors = ["2", "6", "5", "3", "1"]
    order = sorted(groups, key=lambda n: (n == "其他", n))
    for i, network in enumerate(order):
        members = groups[network]
        height = pad * 2 + 30 + len(members) * (card_h + gap)
        gid = f"g{i}"
        nodes.append({"id": gid, "type": "group", "label": network, "color": colors[i % len(colors)],
                      "x": x, "y": 0, "width": card_w + 2 * pad, "height": height})
        for j, ip in enumerate(members):
            nid = f"h-{ip_note(ip)}"
            node_of[ip] = nid
            nodes.append({"id": nid, "type": "file", "file": f"Exam/Targets/{ip_note(ip)}.md",
                          "x": x + pad, "y": pad + 30 + j * (card_h + gap), "width": card_w, "height": card_h})
        x += card_w + 2 * pad + 80
    for k, p in enumerate(eng.pivots):
        src = node_of.get(p.get("host", ""))
        if not src:
            continue
        try:
            net = ipaddress.ip_network(p.get("network", ""), strict=False)
        except ValueError:
            continue
        for ip, nid in node_of.items():
            try:
                inside = ipaddress.ip_address(ip) in net
            except (ValueError, TypeError):
                inside = False
            if inside and nid != src:
                edges.append({"id": f"e{k}-{nid}", "fromNode": src, "toNode": nid,
                              "fromSide": "right", "toSide": "left", "label": p.get("via", "") or "pivot"})
    return json.dumps({"nodes": nodes, "edges": edges}, ensure_ascii=False, indent=1) + "\n"


def build(eng: Engagement, reveal: bool = False) -> dict[str, str]:
    """{vault-relative path: text} for everything this export writes."""
    files: dict[str, str] = {}
    for h in sorted(eng.hosts, key=lambda h: ip_key(h.ip)):
        files[f"Exam/Targets/{target_name(h)}.md"] = _target(eng, h, reveal)
    for f in eng.findings:
        files[f"Exam/Findings/{finding_name(f)}.md"] = _finding(eng, f)
    files["Exam/Foothold/Credentials.md"] = _creds(eng, reveal)
    files["Exam/Foothold/Flags.md"] = _flags(eng, reveal)
    files["Exam/Foothold/Network Map.canvas"] = _canvas(eng)
    return files


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def export(eng: Engagement, vault: str | Path, reveal: bool = False) -> dict[str, list[Path]]:
    """Write into an existing vault. Returns {"written": [...], "kept": [...], "removed": [...]}."""
    from .report import redacted
    root = Path(vault)
    if not (root / "Exam").is_dir():
        raise FileNotFoundError(f"{root} 裡沒有 Exam/ 資料夾；請指向 cpts-prep-vault 的根目錄")
    if not reveal:
        eng = redacted(eng)
    files = build(eng, reveal)
    man_path = root / "Exam" / "Foothold" / MANIFEST
    try:
        old = json.loads(man_path.read_text(encoding="utf-8"))
        old = old if isinstance(old, dict) else {}
    except (OSError, ValueError):
        old = {}

    def ours(p: Path, rel: str) -> bool:
        try:
            return old.get(rel) == _sha(p.read_bytes())
        except OSError:
            return False

    out = {"written": [], "kept": [], "removed": []}
    for rel in old:
        p = root / rel
        if rel in files or ".." in Path(rel).parts or not p.is_file():
            continue
        if ours(p, rel):
            p.unlink()  # a note we wrote for a host or finding that is gone
            out["removed"].append(p)
        else:
            out["kept"].append(p)
    new = {}
    for rel, text in files.items():
        p = root / rel
        if p.exists() and not ours(p, rel):
            # the user's note: leave it exactly as it is. It is left out of the
            # new manifest, so it is never deleted as ours later either.
            out["kept"].append(p)
            continue
        p.parent.mkdir(parents=True, exist_ok=True)
        write_output(p, text, private=reveal)
        new[rel] = _sha(text.encode("utf-8"))
        out["written"].append(p)
    man_path.parent.mkdir(parents=True, exist_ok=True)
    man_path.write_text(json.dumps(new, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return out
