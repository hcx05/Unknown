"""Export an engagement as a small Obsidian folder.

Layout (inside <out>/<engagement-slug>/):
  README.md          overview, gaps, next steps
  hosts/<ip>.md      one note per host: services, paths, findings, creds that work there
  creds.md           credentials (masked unless reveal) + access matrix
  timeline.md        full timeline

Links into Pentest-Note use vault-root wikilinks like [[03-Services/SMB|SMB]];
they resolve when the export folder is placed inside the Pentest-Note vault and
are harmless otherwise. Notes follow the Pentest-Note house style: a metadata
line, then a `> [!info] At a glance` callout.
"""

from __future__ import annotations

import ipaddress
import json
from datetime import datetime
from pathlib import Path

from . import kb
from .advisor import PHASE_LABEL, gaps, grouped, suggest
from .board import access_matrix, progress
from .mdsafe import cell, code
from .report import SEV_BADGE, SEV_ORDER, mask
from .store import Engagement, short_time, slugify
from .web import hints as web_hints


def wikilink(note: str, label: str | None = None, in_table: bool = False) -> str:
    target = note[:-3] if note.endswith(".md") else note
    label = label or Path(target).name
    if label == "README":
        label = Path(target).parent.name or "README"
    sep = "\\|" if in_table else "|"  # Obsidian needs an escaped pipe inside tables
    return f"[[{target}{sep}{label}]]"


def _host_file(ip: str) -> str:
    # IPs come from our own parsed data, but validate before using as a filename.
    ipaddress.ip_address(ip)
    return ip.replace(":", "_") + ".md"


def _footer(L: list[str]) -> None:
    L += ["", "---", "[[README|← 總覽]] ｜ [[creds|憑證]] ｜ [[timeline|時間線]]"]


def _readme(eng: Engagement) -> str:
    L = [f"# {cell(eng.name)}", ""]
    meta = []
    if eng.platform:
        meta.append(f"Platform：{cell(eng.platform)}")
    meta.append("Scope：" + (", ".join(code(s) for s in eng.scope) or "(空)"))
    if eng.domain:
        meta.append(f"Domain：{code(eng.domain)}")
    L.append("> " + " ｜ ".join(meta))
    L += ["", "---", "> [!info] At a glance"]
    ns = sum(len(h.services) for h in eng.hosts)
    L.append(f"> 主機 {len(eng.hosts)} ｜ 服務 {ns} ｜ 憑證 {len(eng.creds)} ｜ finding {len(eng.findings)} ｜ flag {len(eng.flags)}")
    L.append("")
    if eng.hosts:
        L += ["## 主機", "", "| 主機 | 名稱 | 服務 | 進度 |", "|---|---|---|---|"]
        for h in sorted(eng.hosts, key=lambda x: x.ip):
            d = t = 0
            for s in h.services:
                a, b = progress(eng, h.ip, s)
                d, t = d + a, t + b
            link = wikilink(f"hosts/{_host_file(h.ip)}", h.ip, in_table=True)
            L.append(f"| {link} | {cell(', '.join(h.hostnames))} | {len(h.services)} | {d}/{t} |")
        L.append("")
    from .topology import REUSE_NOTE, reuse_candidates, segments
    segs = segments(eng)
    if len(segs) > 1 or eng.pivots:
        L += ["## 網段", "", "| 網段 | 主機 | 到達方式 |", "|---|---|---|"]
        for sg in segs:
            L.append(f"| {code(sg.network)} | {len(sg.hosts)} | {cell(sg.reach)} |")
        L.append("")
    ru = reuse_candidates(eng)
    if ru:
        L += [f"## 憑證重用 → {wikilink(REUSE_NOTE)}", ""]
        for cid, user, ip, svc in ru:
            L.append(f"- [ ] #{cid} {code(user)} @ {code(ip)} {svc}")
        L.append("")
    g = gaps(eng)
    sug = suggest(eng)[:15]
    if g or sug:
        L += ["## 下一步", ""]
        for x in g:
            L.append(f"> [!warning] {x}")
            L.append("")
        for host, phases in grouped(sug):
            L.append(f"### {host}")
            for phase, items in phases:
                L.append(f"- **{PHASE_LABEL.get(phase, phase)}**")
                for s in items:
                    note = f" → {wikilink(s.note)}" if s.note else ""
                    L.append(f"  - [ ] {cell(s.service)}:{cell(s.text)}{note}")
            L.append("")
    _footer(L)
    return "\n".join(L).rstrip() + "\n"


def _host(eng: Engagement, h, reveal: bool) -> str:
    L = [f"# {h.ip}", ""]
    tools = sorted({kb.for_service(s.port, s.name).title for s in h.services if kb.for_service(s.port, s.name)})
    meta = [f"Host：{code(h.ip)}"]
    if h.hostnames:
        meta.append("Names：" + ", ".join(code(n) for n in h.hostnames))
    if h.os:
        meta.append(f"OS：{cell(h.os)}")
    if tools:
        meta.append("Services：" + "、".join(tools))
    L.append("> " + " ｜ ".join(meta))
    L += ["", "---"]
    open_ = ", ".join(s.key for s in sorted(h.services, key=lambda x: (x.proto, x.port))) or "(無)"
    L += ["> [!info] At a glance", f"> 開放:{open_}", ""]

    if h.services:
        L += ["## 服務", "", "| Port | 服務 | 版本 | 進度 | 筆記 |", "|---|---|---|---|---|"]
        for s in sorted(h.services, key=lambda x: (x.proto, x.port)):
            pb = kb.for_service(s.port, s.name)
            d, t = progress(eng, h.ip, s)
            note = wikilink(pb.note, pb.title, in_table=True) if pb and pb.note else ""
            L.append(f"| `{s.key}` | {cell(s.name or '?')} | {cell(' '.join(x for x in (s.product, s.version, s.extra) if x))} | {d}/{t} | {note} |")
        L.append("")
        for s in h.services:
            pb = kb.for_service(s.port, s.name)
            if not pb:
                continue
            L.append(f"### {s.key} {pb.title}")
            for tp in pb.topics:
                mark = "x" if f"{h.ip}|{s.key}|{tp.id}" in eng.done else " "
                note = kb.note_for(pb, tp)
                L.append(f"- [{mark}] {tp.text} → {wikilink(note)}")
            live = [p for p in s.paths if p.get("status") not in (404,)]
            if live:
                L.append("")
                L.append(f"發現的路徑({len(live)}):")
                for p in live[:50]:
                    L.append(f"- `{int(p.get('status', 0))}` {code(p['path'])}")
            L.append("")

    from .mdsafe import cell as _cell
    from .whatweb import tech_lines
    tech = [(s.key, ln) for s in sorted(h.services, key=lambda x: (x.proto, x.port)) for ln in tech_lines(s)]
    if tech:
        L += ["## 網站指紋", ""]
        L += [f"- `{k}` {_cell(ln)}" for k, ln in tech]
        L.append("")

    hh = [x for x in web_hints(eng) if x[0].split(":")[0] == h.ip]
    if hh:
        L += ["## Web 線索", ""]
        for where, p, text, note in hh:
            L.append(f"- {code(where)} {code(p)}:{text} → {wikilink(note)}")
        L.append("")

    if h.local:
        L += ["## 本機提權線索", ""]
        for x in h.local:
            mark = "x" if f"{h.ip}|local|{x['key']}" in eng.done else " "
            L.append(f"- [{mark}] {cell(x['text'])} → {wikilink(x['note'])}")
        L.append("")

    fs = sorted((f for f in eng.findings if f.host == h.ip), key=lambda x: SEV_ORDER.get(x.severity, 9))
    if fs:
        L += ["## Findings", ""]
        for f in fs:
            L.append(f"- {SEV_BADGE.get(f.severity, cell(f.severity))} **{cell(f.title)}**" + (f":{cell(f.detail)}" if f.detail else ""))
        L.append("")

    notes = [e for e in eng.timeline if e.host == h.ip]
    if notes:
        L += ["## 筆記", ""]
        for e in notes:
            L.append(f"- `{short_time(e.at)}` {cell(e.text)}")
        L.append("")

    works = [c for c in eng.creds if any(v.rsplit(":", 1)[0] == h.ip for v in c.valid_on)]
    if works:
        L += ["## 可用憑證", ""]
        for c in works:
            who = f"{c.domain}\\{c.user}" if c.domain else c.user
            svcs = [v.rsplit(":", 1)[1] for v in c.valid_on if v.rsplit(":", 1)[0] == h.ip]
            secret = c.secret if reveal else mask(c.secret)
            L.append(f"- #{c.id} {code(who)} {code(secret)} → {', '.join(svcs)}")
        L.append("")
    _footer(L)
    return "\n".join(L).rstrip() + "\n"


def _creds(eng: Engagement, reveal: bool) -> str:
    L = ["# 憑證", ""]
    if not reveal:
        L += ["> [!warning] 密碼、雜湊與 flag 已遮蔽(`export --reveal` 產生明文版,勿外流)", ""]
    if eng.creds:
        L += ["| # | 使用者 | 類型 | 內容 | 來源 | 可用於 |", "|---|---|---|---|---|---|"]
        for c in eng.creds:
            who = f"{c.domain}\\{c.user}" if c.domain else c.user
            secret = c.secret if reveal else mask(c.secret)
            where = ", ".join(code(w) for w in sorted(c.valid_on)) or "—"
            L.append(f"| {c.id} | {code(who)} | {cell(c.kind)} | {code(secret)} | {cell(c.source or '-')} | {where} |")
        L.append("")
    else:
        L += ["(尚無)", ""]
    rows = eng.answers()
    if rows:
        L += ["## Flags" if not eng.questions else "## 題目與 Flags", ""]
        for label, val in rows:
            L.append(f"- [{'x' if val else ' '}] **{cell(label)}**:{code(val if reveal else mask(val)) if val else '(未作答)'}")
        L.append("")
    m = access_matrix(eng)
    if m:
        L += ["## 可用矩陣", ""]
        for who, where in m:
            L.append(f"- {code(who)} → {', '.join(code(w) for w in where)}")
    from .analysis import multi_host_creds, shared_secrets
    shared = shared_secrets(eng)
    multi = multi_host_creds(eng)
    if shared or multi:
        L += ["", "## 密碼重用與橫向", ""]
        for grp in shared:
            L.append(f"- {grp['count']} 個帳號共用同一{grp['kind']}({code(mask(grp['secret']))}):"
                     + "、".join(cell(u) for u in grp["users"][:10]))
        for mc in multi:
            L.append(f"- {code(mc['who'])} (#{mc['id']}) 在 {len(mc['hosts'])} 台有效:"
                     + ", ".join(code(h) for h in mc["hosts"]))
    _footer(L)
    return "\n".join(L).rstrip() + "\n"


def _timeline(eng: Engagement, reveal: bool = False) -> str:
    L = ["# 時間線", ""]
    for ev in eng.timeline:
        L.append(f"- `{short_time(ev.at)}` [{cell(ev.kind)}] {cell(ev.text)}")
    if eng.users:
        L += ["", "## 帳號名稱", ""]
        L += [f"- {code(u['user'])} ({cell(u.get('source', ''))})" + (f" #{' #'.join(u['tags'])}" if u.get("tags") else "")
              for u in eng.users]
    if eng.shell:
        from .report import mask_cmd
        L += ["", "## 指令(shell 歷史)", ""]
        for c in eng.shell:
            text = mask_cmd(eng, c["cmd"], reveal)
            L.append(f"- `{short_time(c['at'])}` {code(text.replace(chr(10), ' '))}")
    _footer(L)
    return "\n".join(L).rstrip() + "\n"


def export(eng: Engagement, out_dir: str | Path, reveal: bool = False, kept: list | None = None,
           omit_free_text: bool = False) -> list[Path]:
    """Write the vault folder. Files the user created or edited are never
    deleted or overwritten (an edited page is moved aside, the path is added
    to `kept`)."""
    from .report import redacted, redacted_free
    if not reveal:
        eng = redacted(eng, omit_free_text)
    elif omit_free_text:
        eng = redacted_free(eng)
    root = Path(out_dir) / slugify(eng.name)
    (root / "hosts").mkdir(parents=True, exist_ok=True)
    files = {
        root / "README.md": _readme(eng),
        root / "creds.md": _creds(eng, reveal),
        root / "timeline.md": _timeline(eng, reveal),
    }
    for h in eng.hosts:
        files[root / "hosts" / _host_file(h.ip)] = _host(eng, h, reveal)
    from .store import write_output
    # The manifest records what this tool wrote last time (path -> sha256).
    # Only a file listed there and still byte-identical is ours to replace or
    # delete; anything the user created or edited is kept.
    man_path = root / MANIFEST
    legacy = not man_path.exists()  # vault from a version without a manifest
    try:
        old_man = json.loads(man_path.read_text(encoding="utf-8"))
        old_man = old_man if isinstance(old_man, dict) else {}
    except (OSError, ValueError):
        old_man = {}

    def ours(p: Path) -> bool:
        if legacy:
            return True  # generated pages are refreshed once; nothing else is deleted
        rel = p.relative_to(root).as_posix()
        try:
            return old_man.get(rel) == _sha(p.read_bytes())
        except OSError:
            return False

    kept = kept if kept is not None else []
    for rel in old_man:
        p = root / rel
        if p not in files and p.is_file() and ".." not in Path(rel).parts:
            if ours(p):
                p.unlink()  # a page we generated for a host that is gone
            else:
                kept.append(p)  # edited by the user: leave it
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    new_man = {}
    for p, text in files.items():
        if p.exists() and not ours(p):
            # the user wrote or edited this file: keep their version beside it
            backup = p.with_name(f"{p.stem}.手改-{stamp}{p.suffix}")
            p.replace(backup)
            kept.append(backup)
        write_output(p, text, private=reveal)
        new_man[p.relative_to(root).as_posix()] = _sha(text.encode("utf-8"))
    man_path.write_text(json.dumps(new_man, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return sorted(files)


MANIFEST = ".foothold-export.json"


def _sha(b: bytes) -> str:
    import hashlib
    return hashlib.sha256(b).hexdigest()
