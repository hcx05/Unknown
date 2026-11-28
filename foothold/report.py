"""Render an engagement to Markdown, in the Pentest-Note house style:
a `> [!info] At a glance` header, tables, Traditional-Chinese prose.

Secrets are masked by default (show first/last char only) so a report can be
shared; pass reveal=True for the operator's private copy.
"""

from __future__ import annotations

import re

from .advisor import gaps, suggest
from .mdsafe import cell, code
from .store import Engagement, short_time

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEV_BADGE = {
    "critical": "🟣 critical", "high": "🔴 high", "medium": "🟠 medium",
    "low": "🟡 low", "info": "⚪ info",
}


_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def mask(secret: str) -> str:
    secret = _CTRL.sub("", secret or "")
    if not secret:
        return ""
    if len(secret) <= 4:  # first+last of a short secret gives most of it away
        return "•" * len(secret)
    return f"{secret[0]}{'•' * (len(secret) - 2)}{secret[-1]}"


# option values that are passwords or hashes in a typed command. `-p`/`-H` only
# count for tools where they mean password/hash (for nmap `-p` is ports).
_PW_TOOLS = re.compile(r"(?:^|[\s/])(?:nxc|netexec|crackmapexec|cme|evil-winrm|sshpass|hydra)\b")
_PW_SHORT = re.compile(r"(?P<opt>(?:^|\s)(?:-p|-H)\s+)(?P<val>'[^']*'|\"[^\"]*\"|\S+)")
_PW_LONG = re.compile(r"(?P<opt>(?:^|\s)(?:--password|--hashes|-hashes)(?:\s+|=))(?P<val>'[^']*'|\"[^\"]*\"|\S+)")
_PW_RDP = re.compile(r"(?P<opt>(?:^|\s)/p(?:th)?:)(?P<val>\S+)")


def _mask_opt(m: re.Match) -> str:
    v = m.group("val")
    q = v[0] if v[:1] in ("'", '"') and len(v) >= 2 and v[-1] == v[0] else ""
    inner = v[1:-1] if q else v
    return m.group("opt") + q + mask(inner) + q


SHORT_SECRET = 4  # below this, match only whole tokens


def _known_secrets(eng) -> list[str]:
    # short flag values are usually quiz answers ("3", "443") that would
    # mangle counts in the timeline; they stay masked in the flag table only
    s = {c.secret for c in eng.creds if c.secret} | {v for v in eng.flags.values() if len(v or "") >= SHORT_SECRET}
    return sorted(s, key=len, reverse=True)


def redact_text(eng, text: str, secrets: list[str] | None = None) -> str:
    """Mask every known credential secret and flag value inside free text.
    Secrets of 4+ characters are masked wherever they occur; shorter ones only
    as a whole token (not next to an ASCII letter or digit), so a 3-character
    password is caught in "密碼是 abc," but letters inside other words are not
    rewritten."""
    for s in (secrets if secrets is not None else _known_secrets(eng)):
        if len(s) >= SHORT_SECRET:
            if s in text:
                text = text.replace(s, mask(s))
        elif s in text:
            text = re.sub(rf"(?<![A-Za-z0-9]){re.escape(s)}(?![A-Za-z0-9])", "•" * len(s), text)
    return text


def redacted_free(eng):
    """--reveal with --no-free-text: keep secrets, drop typed free text."""
    import copy
    out = copy.deepcopy(eng)
    out.timeline = [ev for ev in out.timeline if ev.kind != "note"]
    out.shell = []
    for f in out.findings:
        f.detail, f.evidence = "", ""
    return out


def redacted(eng, omit_free_text: bool = False):
    """A copy of the engagement safe to render for sharing: known secrets and
    flags are masked inside every free-text field (notes, timeline, findings,
    typed commands, script output, privesc clues). Credential and flag records
    themselves are left for the renderer, which masks them by default.

    omit_free_text drops what the user typed or pasted (notes, finding
    detail/evidence, shell commands): the explicit choice for sharing when a
    secret might sit in text Foothold cannot recognise."""
    import copy
    out = copy.deepcopy(eng)
    if omit_free_text:
        out.timeline = [ev for ev in out.timeline if ev.kind != "note"]
        out.shell = []
        for f in out.findings:
            f.detail, f.evidence = "", ""
    sec = _known_secrets(eng)
    if not sec:
        return out
    for ev in out.timeline:
        ev.text = redact_text(eng, ev.text, sec)
    for f in out.findings:
        f.title, f.detail, f.evidence = (redact_text(eng, x or "", sec) for x in (f.title, f.detail, f.evidence))
    for c in out.shell:
        c["cmd"] = mask_cmd(eng, c.get("cmd", ""))
    for h in out.hosts:
        for x in h.local:
            x["text"] = redact_text(eng, x.get("text", ""), sec)
        for s in h.services:
            s.scripts = {k: redact_text(eng, v, sec) if isinstance(v, str) else v for k, v in s.scripts.items()}
            s.product, s.extra = redact_text(eng, s.product or "", sec), redact_text(eng, s.extra or "", sec)
    return out


def mask_cmd(eng, text: str, reveal: bool = False) -> str:
    """Mask a typed command for display: every known credential secret and
    flag value, plus password/hash option values (sshpass -p, nxc -H,
    --password, xfreerdp /p:) even when they were never recorded as a cred."""
    if reveal:
        return text
    text = redact_text(eng, text)
    text = _PW_LONG.sub(_mask_opt, text)
    text = _PW_RDP.sub(_mask_opt, text)
    if _PW_TOOLS.search(text):
        text = _PW_SHORT.sub(_mask_opt, text)
    return text


TAG_ZH = {"asrep": "不需預驗證", "spn": "有 SPN", "admincount": "adminCount", "desc-pw": "描述疑似含密碼", "disabled": "停用"}


def user_tag_line(eng) -> str:
    """'不需預驗證 1(mmorgan) ｜ 有 SPN 2(…)' for tagged, enabled accounts."""
    parts = []
    for tag, label in TAG_ZH.items():
        if tag == "disabled":
            continue
        names = [u["user"] for u in eng.users if tag in u.get("tags", []) and "disabled" not in u.get("tags", [])]
        if names:
            parts.append(f"{label} {len(names)}({', '.join(names[:5])}{'…' if len(names) > 5 else ''})")
    return " ｜ ".join(parts)


def render(eng: Engagement, reveal: bool = False, next_steps: int = 8, omit_free_text: bool = False) -> str:
    if not reveal or omit_free_text:
        eng = redacted(eng, omit_free_text) if not reveal else redacted_free(eng)
    L: list[str] = []
    L.append(f"# {eng.name}")
    L.append("")
    meta = []
    if eng.platform:
        meta.append(f"平台：{eng.platform}")
    if eng.scope:
        meta.append(f"Scope：`{'`, `'.join(eng.scope)}`")
    if eng.domain:
        meta.append(f"網域：`{eng.domain}`")
    if eng.attacker_ip:
        meta.append(f"攻擊機：`{eng.attacker_ip}`")
    L.append("> " + " ｜ ".join(meta) if meta else "> (尚未設定 scope)")
    L.append("")
    ns = sum(len(h.services) for h in eng.hosts)
    from .summary import headline
    L.append("> [!info] At a glance")
    L.append(f"> {headline(eng)}")
    L.append(f"> 開放服務 {ns} ｜ 憑證 {len(eng.creds)} ｜ finding {len(eng.findings)}"
             + (f" ｜ 帳號 {len(eng.users)}" if eng.users else ""))
    tag_line = user_tag_line(eng)
    if tag_line:
        L.append(f"> 帳號標記:{cell(tag_line)}")
    L.append("")

    from .summary import SEV_ZH, executive, has_content
    ex = executive(eng)
    if has_content(ex):
        L += ["## 摘要", ""]
        if ex["counts"]:
            L.append("- Findings:" + "、".join(f"{SEV_ZH.get(s, s)} {n}" for s, n in ex["counts"].items()))
            for f in ex["top"]:
                L.append(f"  - {SEV_BADGE.get(f.severity, cell(f.severity))} {cell(f.title)}" + (f"({cell(f.host)})" if f.host else ""))
        if ex["owned"]:
            L.append("- 已取得存取:" + ", ".join(f"`{cell(ip)}`" for ip in ex["owned"]))
        if ex["path"]:
            L.append("- 攻擊路徑:" + " → ".join(cell(p) for p in ex["path"][:8]) + (" → …" if len(ex["path"]) > 8 else ""))
        if ex["questions"]:
            L.append(f"- 題目:{ex['answered']}/{ex['questions']}")
        L.append("")

    # hosts & services
    if eng.hosts:
        L.append("## 主機與服務")
        L.append("")
        for h in sorted(eng.hosts, key=lambda x: x.ip):
            title = h.ip
            if h.hostnames:
                title += f" ({cell(', '.join(h.hostnames))})"
            if h.os:
                title += f" — {cell(h.os)}"
            L.append(f"### {title}")
            if h.services:
                L.append("")
                L.append("| Port | 服務 | 說明 |")
                L.append("|---|---|---|")
                for s in sorted(h.services, key=lambda x: (x.proto, x.port)):
                    L.append(f"| `{s.key}` | {cell(s.name or '?')} | {cell(s.label())} |")
            for s in h.services:
                live = [p for p in s.paths if p.get("status") not in (404,)]
                if live:
                    L.append("")
                    L.append(f"**{s.key} 發現的路徑**({len(live)}):")
                    L.append("")
                    for p in live[:30]:
                        vh = f" ({cell(p['vhost'])})" if p.get("vhost") else ""
                        L.append(f"- `{int(p.get('status', 0))}` {code(p['path'])}{vh}")
                    if len(live) > 30:
                        L.append(f"- …另 {len(live) - 30} 條")
            from .whatweb import tech_lines
            tech = [(s.key, ln) for s in sorted(h.services, key=lambda x: (x.proto, x.port)) for ln in tech_lines(s)]
            if tech:
                L += ["", "**網站指紋**:", ""]
                L += [f"- `{k}` {cell(ln)}" for k, ln in tech]
            from .nxc import shares
            sh = [(s.key, *x) for s in h.services for x in shares(s)]
            if sh:
                L += ["", "**SMB share**:", "", "| Share | 權限 | 帳號 |", "|---|---|---|"]
                L += [f"| {cell(n)} | {cell(p)} | {cell(w)} |" for _, n, p, w in sh]
            if h.local:
                L += ["", "**本機提權線索**:", ""]
                L += [f"- {cell(x['text'])}" for x in h.local]
            L.append("")

    # topology
    from .topology import segments
    segs = segments(eng)
    if len(segs) > 1 or eng.pivots:
        L.append("## 網段與樞紐")
        L.append("")
        L.append("| 網段 | 主機數 | 到達方式 |")
        L.append("|---|---|---|")
        for sg in segs:
            L.append(f"| {code(sg.network)} | {len(sg.hosts)} | {cell(sg.reach)} |")
        L.append("")

    # findings
    if eng.findings:
        L.append("## Findings")
        L.append("")
        L.append("| 嚴重度 | 標題 | 主機 | 說明 |")
        L.append("|---|---|---|---|")
        for f in sorted(eng.findings, key=lambda x: SEV_ORDER.get(x.severity, 9)):
            L.append(f"| {SEV_BADGE.get(f.severity, cell(f.severity))} | {cell(f.title)} | {cell(f.host or '-')} | {cell(f.detail)} |")
        L.append("")

    # creds
    if eng.creds:
        L.append("## 憑證")
        L.append("")
        L.append("| # | 使用者 | 類型 | 內容 | 來源 |")
        L.append("|---|---|---|---|---|")
        for c in eng.creds:
            user = f"{c.domain}\\{c.user}" if c.domain else c.user
            secret = c.secret if reveal else mask(c.secret)
            L.append(f"| {c.id} | {code(user)} | {cell(c.kind)} | {code(secret)} | {cell(c.source or '-')} |")
        L.append("")
        if not reveal:
            L.append("> 密碼/雜湊已遮蔽。`foothold report --reveal` 產生操作者私人版。")
            L.append("")

    # access matrix
    from .board import access_matrix
    matrix = access_matrix(eng)
    if matrix:
        L.append("## 憑證可用矩陣")
        L.append("")
        L.append("| 憑證 | 驗證可用於 |")
        L.append("|---|---|")
        for who, where in matrix:
            L.append(f"| {code(who)} | {', '.join(code(w) for w in where)} |")
        L.append("")

    # password reuse / lateral movement (secrets stay masked)
    from .analysis import multi_host_creds, shared_secrets
    shared = shared_secrets(eng)
    multi = multi_host_creds(eng)
    if shared or multi:
        L.append("## 密碼重用與橫向")
        L.append("")
        for grp in shared:
            sample = mask(grp["secret"])
            L.append(f"- {grp['count']} 個帳號共用同一{grp['kind']}（{code(sample)}）："
                     + "、".join(cell(u) for u in grp["users"][:10]))
        for m in multi:
            L.append(f"- {code(m['who'])}（#{m['id']}）在 {len(m['hosts'])} 台主機有效："
                     + ", ".join(code(h) for h in m["hosts"]))
        L.append("")

    # flags
    rows = eng.answers()
    if rows:
        title = "## Flags" if not eng.questions else f"## 題目與 Flags({sum(1 for _, v in rows if v)}/{len(rows)})"
        L.append(title)
        L.append("")
        for label, val in rows:
            L.append(f"- **{cell(label)}**：{code(val if reveal else mask(val)) if val else '(未作答)'}")
        L.append("")

    # next steps
    sug = suggest(eng)[:next_steps]
    g = gaps(eng)
    if sug or g:
        L.append("## 下一步")
        L.append("")
        for note in g:
            L.append(f"- ⚠️ {note}")
        from .web import hints as web_hints
        for where, p, text, note in web_hints(eng)[:10]:
            L.append(f"- {code(where)} {code(p)}:{text} → `{note}`")
        if sug:
            if g:
                L.append("")
            for s in sug:
                tail = f" → `{s.note}`" if s.note else ""
                L.append(f"- `{s.host}` **{s.service}**：{s.text}{tail}")
        L.append("")

    # timeline
    if eng.timeline:
        L.append("## 時間線")
        L.append("")
        for ev in eng.timeline[-40:]:
            L.append(f"- `{short_time(ev.at)}` [{cell(ev.kind)}] {cell(ev.text)}")
        L.append("")

    return "\n".join(L).rstrip() + "\n"
