"""Single-file, offline HTML report.

Every value that came from a target (banners, hostnames, script output, notes)
is untrusted and goes through html.escape. No external scripts, fonts or
stylesheets: the file opens with no network access.
"""

from __future__ import annotations

from html import escape

from .advisor import gaps, suggest
from .board import progress
from .report import SEV_ORDER, mask
from .store import Engagement, short_time

CSS = """
:root{--bg:#f7f7f9;--fg:#1d1d22;--muted:#6b6b76;--card:#fff;--line:#e3e3ea;--accent:#0b7a75;
--crit:#7b2cbf;--high:#c0392b;--med:#d35400;--low:#b7950b;--info:#7f8c8d}
@media (prefers-color-scheme:dark){:root{--bg:#0f1115;--fg:#e6e6ea;--muted:#9a9aa6;--card:#171a21;
--line:#272b35;--accent:#3dd6c6}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.55 system-ui,-apple-system,"Noto Sans TC","PingFang TC",sans-serif}
main{max-width:1000px;margin:0 auto;padding:24px 16px 64px}
h1{margin:0 0 4px;font-size:26px}h2{margin:32px 0 10px;font-size:18px;border-bottom:1px solid var(--line);padding-bottom:6px}
.meta{color:var(--muted);font-size:13px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin:18px 0}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 12px}
.kpi b{display:block;font-size:22px}.kpi span{color:var(--muted);font-size:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px;margin:10px 0;overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:12px}code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}
.bar{display:inline-block;width:70px;height:8px;background:var(--line);border-radius:4px;overflow:hidden;vertical-align:middle}
.bar i{display:block;height:100%;background:var(--accent)}
.sev{font-weight:600}.sev.critical{color:var(--crit)}.sev.high{color:var(--high)}.sev.medium{color:var(--med)}
.sev.low{color:var(--low)}.sev.info{color:var(--info)}
.warn{color:var(--med)}.owned{color:var(--accent);font-weight:700}
ul{padding-left:20px}li{margin:3px 0}
"""


def _e(s) -> str:
    return escape(str(s or ""), quote=True)


def render(eng: Engagement, reveal: bool = False, omit_free_text: bool = False) -> str:
    from .report import redacted, redacted_free
    if not reveal:
        eng = redacted(eng, omit_free_text)
    elif omit_free_text:
        eng = redacted_free(eng)
    owned = {v.rsplit(":", 1)[0] for c in eng.creds for v in c.valid_on}
    ns = sum(len(h.services) for h in eng.hosts)
    meta = []
    if eng.platform:
        meta.append(f"平台 {_e(eng.platform)}")
    meta.append("Scope " + (", ".join(f"<code>{_e(s)}</code>" for s in eng.scope) or "(空)"))
    if eng.domain:
        meta.append(f"網域 <code>{_e(eng.domain)}</code>")

    H: list[str] = []
    H.append("<!doctype html><html lang='zh-Hant'><head><meta charset='utf-8'>")
    H.append("<meta name='viewport' content='width=device-width,initial-scale=1'>")
    H.append("<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">")
    H.append(f"<title>{_e(eng.name)} — Foothold</title><style>{CSS}</style></head><body><main>")
    H.append(f"<h1>{_e(eng.name)}</h1><div class='meta'>{' ｜ '.join(meta)}</div>")
    H.append("<div class='kpis'>")
    for n, label in ((len(eng.hosts), "主機"), (ns, "開放服務"), (len(eng.creds), "憑證"),
                     (len(eng.findings), "Findings"), (len(eng.flags), "Flags")):
        H.append(f"<div class='kpi'><b>{n}</b><span>{label}</span></div>")
    H.append("</div>")
    from .summary import domain_owned, headline
    H.append(f"<div class='meta'>{_e(headline(eng))}</div>" if not domain_owned(eng)
             else f"<div class='meta'><b>{_e(headline(eng))}</b></div>")
    from .report import user_tag_line
    tag_line = user_tag_line(eng)
    if tag_line:
        H.append(f"<div class='meta'>帳號 {len(eng.users)} ｜ {_e(tag_line)}</div>")
    from .summary import SEV_ZH, executive, has_content
    ex = executive(eng)
    if has_content(ex):
        H.append("<h2>摘要</h2><div class='card'><ul>")
        if ex["counts"]:
            H.append("<li>Findings:" + "、".join(f"{_e(SEV_ZH.get(s, s))} {n}" for s, n in ex["counts"].items()) + "<ul>")
            H += [f"<li><b>{_e(f.title)}</b>" + (f" <span class='meta'>{_e(f.host)}</span>" if f.host else "") + "</li>" for f in ex["top"]]
            H.append("</ul></li>")
        if ex["owned"]:
            H.append("<li>已取得存取:" + ", ".join(f"<code>{_e(ip)}</code>" for ip in ex["owned"]) + "</li>")
        if ex["path"]:
            H.append("<li>攻擊路徑:" + " → ".join(_e(p) for p in ex["path"][:8]) + (" → …" if len(ex["path"]) > 8 else "") + "</li>")
        if ex["questions"]:
            H.append(f"<li>題目:{ex['answered']}/{ex['questions']}</li>")
        H.append("</ul></div>")

    if eng.hosts:
        H.append("<h2>主機與服務</h2>")
        for h in sorted(eng.hosts, key=lambda x: x.ip):
            tag = " <span class='owned'>◆ 已有可用憑證</span>" if h.ip in owned else ""
            names = f" <span class='meta'>{_e(', '.join(h.hostnames))}</span>" if h.hostnames else ""
            os_ = f" <span class='meta'>— {_e(h.os)}</span>" if h.os else ""
            H.append(f"<div class='card'><b><code>{_e(h.ip)}</code></b>{names}{os_}{tag}")
            if h.services:
                H.append("<table><tr><th>Port</th><th>服務</th><th>版本</th><th>進度</th></tr>")
                for s in sorted(h.services, key=lambda x: (x.proto, x.port)):
                    d, t = progress(eng, h.ip, s)
                    pct = int(100 * d / t) if t else 0
                    bar = f"<span class='bar'><i style='width:{pct}%'></i></span> {d}/{t}" if t else "—"
                    H.append(f"<tr><td><code>{_e(s.key)}</code></td><td>{_e(s.name or '?')}</td>"
                             f"<td>{_e(' '.join(x for x in (s.product, s.version, s.extra) if x))}</td><td>{bar}</td></tr>")
                H.append("</table>")
            from .whatweb import tech_lines
            tech = [(s.key, ln) for s in sorted(h.services, key=lambda x: (x.proto, x.port)) for ln in tech_lines(s)]
            if tech:
                H.append("<p class='meta'>網站指紋</p><ul>")
                H += [f"<li><code>{_e(k)}</code> {_e(ln)}</li>" for k, ln in tech]
                H.append("</ul>")
            from .nxc import shares
            sh = [x for s in h.services for x in shares(s)]
            if sh:
                H.append("<p class='meta'>SMB share</p><table><tr><th>Share</th><th>權限</th><th>帳號</th></tr>")
                H += [f"<tr><td>{_e(n)}</td><td>{_e(p)}</td><td>{_e(w)}</td></tr>" for n, p, w in sh]
                H.append("</table>")
            if h.local:
                H.append("<p class='meta'>本機提權線索</p><ul>")
                H += [f"<li>{_e(x['text'])}</li>" for x in h.local]
                H.append("</ul>")
            H.append("</div>")

    from .topology import segments
    segs = segments(eng)
    if len(segs) > 1 or eng.pivots:
        H.append("<h2>網段與樞紐</h2><div class='card'><table><tr><th>網段</th><th>主機</th><th>到達方式</th></tr>")
        for sg in segs:
            H.append(f"<tr><td><code>{_e(sg.network)}</code></td><td>{len(sg.hosts)}</td><td>{_e(sg.reach)}</td></tr>")
        H.append("</table></div>")

    if eng.findings:
        H.append("<h2>Findings</h2><div class='card'><table><tr><th>嚴重度</th><th>標題</th><th>主機</th><th>說明</th></tr>")
        for f in sorted(eng.findings, key=lambda x: SEV_ORDER.get(x.severity, 9)):
            sev = f.severity if f.severity in SEV_ORDER else "info"
            H.append(f"<tr><td class='sev {sev}'>{_e(f.severity)}</td><td>{_e(f.title)}</td>"
                     f"<td><code>{_e(f.host or '-')}</code></td><td>{_e(f.detail)}</td></tr>")
        H.append("</table></div>")

    if eng.creds:
        H.append("<h2>憑證</h2><div class='card'><table><tr><th>#</th><th>使用者</th><th>類型</th><th>內容</th><th>可用於</th></tr>")
        for c in eng.creds:
            who = f"{c.domain}\\{c.user}" if c.domain else c.user
            secret = c.secret if reveal else mask(c.secret)
            where = ", ".join(f"<code>{_e(w)}</code>" for w in sorted(c.valid_on)) or "—"
            H.append(f"<tr><td>{c.id}</td><td><code>{_e(who)}</code></td><td>{_e(c.kind)}</td>"
                     f"<td><code>{_e(secret)}</code></td><td>{where}</td></tr>")
        H.append("</table></div>")
        if not reveal:
            H.append("<p class='meta'>密碼、雜湊與 flag 已遮蔽。</p>")

    from .analysis import multi_host_creds, shared_secrets
    shared = shared_secrets(eng)
    multi = multi_host_creds(eng)
    if shared or multi:
        H.append("<h2>密碼重用與橫向</h2><div class='card'><ul>")
        for grp in shared:
            users = "、".join(_e(u) for u in grp["users"][:10])
            H.append(f"<li>{grp['count']} 個帳號共用同一{_e(grp['kind'])}（<code>{_e(mask(grp['secret']))}</code>）：{users}</li>")
        for m in multi:
            hosts = ", ".join(f"<code>{_e(h)}</code>" for h in m["hosts"])
            H.append(f"<li><code>{_e(m['who'])}</code>（#{m['id']}）在 {len(m['hosts'])} 台主機有效：{hosts}</li>")
        H.append("</ul></div>")

    rows = eng.answers()
    if rows:
        title = "Flags" if not eng.questions else f"題目與 Flags({sum(1 for _, v in rows if v)}/{len(rows)})"
        H.append(f"<h2>{_e(title)}</h2><div class='card'><ul>")
        for label, val in rows:
            ans = f"<code>{_e(val if reveal else mask(val))}</code>" if val else "<i>(未作答)</i>"
            H.append(f"<li><b>{_e(label)}</b>:{ans}</li>")
        H.append("</ul></div>")

    sug, g = suggest(eng)[:10], gaps(eng)
    if sug or g:
        H.append("<h2>下一步</h2><div class='card'><ul>")
        for x in g:
            H.append(f"<li class='warn'>⚠ {_e(x)}</li>")
        for s in sug:
            note = f" → <code>{_e(s.note)}</code>" if s.note else ""
            H.append(f"<li><code>{_e(s.host)}</code> <b>{_e(s.service)}</b>:{_e(s.text)}{note}</li>")
        H.append("</ul></div>")

    if eng.timeline:
        H.append("<h2>時間線</h2><div class='card'><ul>")
        for ev in eng.timeline[-60:]:
            H.append(f"<li><span class='meta'>{_e(short_time(ev.at))} [{_e(ev.kind)}]</span> {_e(ev.text)}</li>")
        H.append("</ul></div>")

    H.append("<p class='meta'>Foothold 產生 · 本檔不含任何外部資源</p></main></body></html>")
    return "\n".join(H) + "\n"
