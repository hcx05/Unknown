"""Single-file, offline HTML report and local read-only web dashboard.

Every value that came from a target (banners, hostnames, script output, notes)
is untrusted and goes through html.escape. No external scripts, fonts, images,
or stylesheets: the page works completely offline under a strict zero-JS CSP.
"""

from __future__ import annotations

from html import escape
from urllib.parse import urlencode

from .advisor import gaps, suggest
from .board import access_matrix, progress
from .report import SEV_ORDER, mask
from .store import Engagement, short_time

SEV_KEYS = ("critical", "high", "medium", "low", "info")
SEV_LABEL = {
    "critical": "嚴重 Critical",
    "high": "高 High",
    "medium": "中 Medium",
    "low": "低 Low",
    "info": "資訊 Info",
}

CSS = """
:root{
  --bg:#090514;--surface:rgba(255,255,255,.045);--surface-alt:rgba(255,255,255,.03);--fg:#ede9fe;--fg-2:#cfc6e8;--muted:#9f92be;
  --line:rgba(216,180,254,.15);--line-strong:rgba(216,180,254,.26);--accent:#a78bfa;--accent-soft:rgba(139,92,246,.22);--accent-ink:#090514;
  --crit:#e879f9;--crit-bg:rgba(232,121,249,.12);--high:#fb7185;--high-bg:rgba(251,113,133,.12);--med:#fbbf24;--med-bg:rgba(251,191,36,.12);
  --low:#38bdf8;--low-bg:rgba(56,189,248,.12);--info:#94a3b8;--info-bg:rgba(148,163,184,.12);
  --ok:#2dd4bf;--ok-bg:rgba(45,212,191,.12);--warn:#fbbf24;--warn-bg:rgba(251,191,36,.12);
  --radius:16px;--radius-sm:9px;
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{
  margin:0;color:var(--fg);background-color:var(--bg);
  background-image:
    radial-gradient(760px 480px at 10% -8%,rgba(124,58,237,.24),transparent 62%),
    radial-gradient(660px 460px at 90% 10%,rgba(147,51,234,.16),transparent 60%),
    radial-gradient(760px 480px at 48% 92%,rgba(109,40,217,.18),transparent 64%),
    linear-gradient(145deg,#100822 0%,#0a0517 44%,#110826 78%,#080412 100%);
  background-attachment:fixed;
  font:15px/1.6 "PingFang TC","Noto Sans TC","Microsoft JhengHei","Segoe UI",system-ui,-apple-system,sans-serif;
  -webkit-font-smoothing:antialiased;
}
code,.mono,.num{
  font-family:ui-monospace,"SFMono-Regular",Menlo,Consolas,"Liberation Mono",monospace;
  font-variant-numeric:tabular-nums;
}
code{
  font-size:13px;background:rgba(255,255,255,.05);border:1px solid rgba(216,180,254,.12);
  padding:1px 6px;border-radius:5px;color:#ede9fe;
}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
a:focus-visible,label.flt-btn:focus-visible{outline:2px solid var(--accent);outline-offset:2px}

.flt-radio{position:absolute;opacity:0;pointer-events:none;width:1px;height:1px;margin:0}

/* Top navigation bar: strict 3-zone contract */
.topbar{
  position:sticky;top:0;z-index:20;background:rgba(13,7,28,.66);
  backdrop-filter:blur(22px) saturate(160%);-webkit-backdrop-filter:blur(22px) saturate(160%);
  border-bottom:1px solid var(--line);
  box-shadow:inset 0 -1px 0 rgba(255,255,255,.06),0 12px 30px -16px rgba(3,1,12,.78);
}
.topbar-inner{
  max-width:1240px;margin:0 auto;padding:12px 24px;
  display:flex;align-items:center;justify-content:space-between;gap:32px;
}
.brand{
  font-size:17px;font-weight:700;letter-spacing:-0.02em;color:var(--fg);
  white-space:nowrap;flex-shrink:0;text-decoration:none;
}
.brand:hover{text-decoration:none}
.topnav{
  display:flex;align-items:center;gap:22px;overflow-x:auto;scrollbar-width:none;
}
.topnav::-webkit-scrollbar{display:none}
.topnav a{
  font-size:14px;font-weight:500;color:var(--fg-2);white-space:nowrap;flex-shrink:0;
  padding:4px 0;border-bottom:2px solid transparent;transition:color .15s,border-color .15s;
}
.topnav a:hover{color:var(--fg);border-bottom-color:var(--accent);text-decoration:none}
.top-action{
  font-size:13px;font-weight:600;white-space:nowrap;flex-shrink:0;
  padding:7px 14px;border-radius:var(--radius-sm);border:1px solid var(--line-strong);
  color:var(--fg);background:var(--accent-soft);transition:border-color .15s,background .15s;
}
.top-action:hover{border-color:var(--accent);text-decoration:none}
.top-action.primary{background:var(--accent);border-color:var(--accent);color:var(--accent-ink)}
.top-action.primary:hover{opacity:.92}

main{max-width:1240px;margin:0 auto;padding:28px 24px 72px}

/* Page Hero & Orientation */
.hero{margin-bottom:24px}
.hero-kicker{font-size:13px;color:var(--muted);margin-bottom:6px;display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.hero-kicker .sep{color:var(--line-strong)}
h1{
  margin:0 0 8px;font-size:clamp(24px,3vw,32px);font-weight:700;letter-spacing:-0.025em;
  line-height:1.2;text-wrap:balance;
}
.hero-lead{margin:0;color:var(--fg-2);font-size:15px;max-width:78ch}
.hero-lead strong{color:var(--fg)}
.hero-lead .domain-owned{color:var(--high);font-weight:700}

/* 3-column First-Time Reader Overview Grid */
.overview-grid{
  display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:16px;margin:20px 0 24px;
}
.panel,.filter-bar,.card,.host-card,.empty-state{
  background:linear-gradient(140deg,rgba(255,255,255,.055) 0%,rgba(167,139,250,.03) 42%,rgba(16,9,34,.42) 100%);
  border:1px solid var(--line);border-radius:var(--radius);
  backdrop-filter:blur(20px) saturate(155%);-webkit-backdrop-filter:blur(20px) saturate(155%);
  box-shadow:inset 0 1px 0 rgba(255,255,255,.14),inset 1px 0 0 rgba(255,255,255,.06),0 20px 44px -22px rgba(3,1,12,.84);
}
.panel{
  padding:18px 20px;display:flex;flex-direction:column;gap:12px;min-width:0;
}
.panel-head{display:flex;align-items:baseline;justify-content:space-between;gap:12px}
.panel-title{margin:0;font-size:14px;font-weight:700;color:var(--fg);letter-spacing:-0.01em}
.panel-sub{font-size:12px;color:var(--muted);white-space:nowrap}

.metric-row{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;padding-top:4px}
.metric{display:flex;flex-direction:column;gap:2px}
.metric-val{font-size:24px;font-weight:700;line-height:1.15;letter-spacing:-0.02em;color:var(--fg)}
.metric-lbl{font-size:12px;color:var(--muted)}

.scope-list{display:flex;flex-wrap:wrap;gap:6px;margin-top:2px}
.scope-note{font-size:13px;color:var(--fg-2);margin:0}

/* Severity distribution bar */
.sev-bar{
  display:flex;height:8px;border-radius:4px;overflow:hidden;background:var(--surface-alt);gap:2px;
}
.sev-seg{height:100%;min-width:4px}
.sev-seg.critical{background:var(--crit)}.sev-seg.high{background:var(--high)}
.sev-seg.medium{background:var(--med)}.sev-seg.low{background:var(--low)}.sev-seg.info{background:var(--info)}
.sev-counts{display:flex;flex-wrap:wrap;gap:10px 14px;font-size:13px;color:var(--fg-2)}
.sev-counts span{white-space:nowrap}
.top-list{margin:0;padding:0;list-style:none;display:flex;flex-direction:column;gap:6px;border-top:1px solid var(--line);padding-top:10px}
.top-list li{font-size:13px;display:flex;align-items:baseline;gap:8px;min-width:0}
.top-list .t-title{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--fg)}
.top-list .t-host{color:var(--muted);font-size:12px;flex-shrink:0}

/* Progress bars */
.prog-item{display:flex;flex-direction:column;gap:5px}
.prog-meta{display:flex;justify-content:space-between;align-items:baseline;font-size:13px;color:var(--fg-2)}
.prog-track{height:8px;background:var(--surface-alt);border-radius:4px;overflow:hidden}
.prog-fill{height:100%;background:var(--accent);border-radius:4px}
.prog-fill.ok{background:var(--ok)}

/* Filter Toolbar */
.filter-bar{
  background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);
  padding:16px 20px;margin:20px 0 28px;display:flex;flex-direction:column;gap:14px;
}
.filter-head{
  display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;
}
.filter-head-title{font-size:14px;font-weight:700;color:var(--fg)}
.filter-status{font-size:13px;color:var(--muted)}
.filter-status strong{color:var(--fg)}
.filter-groups{display:flex;flex-direction:column;gap:12px}
.filter-row{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.filter-label{font-size:13px;font-weight:600;color:var(--muted);min-width:56px;flex-shrink:0}
.filter-opts{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.flt-btn{
  display:inline-flex;align-items:center;gap:6px;cursor:pointer;user-select:none;
  font-size:13px;font-weight:500;line-height:1.2;white-space:nowrap;flex-shrink:0;
  padding:6px 12px;border-radius:var(--radius-sm);
  border:1px solid var(--line);background:var(--bg);color:var(--fg-2);
  transition:background .15s,border-color .15s,color .15s;text-decoration:none;
}
.flt-btn:hover{border-color:var(--accent);color:var(--fg);text-decoration:none}
.flt-btn.active{background:var(--accent);border-color:var(--accent);color:var(--accent-ink)}
.flt-btn .cnt{font-size:12px;opacity:.8}
.flt-reset{font-size:13px;font-weight:600;color:var(--accent);margin-left:auto;white-space:nowrap}

/* Sections */
.section{margin:34px 0 0;scroll-margin-top:72px}
.section-head{
  display:flex;align-items:baseline;justify-content:space-between;gap:16px;
  border-bottom:1px solid var(--line);padding-bottom:8px;margin-bottom:14px;
}
h2{margin:0;font-size:19px;font-weight:700;letter-spacing:-0.015em;color:var(--fg)}
.section-meta{font-size:13px;color:var(--muted);white-space:nowrap}

.card{
  background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);
  padding:16px 20px;margin:12px 0;overflow-x:auto;
}
.card-tight{padding:0;overflow-x:auto}

/* Tables */
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;padding:10px 14px;border-bottom:1px solid var(--line);vertical-align:top}
tr:last-child td{border-bottom:none}
th{
  color:var(--muted);font-weight:600;font-size:12px;background:var(--surface-alt);
  white-space:nowrap;
}
tbody tr:hover{background:var(--surface-alt)}
td.num-col,th.num-col{text-align:right;white-space:nowrap}
.col-sev{width:130px;white-space:nowrap}
.col-host{width:140px;white-space:nowrap}

/* Severity text labels (no pill bubbles, always paired with text) */
.sev{font-weight:700;font-size:13px;white-space:nowrap;display:inline-flex;align-items:center;gap:6px}
.sev::before{content:"";width:7px;height:7px;border-radius:2px;flex-shrink:0}
.sev.critical{color:var(--crit)}.sev.critical::before{background:var(--crit)}
.sev.high{color:var(--high)}.sev.high::before{background:var(--high)}
.sev.medium{color:var(--med)}.sev.medium::before{background:var(--med)}
.sev.low{color:var(--low)}.sev.low::before{background:var(--low)}
.sev.info{color:var(--info)}.sev.info::before{background:var(--info)}

.finding-title{font-weight:600;color:var(--fg)}
.finding-evidence{margin-top:4px;font-size:12px;color:var(--muted);word-break:break-word}

/* Host Cards */
.hosts-list{display:flex;flex-direction:column;gap:14px}
.host-card{
  background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);
  overflow:hidden;
}
.host-head{
  padding:14px 20px;background:var(--surface-alt);border-bottom:1px solid var(--line);
  display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap;
}
.host-id{display:flex;align-items:baseline;gap:10px;flex-wrap:wrap}
.host-ip{font-size:16px;font-weight:700;color:var(--fg);background:transparent;padding:0}
.host-names{font-size:13px;color:var(--fg-2)}
.host-os{font-size:13px;color:var(--muted)}
.host-stats{display:flex;align-items:center;gap:14px;font-size:13px;color:var(--muted);flex-wrap:wrap}
.owned{color:var(--ok);font-weight:700}
.host-body{padding:12px 20px 16px}
.host-body table{margin:0 -20px;width:calc(100% + 40px)}
.host-sub{margin-top:14px;padding-top:12px;border-top:1px solid var(--line)}
.host-sub-title{margin:0 0 8px;font-size:13px;font-weight:700;color:var(--fg-2)}

.bar{display:inline-block;width:76px;height:7px;background:var(--line);border-radius:4px;overflow:hidden;vertical-align:middle;margin-right:6px}
.bar i{display:block;height:100%;background:var(--accent)}

/* Lists & Summary */
.clean-list{margin:0;padding:0;list-style:none;display:flex;flex-direction:column;gap:8px}
.clean-list li{font-size:14px;line-height:1.55;padding:2px 0}
.summary-list{margin:0;padding-left:20px;display:flex;flex-direction:column;gap:6px}
.summary-list ul{margin:6px 0 2px;padding-left:20px}
.meta{color:var(--muted);font-size:13px}
.warn{color:var(--warn);font-weight:500}
.muted-note{margin:10px 0 0;font-size:13px;color:var(--muted)}
.empty-state{
  padding:28px 20px;text-align:center;color:var(--muted);font-size:14px;
  background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);
}
.empty-state p{margin:0 0 10px}

.two-col{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}

.footer{
  margin-top:48px;padding-top:16px;border-top:1px solid var(--line);
  display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap;
  font-size:13px;color:var(--muted);
}

@media (max-width:960px){
  .overview-grid,.two-col{grid-template-columns:1fr}
  .topbar-inner{padding:10px 16px;gap:16px}
  main{padding:20px 16px 56px}
}
@media (max-width:640px){
  .topnav{display:none}
  .host-body table{margin:0;width:100%}
  th,td{padding:8px 10px}
}
"""


def _e(s) -> str:
    return escape(str(s or ""), quote=True)


def _filter_href(host: str | None = None, severity: str | None = None) -> str:
    params: list[tuple[str, str]] = []
    if host:
        params.append(("host", host))
    if severity:
        params.append(("severity", severity))
    return "/?" + urlencode(params) if params else "/"


def _static_filter_css(host_count: int) -> str:
    """Pure-CSS radio filter rules for offline single-file HTML (zero JS)."""
    rules: list[str] = []
    active_sel = ['#fh-all:checked ~ .workspace label[for="fh-all"]',
                  '#fs-all:checked ~ .workspace label[for="fs-all"]']
    for i in range(host_count):
        active_sel.append(f'#fh-{i}:checked ~ .workspace label[for="fh-{i}"]')
        rules.append(f'#fh-{i}:checked ~ .workspace [data-host]:not([data-host="{i}"]){{display:none}}')
    for sev in SEV_KEYS:
        active_sel.append(f'#fs-{sev}:checked ~ .workspace label[for="fs-{sev}"]')
        rules.append(f'#fs-{sev}:checked ~ .workspace [data-sev]:not([data-sev="{sev}"]){{display:none}}')
    rules.insert(0, ",".join(active_sel) + "{background:var(--accent);border-color:var(--accent);color:var(--accent-ink)}")
    return "\n".join(rules)


def _overall_progress(eng: Engagement) -> tuple[int, int]:
    done = 0
    total = 0
    for h in eng.hosts:
        for s in h.services:
            d, t = progress(eng, h.ip, s)
            done += d
            total += t
        for x in h.local:
            total += 1
            if f"{h.ip}|local|{x['key']}" in eng.done:
                done += 1
    return done, total


def render(
    eng: Engagement,
    reveal: bool = False,
    omit_free_text: bool = False,
    *,
    host_filter: str = "",
    severity_filter: str = "",
    server_mode: bool = False,
) -> str:
    from .analysis import multi_host_creds, shared_secrets
    from .nxc import shares
    from .report import redacted, redacted_free, user_tag_line
    from .summary import SEV_ZH, domain_owned, executive, has_content, headline
    from . import timer
    from .topology import segments
    from .whatweb import tech_lines

    if not reveal:
        eng = redacted(eng, omit_free_text)
    elif omit_free_text:
        eng = redacted_free(eng)

    host_filter = (host_filter or "").strip()
    severity_filter = (severity_filter or "").strip().lower()
    if severity_filter and severity_filter not in SEV_ORDER:
        severity_filter = ""

    sorted_hosts = sorted(eng.hosts, key=lambda x: x.ip)
    host_idx = {h.ip: str(i) for i, h in enumerate(sorted_hosts)}
    owned = {v.rsplit(":", 1)[0] for c in eng.creds for v in c.valid_on}
    total_services = sum(len(h.services) for h in sorted_hosts)
    checks_done, checks_total = _overall_progress(eng)
    checks_pct = int(100 * checks_done / checks_total) if checks_total else 0

    sorted_findings = sorted(eng.findings, key=lambda x: (SEV_ORDER.get(x.severity, 9), x.id))
    sev_counts = {s: sum(1 for f in sorted_findings if f.severity == s) for s in SEV_KEYS}
    total_findings = len(sorted_findings)

    # Active server-side filtering
    active_filter = server_mode and bool(host_filter or severity_filter)
    visible_hosts = [h for h in sorted_hosts if not host_filter or h.ip == host_filter] if server_mode else sorted_hosts
    visible_findings = [
        f for f in sorted_findings
        if (not server_mode or not host_filter or f.host == host_filter)
        and (not server_mode or not severity_filter or f.severity == severity_filter)
    ]

    segs = segments(eng)
    ex = executive(eng)
    tag_line = user_tag_line(eng)
    timer_text = timer.line(eng)
    dom_owned = domain_owned(eng)
    hl_text = headline(eng)

    extra_css = "" if server_mode else _static_filter_css(len(sorted_hosts))

    H: list[str] = []
    H.append("<!doctype html><html lang='zh-Hant'><head><meta charset='utf-8'>")
    H.append("<meta name='viewport' content='width=device-width,initial-scale=1'>")
    H.append("<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">")
    H.append(f"<title>{_e(eng.name)} — Foothold</title>")
    H.append(f"<style>{CSS}{extra_css}</style></head><body>")

    # Pure-CSS filter radios in static single-file mode (must precede .workspace)
    if not server_mode:
        H.append("<input class='flt-radio' type='radio' name='fh' id='fh-all' checked>")
        for i in range(len(sorted_hosts)):
            H.append(f"<input class='flt-radio' type='radio' name='fh' id='fh-{i}'>")
        H.append("<input class='flt-radio' type='radio' name='fs' id='fs-all' checked>")
        for s in SEV_KEYS:
            H.append(f"<input class='flt-radio' type='radio' name='fs' id='fs-{s}'>")

    H.append("<div class='workspace'>")

    # Top bar (strict 3-zone contract: Brand — Nav links — 1 action)
    H.append("<header class='topbar'><div class='topbar-inner'>")
    H.append(f"<a class='brand' href='{'/' if server_mode else '#overview'}'>Foothold</a>")
    H.append("<nav class='topnav' aria-label='看板導覽'>")
    H.append("<a href='#overview'>總覽</a>")
    H.append("<a href='#findings'>主要發現</a>")
    H.append("<a href='#hosts'>主機與服務</a>")
    H.append("<a href='#access'>憑證與橫向</a>")
    H.append("<a href='#next'>進度與下一步</a>")
    H.append("</nav>")
    if active_filter:
        H.append("<a class='top-action primary' href='/'>清除篩選</a>")
    elif not reveal:
        H.append("<a class='top-action' href='#access'>敏感資料已遮蔽</a>")
    else:
        H.append("<a class='top-action' href='#access'>操作者明文檢視</a>")
    H.append("</div></header>")

    H.append("<main>")

    # Hero / Page orientation for first-time readers
    kicker_parts: list[str] = []
    if eng.platform:
        kicker_parts.append(f"<span>{_e(eng.platform)}</span>")
    if eng.domain:
        kicker_parts.append(f"<span>網域 <code>{_e(eng.domain)}</code></span>")
    kicker_parts.append("<span>本機唯讀 · 離線運作</span>")
    if not reveal:
        kicker_parts.append("<span>密碼與 Flag 已遮蔽</span>")
    if timer_text:
        kicker_parts.append(f"<span class='num'>{_e(timer_text)}</span>")

    H.append("<section class='hero' id='overview'>")
    kicker_sep = " <span class='sep'>·</span> "
    H.append(f"<div class='hero-kicker'>{kicker_sep.join(kicker_parts)}</div>")
    H.append(f"<h1>{_e(eng.name)}</h1>")
    if dom_owned:
        H.append(f"<p class='hero-lead'><span class='domain-owned'>{_e(hl_text)}</span> — 首次檢視可先透過下方三張總覽卡掌握授權範圍、主要發現與目前枚舉進度，並利用篩選列快速聚焦特定主機或嚴重度。</p>")
    else:
        H.append(f"<p class='hero-lead'><strong>{_e(hl_text)}</strong> — 首次檢視可先透過下方三張總覽卡掌握授權範圍、主要發現與目前枚舉進度，並利用篩選列快速聚焦特定主機或嚴重度。</p>")
    if tag_line:
        H.append(f"<div class='meta' style='margin-top:8px'>帳號 {len(eng.users)} ｜ {_e(tag_line)}</div>")
    H.append("</section>")

    # 3-Column First-Time Reader Overview: Scope | Key Findings | Progress
    H.append("<section class='overview-grid' aria-label='測試範圍、主要發現與進度總覽'>")

    # Card 1: Scope & Attack Surface
    H.append("<div class='panel'>")
    H.append("<div class='panel-head'><h3 class='panel-title'>測試範圍與資產</h3><span class='panel-sub'>Scope</span></div>")
    if eng.scope:
        scope_html = " ".join(f"<code>{_e(s)}</code>" for s in eng.scope)
        H.append(f"<div class='scope-list'>{scope_html}</div>")
    else:
        H.append("<p class='scope-note'>(尚未設定授權 Scope)</p>")
    H.append("<div class='metric-row'>")
    H.append(f"<div class='metric'><span class='metric-val num'>{len(sorted_hosts)}</span><span class='metric-lbl'>已發現主機</span></div>")
    H.append(f"<div class='metric'><span class='metric-val num'>{total_services}</span><span class='metric-lbl'>開放服務</span></div>")
    H.append(f"<div class='metric'><span class='metric-val num'>{len(eng.creds)}</span><span class='metric-lbl'>已收錄憑證</span></div>")
    H.append(f"<div class='metric'><span class='metric-val num'>{len(segs) or len(eng.scope)}</span><span class='metric-lbl'>涵蓋網段</span></div>")
    H.append("</div></div>")

    # Card 2: Key Findings
    H.append("<div class='panel'>")
    H.append(f"<div class='panel-head'><h3 class='panel-title'>主要發現</h3><span class='panel-sub num'>{total_findings} 筆 Findings</span></div>")
    if total_findings:
        bar_parts = []
        for s in SEV_KEYS:
            if sev_counts[s]:
                bar_parts.append(f"<span class='sev-seg {s}' style='flex:{sev_counts[s]}'></span>")
        H.append(f"<div class='sev-bar' aria-label='嚴重度分佈'>{''.join(bar_parts)}</div>")
        counts_html = "".join(
            f"<span><span class='sev {s}'>{_e(SEV_ZH.get(s, s))}</span> <b class='num'>{sev_counts[s]}</b></span>"
            for s in SEV_KEYS if sev_counts[s]
        )
        H.append(f"<div class='sev-counts'>{counts_html}</div>")
        H.append("<ul class='top-list'>")
        for f in ex["top"]:
            f_sev = f.severity if f.severity in SEV_ORDER else "info"
            host_tag = f"<span class='t-host mono'>{_e(f.host)}</span>" if f.host else ""
            H.append(f"<li><span class='sev {f_sev}'>{_e(SEV_ZH.get(f_sev, f_sev))}</span><span class='t-title'>{_e(f.title)}</span>{host_tag}</li>")
        H.append("</ul>")
    else:
        H.append("<p class='scope-note'>目前尚未登錄 Findings。可透過 CLI 的 <code>foothold observe</code> 或 <code>foothold finding</code> 新增發現。</p>")
    H.append("</div>")

    # Card 3: Testing Progress
    owned_pct = int(100 * len(owned) / len(sorted_hosts)) if sorted_hosts else 0
    q_total = len(eng.questions)
    q_done = ex["answered"]
    q_pct = int(100 * q_done / q_total) if q_total else (100 if eng.flags else 0)
    H.append("<div class='panel'>")
    H.append(f"<div class='panel-head'><h3 class='panel-title'>測試進度</h3><span class='panel-sub num'>{checks_pct}% 檢查項</span></div>")
    H.append("<div class='prog-item'>")
    H.append(f"<div class='prog-meta'><span>服務與提權檢查項</span><span class='num'>{checks_done}/{checks_total} ({checks_pct}%)</span></div>")
    H.append(f"<div class='prog-track'><div class='prog-fill' style='width:{checks_pct}%'></div></div>")
    H.append("</div>")
    H.append("<div class='prog-item'>")
    H.append(f"<div class='prog-meta'><span>已取得存取主機</span><span class='num'>{len(owned)}/{len(sorted_hosts)} ({owned_pct}%)</span></div>")
    H.append(f"<div class='prog-track'><div class='prog-fill ok' style='width:{owned_pct}%'></div></div>")
    H.append("</div>")
    if q_total:
        H.append("<div class='prog-item'>")
        H.append(f"<div class='prog-meta'><span>題目與 Flags</span><span class='num'>{q_done}/{q_total} ({q_pct}%)</span></div>")
        H.append(f"<div class='prog-track'><div class='prog-fill' style='width:{q_pct}%'></div></div>")
        H.append("</div>")
    else:
        H.append("<div class='prog-item'>")
        H.append(f"<div class='prog-meta'><span>已取得 Flags</span><span class='num'>{len(eng.flags)}</span></div>")
        H.append(f"<div class='prog-track'><div class='prog-fill' style='width:{q_pct}%'></div></div>")
        H.append("</div>")
    H.append("</div>")

    H.append("</section>")

    # Executive Summary (keeps literal "<h2>摘要</h2>" for existing tests)
    if has_content(ex):
        H.append("<section class='section' id='summary'>")
        H.append("<div class='section-head'><h2>摘要</h2><span class='section-meta'>重點脈絡</span></div>")
        H.append("<div class='card'><ul class='summary-list'>")
        if ex["counts"]:
            H.append("<li>Findings：" + "、".join(f"{_e(SEV_ZH.get(s, s))} {n}" for s, n in ex["counts"].items()) + "<ul>")
            H += [
                f"<li><b>{_e(f.title)}</b>" + (f" <span class='meta mono'>{_e(f.host)}</span>" if f.host else "") + "</li>"
                for f in ex["top"]
            ]
            H.append("</ul></li>")
        if ex["owned"]:
            H.append("<li>已取得存取：" + ", ".join(f"<code>{_e(ip)}</code>" for ip in ex["owned"]) + "</li>")
        if ex["path"]:
            H.append("<li>攻擊路徑：" + " → ".join(_e(p) for p in ex["path"][:8]) + (" → …" if len(ex["path"]) > 8 else "") + "</li>")
        if ex["questions"]:
            H.append(f"<li>題目：<span class='num'>{ex['answered']}/{ex['questions']}</span></li>")
        H.append("</ul></div></section>")

    # Interactive Filter Bar (Host x Severity — zero-JS in both server and static mode)
    if sorted_hosts or sorted_findings:
        H.append("<section class='filter-bar' aria-label='篩選條件'>")
        H.append("<div class='filter-head'>")
        H.append("<span class='filter-head-title'>依主機與嚴重度篩選</span>")
        if server_mode:
            if active_filter:
                parts = []
                if host_filter:
                    parts.append(f"主機 <code>{_e(host_filter)}</code>")
                if severity_filter:
                    parts.append(f"嚴重度 <strong>{_e(SEV_ZH.get(severity_filter, severity_filter))}</strong>")
                H.append(
                    f"<span class='filter-status'>已篩選：{' · '.join(parts)} — "
                    f"Findings <strong class='num'>{len(visible_findings)}/{total_findings}</strong>、"
                    f"主機 <strong class='num'>{len(visible_hosts)}/{len(sorted_hosts)}</strong></span>"
                )
            else:
                H.append(f"<span class='filter-status'>顯示全部 <strong class='num'>{len(sorted_hosts)}</strong> 台主機與 <strong class='num'>{total_findings}</strong> 筆 Findings</span>")
        else:
            H.append("<span class='filter-status'>點選下方條件即時篩選（純離線無腳本運作）</span>")
        H.append("</div>")

        H.append("<div class='filter-groups'>")
        # Host filter row
        if sorted_hosts:
            H.append("<div class='filter-row'><span class='filter-label'>主機</span><div class='filter-opts'>")
            if server_mode:
                cls = "flt-btn active" if not host_filter else "flt-btn"
                H.append(f"<a class='{cls}' href='{_e(_filter_href(None, severity_filter or None))}'>全部主機 <span class='cnt num'>{len(sorted_hosts)}</span></a>")
                for h in sorted_hosts:
                    f_cnt = sum(1 for f in sorted_findings if f.host == h.ip)
                    short_name = f" · {h.hostnames[0].split('.')[0]}" if h.hostnames else ""
                    cls = "flt-btn active" if host_filter == h.ip else "flt-btn"
                    href = _filter_href(h.ip, severity_filter or None)
                    H.append(f"<a class='{cls}' href='{_e(href)}'><span class='mono'>{_e(h.ip)}</span>{_e(short_name)} <span class='cnt num'>{f_cnt}</span></a>")
            else:
                H.append(f"<label class='flt-btn' for='fh-all'>全部主機 <span class='cnt num'>{len(sorted_hosts)}</span></label>")
                for i, h in enumerate(sorted_hosts):
                    f_cnt = sum(1 for f in sorted_findings if f.host == h.ip)
                    short_name = f" · {h.hostnames[0].split('.')[0]}" if h.hostnames else ""
                    H.append(f"<label class='flt-btn' for='fh-{i}'><span class='mono'>{_e(h.ip)}</span>{_e(short_name)} <span class='cnt num'>{f_cnt}</span></label>")
            H.append("</div></div>")

        # Severity filter row
        H.append("<div class='filter-row'><span class='filter-label'>嚴重度</span><div class='filter-opts'>")
        if server_mode:
            cls = "flt-btn active" if not severity_filter else "flt-btn"
            H.append(f"<a class='{cls}' href='{_e(_filter_href(host_filter or None, None))}'>全部嚴重度 <span class='cnt num'>{total_findings}</span></a>")
            for s in SEV_KEYS:
                cls = "flt-btn active" if severity_filter == s else "flt-btn"
                href = _filter_href(host_filter or None, s)
                H.append(f"<a class='{cls}' href='{_e(href)}'>{_e(SEV_ZH.get(s, s))} <span class='cnt num'>{sev_counts[s]}</span></a>")
            if active_filter:
                H.append("<a class='flt-reset' href='/'>重設全部</a>")
        else:
            H.append(f"<label class='flt-btn' for='fs-all'>全部嚴重度 <span class='cnt num'>{total_findings}</span></label>")
            for s in SEV_KEYS:
                H.append(f"<label class='flt-btn' for='fs-{s}'>{_e(SEV_ZH.get(s, s))} <span class='cnt num'>{sev_counts[s]}</span></label>")
        H.append("</div></div>")
        H.append("</div></section>")

    # Findings Section
    H.append("<section class='section' id='findings'>")
    H.append(f"<div class='section-head'><h2>Findings</h2><span class='section-meta num'>{len(visible_findings)} 筆</span></div>")
    if visible_findings:
        H.append("<div class='card card-tight'><table><thead><tr><th class='col-sev'>嚴重度</th><th>標題</th><th class='col-host'>主機</th><th>說明</th></tr></thead><tbody>")
        for f in visible_findings:
            sev = f.severity if f.severity in SEV_ORDER else "info"
            h_attr = host_idx.get(f.host, "none")
            ev_html = f"<div class='finding-evidence'>證據：<code>{_e(f.evidence)}</code></div>" if f.evidence else ""
            H.append(
                f"<tr data-host='{h_attr}' data-sev='{sev}'>"
                f"<td class='col-sev'><span class='sev {sev}'>{_e(SEV_LABEL.get(sev, f.severity))}</span></td>"
                f"<td><div class='finding-title'>{_e(f.title)}</div>{ev_html}</td>"
                f"<td class='col-host'><code>{_e(f.host or '-')}</code></td>"
                f"<td>{_e(f.detail or '—')}</td>"
                f"</tr>"
            )
        H.append("</tbody></table></div>")
    else:
        H.append("<div class='empty-state'>")
        if active_filter:
            H.append("<p>目前的主機與嚴重度篩選條件下沒有符合的 Finding。</p><a class='flt-btn active' href='/'>顯示全部 Findings</a>")
        else:
            H.append("<p>目前尚未記錄 Findings。</p>")
        H.append("</div>")
    H.append("</section>")

    # Hosts & Services Section
    if sorted_hosts:
        H.append("<section class='section' id='hosts'>")
        H.append(f"<div class='section-head'><h2>主機與服務</h2><span class='section-meta num'>{len(visible_hosts)} 台</span></div>")
        if visible_hosts:
            H.append("<div class='hosts-list'>")
            for h in visible_hosts:
                idx = host_idx[h.ip]
                h_done = sum(progress(eng, h.ip, s)[0] for s in h.services) + sum(1 for x in h.local if f"{h.ip}|local|{x['key']}" in eng.done)
                h_total = sum(progress(eng, h.ip, s)[1] for s in h.services) + len(h.local)
                h_pct = int(100 * h_done / h_total) if h_total else 0
                h_findings = sum(1 for f in sorted_findings if f.host == h.ip)
                tag = "<span class='owned'>◆ 已有可用憑證</span>" if h.ip in owned else "<span>◇ 尚未取得憑證</span>"
                names = f"<span class='host-names'>{_e(', '.join(h.hostnames))}</span>" if h.hostnames else ""
                os_ = f"<span class='host-os'>— {_e(h.os)}</span>" if h.os else ""

                H.append(f"<article class='host-card' data-host='{idx}'>")
                H.append("<div class='host-head'>")
                H.append(f"<div class='host-id'><code class='host-ip'>{_e(h.ip)}</code>{names}{os_}</div>")
                H.append(
                    f"<div class='host-stats'>{tag}"
                    f"<span class='num'>服務 {len(h.services)}</span>"
                    f"<span class='num'>Findings {h_findings}</span>"
                    f"<span class='num'>進度 {h_done}/{h_total} ({h_pct}%)</span>"
                    f"</div></div>"
                )
                H.append("<div class='host-body'>")
                if h.services:
                    H.append("<table><thead><tr><th>Port</th><th>服務</th><th>版本與資訊</th><th>檢查進度</th></tr></thead><tbody>")
                    for s in sorted(h.services, key=lambda x: (x.proto, x.port)):
                        d, t = progress(eng, h.ip, s)
                        pct = int(100 * d / t) if t else 0
                        bar = f"<span class='bar'><i style='width:{pct}%'></i></span><span class='num'>{d}/{t}</span>" if t else "—"
                        ver = " ".join(x for x in (s.product, s.version, s.extra) if x) or "—"
                        H.append(
                            f"<tr><td><code>{_e(s.key)}</code></td><td>{_e(s.name or '?')}</td>"
                            f"<td>{_e(ver)}</td><td>{bar}</td></tr>"
                        )
                    H.append("</tbody></table>")

                live_paths = [
                    (s.key, p)
                    for s in sorted(h.services, key=lambda x: (x.proto, x.port))
                    for p in s.paths if p.get("status") != 404
                ]
                if live_paths:
                    H.append("<div class='host-sub'><p class='host-sub-title'>Web 路徑探索</p><ul class='clean-list'>")
                    for k, p in live_paths[:12]:
                        st = int(p.get("status", 0))
                        H.append(f"<li><code>{_e(k)}</code> <span class='num'>{st}</span> <code>{_e(p.get('path', ''))}</code></li>")
                    if len(live_paths) > 12:
                        H.append(f"<li class='meta'>…另 {len(live_paths) - 12} 條路徑</li>")
                    H.append("</ul></div>")

                tech = [(s.key, ln) for s in sorted(h.services, key=lambda x: (x.proto, x.port)) for ln in tech_lines(s)]
                if tech:
                    H.append("<div class='host-sub'><p class='host-sub-title'>網站指紋</p><ul class='clean-list'>")
                    H += [f"<li><code>{_e(k)}</code> {_e(ln)}</li>" for k, ln in tech]
                    H.append("</ul></div>")

                sh = [x for s in h.services for x in shares(s)]
                if sh:
                    H.append("<div class='host-sub'><p class='host-sub-title'>SMB share</p><table><thead><tr><th>Share</th><th>權限</th><th>帳號</th></tr></thead><tbody>")
                    H += [f"<tr><td><code>{_e(n)}</code></td><td>{_e(p)}</td><td>{_e(w)}</td></tr>" for n, p, w in sh]
                    H.append("</tbody></table></div>")

                if h.local:
                    H.append("<div class='host-sub'><p class='host-sub-title'>本機提權線索</p><ul class='clean-list'>")
                    for x in h.local:
                        done_mark = "✓ " if f"{h.ip}|local|{x['key']}" in eng.done else "· "
                        H.append(f"<li>{done_mark}{_e(x['text'])}</li>")
                    H.append("</ul></div>")

                H.append("</div></article>")
            H.append("</div>")
        else:
            H.append(f"<div class='empty-state'><p>找不到符合主機 <code>{_e(host_filter)}</code> 的記錄。</p><a class='flt-btn active' href='/'>顯示全部主機</a></div>")
        H.append("</section>")

    # Network Segments & Pivots
    if len(segs) > 1 or eng.pivots:
        H.append("<section class='section' id='topology'>")
        H.append(f"<div class='section-head'><h2>網段與樞紐</h2><span class='section-meta num'>{len(segs)} 個網段</span></div>")
        H.append("<div class='card card-tight'><table><thead><tr><th>網段</th><th class='num-col'>主機數</th><th>到達方式</th></tr></thead><tbody>")
        for sg in segs:
            H.append(f"<tr><td><code>{_e(sg.network)}</code></td><td class='num-col num'>{len(sg.hosts)}</td><td>{_e(sg.reach)}</td></tr>")
        H.append("</tbody></table></div></section>")

    # Credentials, Access Matrix & Password Reuse
    shared = shared_secrets(eng)
    multi = multi_host_creds(eng)
    matrix = access_matrix(eng)
    if eng.creds or shared or multi:
        H.append("<section class='section' id='access'>")
        H.append(f"<div class='section-head'><h2>憑證</h2><span class='section-meta num'>{len(eng.creds)} 組</span></div>")
        if eng.creds:
            H.append("<div class='card card-tight'><table><thead><tr><th>#</th><th>使用者</th><th>類型</th><th>內容</th><th>可用於</th></tr></thead><tbody>")
            for c in eng.creds:
                who = f"{c.domain}\\{c.user}" if c.domain else c.user
                secret = c.secret if reveal else mask(c.secret)
                where = ", ".join(f"<code>{_e(w)}</code>" for w in sorted(c.valid_on)) or "—"
                H.append(
                    f"<tr><td class='num'>{c.id}</td><td><code>{_e(who)}</code></td><td>{_e(c.kind)}</td>"
                    f"<td><code>{_e(secret)}</code></td><td>{where}</td></tr>"
                )
            H.append("</tbody></table></div>")
            if not reveal:
                H.append("<p class='muted-note'>密碼、雜湊與 flag 已遮蔽。</p>")

        if shared or multi or matrix:
            H.append("<div class='card'>")
            H.append("<h3 class='panel-title' style='margin-bottom:10px'>密碼重用與橫向</h3><ul class='clean-list'>")
            for grp in shared:
                users_s = "、".join(_e(u) for u in grp["users"][:10])
                H.append(f"<li><strong class='num'>{grp['count']}</strong> 個帳號共用同一{_e(grp['kind'])}（<code>{_e(mask(grp['secret']))}</code>）：{users_s}</li>")
            for m in multi:
                hosts_s = ", ".join(f"<code>{_e(ip)}</code>" for ip in m["hosts"])
                H.append(f"<li><code>{_e(m['who'])}</code>（#{m['id']}）在 <strong class='num'>{len(m['hosts'])}</strong> 台主機有效：{hosts_s}</li>")
            if not shared and not multi and matrix:
                for who, where in matrix:
                    H.append(f"<li><code>{_e(who)}</code> → {', '.join(f'<code>{_e(w)}</code>' for w in where)}</li>")
            H.append("</ul></div>")
        H.append("</section>")

    # Questions & Flags
    rows = eng.answers()
    if rows:
        done_rows = sum(1 for _, v in rows if v)
        title = "Flags" if not eng.questions else f"題目與 Flags({done_rows}/{len(rows)})"
        H.append("<section class='section' id='flags'>")
        H.append(f"<div class='section-head'><h2>{_e(title)}</h2><span class='section-meta num'>{done_rows}/{len(rows)}</span></div>")
        H.append("<div class='card card-tight'><table><thead><tr><th>項目</th><th>狀態</th><th>內容</th></tr></thead><tbody>")
        for label, val in rows:
            status = "已作答" if val else "待作答"
            ans = f"<code>{_e(val if reveal else mask(val))}</code>" if val else "<i>(未作答)</i>"
            H.append(f"<tr><td><b>{_e(label)}</b></td><td class='meta'>{status}</td><td>{ans}</td></tr>")
        H.append("</tbody></table></div></section>")

    # Next Steps & Timeline (2-column on desktop)
    sug_all = suggest(eng, host_ip=host_filter if (server_mode and host_filter) else None)[:12]
    g_list = gaps(eng)
    timeline_rows = [
        ev for ev in eng.timeline[-60:]
        if not server_mode or not host_filter or not ev.host or ev.host == host_filter
    ]

    if sug_all or g_list or timeline_rows:
        H.append("<section class='section' id='next'>")
        H.append("<div class='two-col'>")

        # Next steps column
        H.append("<div>")
        H.append(f"<div class='section-head'><h2>下一步</h2><span class='section-meta num'>{len(sug_all)} 條建議</span></div>")
        if sug_all or g_list:
            H.append("<div class='card'><ul class='clean-list'>")
            for x in g_list:
                H.append(f"<li class='warn'>⚠ {_e(x)}</li>")
            for s in sug_all:
                h_attr = host_idx.get(s.host, "none")
                note = f" → <code>{_e(s.note)}</code>" if s.note else ""
                H.append(f"<li data-host='{h_attr}'><code>{_e(s.host)}</code> <b>{_e(s.service)}</b>：{_e(s.text)}{note}</li>")
            H.append("</ul></div>")
        else:
            H.append("<div class='empty-state'><p>目前沒有待辦建議。</p></div>")
        H.append("</div>")

        # Timeline column
        H.append("<div>")
        H.append(f"<div class='section-head'><h2>時間線</h2><span class='section-meta num'>最近 {len(timeline_rows)} 筆</span></div>")
        if timeline_rows:
            H.append("<div class='card'><ul class='clean-list'>")
            for ev in reversed(timeline_rows):
                h_attr = f" data-host='{host_idx[ev.host]}'" if (ev.host and ev.host in host_idx) else ""
                host_bit = f" <code>{_e(ev.host)}</code>" if ev.host else ""
                H.append(f"<li{h_attr}><span class='meta num'>{_e(short_time(ev.at))} [{_e(ev.kind)}]</span>{host_bit} {_e(ev.text)}</li>")
            H.append("</ul></div>")
        else:
            H.append("<div class='empty-state'><p>尚無時間線記錄。</p></div>")
        H.append("</div>")

        H.append("</div></section>")

    H.append("<footer class='footer'><span>Foothold 本機唯讀看板 · 本頁不含任何外部資源或執行腳本</span><span>離線模式 · 敏感資料預設遮蔽</span></footer>")
    H.append("</main></div></body></html>")
    return "\n".join(H) + "\n"
