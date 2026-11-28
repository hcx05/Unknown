"""Writeup skeleton in the HTB-Academy house style.

Structure mirrors the user's existing writeups:
  # <name> — Writeup / quote header / ## 答案 / ## 0. 背景 / ## 1. 偵察 /
  ## 2..N steps (from timeline milestones) / ## 攻擊鏈總結 / ## 學習重點 / ## 防禦

Facts come from the engagement; prose is left as <!-- TODO --> prompts for the
author (or Claude via the skill) to fill. Flags and secrets masked by default.
"""

from __future__ import annotations

import re

from . import shell
from .mdsafe import cell, code
from .report import SEV_ORDER, mask
from .store import Engagement, short_time

# Remediation lines for findings Foothold itself can propose (see observe.py).
REMEDIATION = {
    "SSH 支援不安全的演算法": "依 ssh-audit 建議移除弱的金鑰交換、加密與 MAC 演算法(sshd_config 的 KexAlgorithms/Ciphers/MACs),並更新 OpenSSH。",
    "SNMP 輸出洩漏疑似帳密": "不要把帳密放在程式參數或 SNMP 可讀的欄位;改掉預設 community 並限制可查詢的 MIB 與來源。洩漏的帳密立即輪替。",
    "WordPress 上傳目錄可列表": "Web server 關閉 wp-content/uploads 的目錄列表(Options -Indexes 或 autoindex off)。",
    "WordPress 元件有已知弱點版本": "更新 WordPress 核心、外掛與主題;移除不用的外掛;定期以 WPScan 等工具檢查。",
    "SMB 簽章未強制": "所有主機強制 SMB signing(GPO:Microsoft network server: Digitally sign communications (always) = Enabled)。",
    "FTP 允許匿名登入": "停用匿名登入;確實需要時限定唯讀、隔離目錄,且不放敏感檔。",
    "網站暴露 .git 目錄": "不要把 .git 部署到網站根目錄;Web server 拒絕 /.git 路徑;外洩過的帳密全部輪替。",
    "SNMP 以預設 community 回應": "改掉 public/private 等預設 community,改用 SNMPv3 並以 ACL 限定管理端。",
    "Redis 未要求認證": "設定 requirepass/ACL、bind 到內部介面並保持 protected-mode。",
    "MongoDB 未要求認證": "啟用 authorization,只 bind 內部介面。",
    "NFS 對任意主機匯出": "限定匯出對象主機,使用 root_squash,不要匯出含敏感資料的目錄。",
    "SMB share 可寫": "收緊 share 與 NTFS 權限,只給需要寫入的群組;監控異常寫入(例如 .lnk/.scf 檔)。",
    "SMB 匿名可讀 share": "停用 null session 與 guest 存取(RestrictAnonymous、停用 Guest 帳號),share 權限移除 Everyone/ANONYMOUS LOGON。",
    "帳號不需 Kerberos 預驗證": "移除帳號的「不需要 Kerberos 預先驗證」設定(DONT_REQ_PREAUTH);確實需要的帳號改用長且隨機的密碼。",
    "Rsync 可匿名列出模組": "rsync 模組設定 auth users 與 secrets file,或只綁定內部介面。",
    "MySQL 帳號空密碼": "替所有帳號設定強密碼,移除匿名帳號,root 只允許本機登入。",
    "MSSQL 帳號空密碼": "替 sa 與所有 SQL 登入設定強密碼,不需要時停用 sa 與混合驗證。",
    "SMTP 開放轉寄": "只允許已認證使用者或內部網段轉寄(relay restrictions)。",
    "IPMI 2.0 RAKP 雜湊可被取得": "這是 IPMI 2.0 協定設計問題:BMC 只放在隔離管理網段並以 ACL 限制來源,所有 BMC 帳號改用長且隨機的密碼。",
    "IPMI 接受 cipher 0(認證繞過)": "停用 cipher suite 0,更新 BMC 韌體,BMC 只放在隔離的管理網段。",
    "DNS 允許 zone transfer": "AXFR 只允許指定的次要 DNS 伺服器(allow-transfer)。",
    "SNMP community 字串可被猜中": "改用 SNMPv3(認證+加密);v1/v2c 不可避免時改成長且隨機的 community,並以 ACL 限制來源。",
    "開放明文 Telnet 服務": "關閉 Telnet,改用 SSH;設備只能用 Telnet 時限制來源網段並放在管理網段。",
    "開放 R-Services": "停用 rexec/rlogin/rsh,移除 .rhosts 與 hosts.equiv 信任,改用 SSH。",
    "服務帳號弱密碼(Kerberoast 可離線破解)": "服務帳號改用 gMSA 或 25 字元以上隨機密碼;停用 RC4 加密的票證;監控大量 TGS 請求(事件 4769)。",
    "不需預驗證的帳號使用弱密碼": "移除 DONT_REQ_PREAUTH 並重設這些帳號的密碼為長且隨機的密碼。",
    "使用者弱密碼(NetNTLMv2 可離線破解)": "強制長密碼/密碼片語政策,封鎖常見密碼清單;重設被破解帳號的密碼。",
    "網路啟用 LLMNR/NBT-NS(可被毒化)": "以 GPO 停用 LLMNR(Turn off multicast name resolution)與各網卡的 NetBIOS over TCP/IP;強制 SMB 簽章。",
    "帳號描述欄疑似含密碼": "清掉所有帳號描述/備註欄裡的密碼並輪替這些帳號的密碼;定期稽核 description 屬性。",
    "未設定帳號鎖定": "設定帳號鎖定門檻(例如 5–10 次)與觀察時間,並監控大量失敗登入。",
    "密碼最短長度過短": "最短長度至少 12 字元,搭配禁用常見密碼清單(或 Fine-Grained Password Policy)。",
    "非 DC 主機啟用無限制委派": "移除非 DC 主機的無限制委派,改用限制委派(constrained / RBCD);敏感帳號設「帳號是敏感的,無法委派」或加入 Protected Users。",
    "HTTP 允許 PUT/DELETE 等危險方法": "Web server 停用不需要的 HTTP 方法(PUT、DELETE、TRACE)。",
}

_STEP_KINDS = ("milestone", "flag")


def _steps(eng: Engagement) -> list:
    steps = []
    for ev in eng.timeline:
        # findings were logged as milestones before 0.5; they are not attack steps
        if ev.kind in _STEP_KINDS and ev.text != "engagement 建立" and not ev.text.startswith("finding #"):
            steps.append(ev)
    return steps


MAX_CMDS_PER_STEP = 20
_SCANNER = re.compile(r"^(sudo\s+)?(nmap|rustscan|masscan|naabu)\b")


def _cmd_block(eng: Engagement, cmds: list[dict], reveal: bool) -> list[str]:
    if not cmds:
        return ["```bash", "# 指令", "```"]
    secrets = set()
    if not reveal:
        secrets = {c.secret for c in eng.creds if len(c.secret) >= 4} | {v for v in eng.flags.values() if len(v) >= 4}
    body = []
    for c in cmds[:MAX_CMDS_PER_STEP]:
        text = c["cmd"]
        for s in sorted(secrets, key=len, reverse=True):
            text = text.replace(s, mask(s))
        body.append(text.replace("```", "ˋˋˋ"))
    if len(cmds) > MAX_CMDS_PER_STEP:
        body.append(f"# …另 {len(cmds) - MAX_CMDS_PER_STEP} 條(foothold cmds)")
    return ["```bash", *body, "```"]


def _notes_used(eng: Engagement) -> list[str]:
    """Pentest-Note pages behind the checks marked done, in the order they were done."""
    from . import kb
    out = []
    for key in eng.done:
        parts = key.split("|")
        if len(parts) != 3 or parts[1] == "local":
            continue
        h = eng.host(parts[0])
        svc = next((s for s in h.services if s.key == parts[1]), None) if h else None
        pb = kb.for_service(svc.port, svc.name) if svc else None
        t = next((t for t in pb.topics if t.id == parts[2]), None) if pb else None
        note = kb.note_for(pb, t) if t else ""
        if note and note not in out:
            out.append(note)
    return out


def _step_title(ev) -> str:
    """'flag q2 密碼' -> '回答 q2 密碼'; other milestones unchanged."""
    if ev.kind == "flag" and ev.text.startswith("flag "):
        return "回答 " + ev.text[5:]
    return ev.text


def render(eng: Engagement, reveal: bool = False) -> str:
    L: list[str] = [f"# {cell(eng.name)} — Writeup", ""]
    primary = eng.hosts[0] if eng.hosts else None
    hdr = [f"> {cell(eng.platform) or '<!-- 平台 / 模組 -->'}"]
    if primary:
        names = f" ({cell(', '.join(primary.hostnames))})" if primary.hostnames else ""
        extra = f",另 {len(eng.hosts) - 1} 台" if len(eng.hosts) > 1 else ""
        hdr.append(f"> 目標:{code(primary.ip)}{names}{extra}")
    given = [c for c in eng.creds if c.source in ("given", "provided", "授權")]
    if given:
        c = given[0]
        who = f"{c.domain}\\{c.user}" if c.domain else c.user
        hdr.append(f"> 授權帳號:{code(who + ' : ' + (c.secret if reveal else mask(c.secret)))}")
    from .summary import headline
    hl = headline(eng)
    if hl:
        hdr.append(f"> 結果:{cell(hl)}")
    hdr.append(f"> 日期:{eng.created[:10]}")
    L += ["\n".join(hdr), "", "---", ""]

    # answers
    L += ["## 答案", ""]
    labels = list(eng.questions) + [k for k in eng.flags if k not in eng.questions]
    if labels:
        L += ["| 題目 | 答案 |", "|------|------|"]
        for label in labels:
            val = eng.flags.get(label)
            ans = f"**{code(val if reveal else mask(val))}**" if val else "<!-- TODO: 未作答 -->"
            L.append(f"| {cell(label)} | {ans} |")
    else:
        L.append("<!-- TODO: 還沒有 flag;拿到後 `foothold flag <題目> <答案>` 再重產 -->")
    L += ["", "---", ""]

    L += ["## 0. 背景", "", "<!-- TODO: 這題在練什麼、前提條件、和前一題的差別 -->", ""]

    steps = _steps(eng)
    step_cmds = []
    prev = None
    for ev in steps:
        step_cmds.append(shell.between(eng, prev, ev.at))
        prev = ev.at
    first_window = step_cmds[0] if steps else shell.between(eng, None, None)
    recon_cmds = [c for c in first_window if _SCANNER.match(c["cmd"])]
    if steps:
        step_cmds[0] = [c for c in step_cmds[0] if c not in recon_cmds]

    # recon
    L += ["## 1. 偵察", ""]
    if recon_cmds:
        L += [*_cmd_block(eng, recon_cmds, reveal), ""]
    if eng.hosts:
        for h in sorted(eng.hosts, key=lambda x: x.ip):
            title = h.ip + (f"({cell(', '.join(h.hostnames))})" if h.hostnames else "")
            L += [f"**{title}**", "", "| Port | 服務 | 版本 |", "|---|---|---|"]
            for s in sorted(h.services, key=lambda x: (x.proto, x.port)):
                L.append(f"| `{s.key}` | {cell(s.name or '?')} | {cell(' '.join(x for x in (s.product, s.version) if x))} |")
            from .whatweb import tech_lines
            tech = [(s.key, ln) for s in sorted(h.services, key=lambda x: (x.proto, x.port)) for ln in tech_lines(s)]
            if tech:
                L.append("")
                L += [f"- `{k}` {cell(ln)}" for k, ln in tech]
            L.append("")
        L += ["<!-- TODO: 從這些服務判斷出什麼(例如:是不是 DC、哪個入口最可疑) -->", ""]
    else:
        L += ["<!-- TODO: 偵察結果 -->", ""]

    # steps from the timeline
    for i, ev in enumerate(steps, start=2):
        L += [f"## {i}. {cell(_step_title(ev))}", "", f"<!-- {short_time(ev.at)} ・ TODO: 怎麼做到的、用了什麼、為什麼這樣判斷 -->", "",
              *_cmd_block(eng, step_cmds[i - 2], reveal), ""]

    # findings
    fs = sorted(eng.findings, key=lambda x: SEV_ORDER.get(x.severity, 9))
    if fs:
        L += ["## Findings", "", "| 嚴重度 | 標題 | 主機 |", "|---|---|---|"]
        for f in fs:
            L.append(f"| {cell(f.severity)} | {cell(f.title)} | {cell(f.host or '-')} |")
        L.append("")

    # chain
    L += ["## 攻擊鏈總結", "", "```"]
    if steps:
        first = primary.ip if primary else "目標"
        L.append(f"{first}  偵察")
        for ev in steps:
            L += ["      │", "      ▼", _step_title(ev).replace("`", "'")]
    else:
        L.append("<!-- TODO -->")
    L += ["```", ""]

    L += ["## 學習重點", ""]
    facts = []
    for h in eng.hosts:
        for x in h.local:
            if f"{h.ip}|local|{x['key']}" in eng.done:
                facts.append(f"- 提權線索:{cell(x['text'])}(筆記 `{x['note']}`)")
    for c in eng.creds:
        if c.source.startswith("cracked"):
            kind = c.source[c.source.find("(") + 1:-1] if "(" in c.source else "cracked"
            facts.append(f"- 破解取得 {code(c.user)} 的密碼({cell(kind)})")
    from .analysis import multi_host_creds, shared_secrets
    reuse_n = len(shared_secrets(eng))
    multi = multi_host_creds(eng)
    if reuse_n or multi:
        bits = []
        if reuse_n:
            bits.append(f"{reuse_n} 組密碼/雜湊被多個帳號共用")
        if multi:
            bits.append(f"{len(multi)} 組憑證在多台主機通用")
        facts.append("- 密碼重用:" + "、".join(bits) + ",是這次橫向移動的主要破口。")
    L += facts
    used = _notes_used(eng)
    if used:
        L += ["- 用到的筆記:" + "、".join(f"`{n}`" for n in used[:10]) + ("…" if len(used) > 10 else "")]
    L += ["<!-- TODO: 這題最關鍵的判斷、卡住的地方、下次會先做什麼 -->", ""]

    L += ["## 防禦", ""]
    seen = set()
    for f in fs:
        line = REMEDIATION.get(f.title)
        if line and line not in seen:
            seen.add(line)
            L.append(f"- {line}")
    if reuse_n or multi:
        line = "各主機本機管理員使用不同密碼(如 LAPS),避免一組密碼或雜湊橫向打穿整個網域。"
        if line not in seen:
            seen.add(line)
            L.append(f"- {line}")
    if not seen:
        L.append("<!-- TODO: 對應每個 finding 的修補與偵測方式 -->")
    else:
        L.append("- <!-- TODO: 其他 finding 的修補與偵測 -->")
    return "\n".join(L).rstrip() + "\n"
