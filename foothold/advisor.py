"""Turn the current engagement state into a ranked list of next actions.

Pure function of state: no network, no execution. Foothold suggests; the
operator decides and runs the commands from their own notes.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from . import kb
from .store import Engagement


@dataclass
class Suggestion:
    host: str
    service: str       # e.g. "445/tcp SMB"
    topic_id: str
    text: str
    note: str          # Pentest-Note path, or ""
    phase: str
    score: int

    def line(self) -> str:
        where = f"{self.host}  {self.service}"
        tail = f"  →  {self.note}" if self.note else ""
        return f"[{self.score:>2}] {where:<28} {self.text}{tail}"


def _have(eng: Engagement) -> set[str]:
    have = set()
    if eng.creds:
        have.add("creds")
    if eng.domain:
        have.add("domain")
    if eng.users or eng.creds:
        have.add("users")
    return have


# higher = look sooner
_PHASE_BONUS = {"enum": 10, "auth": 6}
_SERVICE_BONUS = {
    "http": 6, "smb": 6, "kerberos": 5, "ldap": 4, "ftp": 3,
    "rpc": 3, "dns": 3, "snmp": 2, "nfs": 2,
}


# words in an unanswered question that point at a playbook (lower-case substrings)
QUESTION_WORDS: dict[str, tuple[str, ...]] = {
    "ftp": ("ftp",),
    "ssh": ("ssh",),
    "smtp": ("smtp", "mail", "郵件"),
    "dns": ("dns", "zone transfer", "axfr", "subdomain", "子網域"),
    "http": ("http", "web", "website", "url", "cookie", "wordpress", "網站", "網頁"),
    "kerberos": ("kerberos", "kerberoast", "as-rep", "asrep", "tgt", "spn"),
    "rpc": ("rpc", "rpcclient", "wmi"),
    "smb": ("smb", "share", "共享"),
    "snmp": ("snmp", "community"),
    "ldap": ("ldap", "bloodhound"),
    "mssql": ("mssql", "sql server"),
    "oracle": ("oracle", "tns"),
    "nfs": ("nfs", "mount", "export"),
    "mysql": ("mysql",),
    "rdp": ("rdp", "remote desktop"),
    "redis": ("redis",),
    "winrm": ("winrm", "evil-winrm", "remoting"),
    "telnet": ("telnet",),
    "mail": ("imap", "pop3", "inbox", "mailbox", "email", "e-mail", "信箱"),
    "rservices": ("rlogin", "rsh", "rexec", "r-services", "rservices", ".rhosts", "rwho", "rusers"),
    "ipmi": ("ipmi", "bmc"),
    "rsync": ("rsync",),
}
QUESTION_BONUS = 8

# tool outputs `foothold import` understands for each step (names only, no command lines)
_LOGIN = ("hydra", "NetExec", "Metasploit *_login")
IMPORTS: dict[str, tuple[str, ...]] = {
    "ftp-auth": _LOGIN, "ssh-login": _LOGIN, "telnet-login": _LOGIN, "mysql-login": _LOGIN,
    "mssql-login": _LOGIN, "rdp-login": _LOGIN, "winrm-login": _LOGIN, "http-login": ("hydra", "WPScan"),
    "smtp-users": ("smtp-user-enum",), "ipmi-hash": ("Metasploit ipmi_dumphashes",),
    "dns-axfr": ("dig axfr",), "dns-sub": ("gobuster dns", "dnsenum"),
    "http-tech": ("WhatWeb",), "http-vhost": ("ffuf JSON", "gobuster vhost"),
    "http-content": ("feroxbuster", "gobuster dir", "ffuf JSON"), "http-cms": ("WPScan", "WhatWeb", "Nuclei"),
    "krb-users": ("kerbrute",), "krb-policy": ("NetExec --pass-pol",), "krb-spray": ("NetExec", "kerbrute"),
    "krb-asrep": ("AS-REP 雜湊檔",), "krb-roast": ("Kerberoast 雜湊檔",),
    "rpc-enum": ("rpcclient", "lookupsid", "GetADUsers", "enum4linux-ng"), "smb-shares": ("NetExec --shares", "smbmap", "smbclient -L", "enum4linux-ng"),
    "smb-auth": ("NetExec",), "snmp-walk": ("onesixtyone", "snmpwalk"), "ldap-anon": ("ldapsearch LDIF",),
    "ldap-dump": ("BloodHound", "ldapdomaindump", "GetADUsers"), "nfs-exports": ("showmount -e",), "ora-sid": ("ODAT",), "ssh-methods": ("ssh-audit",),
}


def question_focus(eng: Engagement) -> dict[str, list[str]]:
    """{playbook key: [unanswered question labels mentioning it]}."""
    focus: dict[str, list[str]] = {}
    for q in eng.questions:
        if eng.flags.get(q):
            continue
        low = q.lower()
        for key, words in QUESTION_WORDS.items():
            # latin words must start at a word boundary ("mount" not in "amount")
            if any(re.search(r"(?<![a-z0-9])" + re.escape(w), low) for w in words):
                focus.setdefault(key, []).append(q)
    return focus


def suggest(eng: Engagement, host_ip: str | None = None, include_blocked: bool = False) -> list[Suggestion]:
    have = _have(eng)
    focus = question_focus(eng)
    tagged: set[tuple[str, str]] = set()
    out: list[Suggestion] = []
    hosts = [h for h in eng.hosts if host_ip in (None, h.ip) and eng.in_scope(h.ip)]
    for h in hosts:
        for svc in h.services:
            pb = kb.for_service(svc.port, svc.name)
            if pb is None:
                continue
            for t in pb.topics:
                missing = [n for n in t.needs if n not in have]
                if missing and not include_blocked:
                    continue
                done_key = f"{h.ip}|{svc.key}|{t.id}"
                if done_key in eng.done:
                    continue
                score = _PHASE_BONUS.get(t.phase, 5) + _SERVICE_BONUS.get(pb.key, 1)
                score -= 4 * len(missing)
                label = f"{svc.key} {pb.title}"
                text = t.text
                if pb.key in focus:
                    score += QUESTION_BONUS
                    if (h.ip, pb.key) not in tagged:   # tag once per host/service kind
                        tagged.add((h.ip, pb.key))
                        text += f"  〔題目:{focus[pb.key][0]}〕"
                if t.id in ("krb-asrep", "krb-roast"):
                    from .users import tagged as users_tagged
                    names = users_tagged(eng, "asrep" if t.id == "krb-asrep" else "spn")
                    kind = "krb5asrep" if t.id == "krb-asrep" else "krb5tgs"
                    got = {c.user.lower() for c in eng.creds if c.kind == kind}
                    todo = [n for n in names if n.lower() not in got]
                    if todo:
                        score += 3
                        priv = {u["user"].lower() for u in eng.users if "admincount" in u.get("tags", [])}
                        todo.sort(key=lambda n: (n.lower() not in priv, n.lower()))  # privileged first
                        text += f"  (已標記:{', '.join(todo[:3])}{'…' if len(todo) > 3 else ''})"
                        hot = [n for n in todo if n.lower() in priv]
                        if hot:
                            score += 2
                            text += f"  ★特權帳號優先:{', '.join(hot[:3])}{'…' if len(hot) > 3 else ''}"
                    if got:
                        from .roast import enc_label
                        encs = [enc_label(c.secret) for c in eng.creds if c.kind == kind and c.secret]
                        rc4 = sum(1 for e in encs if e == "RC4")
                        aes = sum(1 for e in encs if e.startswith("AES"))
                        breakdown = "、".join(p for p in (f"RC4 {rc4}(易破)" if rc4 else "", f"AES {aes}(較慢)" if aes else "") if p)
                        text += f"  (已取得 {len(got)} 筆雜湊{'・' + breakdown if breakdown else ''},見 creds --uncracked)"
                if t.id in ("krb-policy", "krb-spray") and eng.policy:
                    from .nxc import policy_line
                    text += f"  (已知:{policy_line(eng.policy)})"
                    if t.id == "krb-spray":
                        from .nxc import spray_budget
                        budget = spray_budget(eng.policy)
                        if budget:
                            text += f"  〔{budget}〕"
                if t.id == "smb-shares" and svc.scripts.get("nxc-shares"):
                    n = len(svc.scripts["nxc-shares"].splitlines())
                    text += f"  (已匯入 {n} 個 share:foothold show {h.ip})"
                note = kb.note_for(pb, t)
                ww = svc.scripts.get("whatweb", "")
                if t.id == "ora-sid" and svc.scripts.get("oracle-sids"):
                    text += f"  (已知 SID:{svc.scripts['oracle-sids'].replace(',', ', ')})"
                if t.id == "http-tech" and ww:
                    techs = [ln for ln in ww.splitlines() if ln][:4]
                    text += f"  (whatweb:{'、'.join(techs)}{'…' if len(ww.splitlines()) > 4 else ''})"
                if t.id == "http-cms" and ww:
                    from .whatweb import CMS_NOTES
                    hit = next((c for c in CMS_NOTES if re.search(rf"(?im)^{c}\b", ww)), None)
                    if hit:
                        text += f"  (whatweb 認出 {hit})"
                        note = CMS_NOTES[hit]
                if t.id == "http-cms" and svc.scripts.get("wpscan"):
                    n = sum(1 for ln in svc.scripts["wpscan"].splitlines() if ln.startswith("plugin "))
                    text += f"  (已匯入 wpscan:{n} 個外掛,foothold show {h.ip})"
                if t.id == "http-vhost" and h.hostnames:  # names only; no commands
                    names = [n for n in h.hostnames if re.fullmatch(r"[A-Za-z0-9._-]{1,253}", n)]
                    text += f"  (已知名稱:{', '.join(names[:3])}{'…' if len(names) > 3 else ''};foothold hosts 產生 hosts 行)"
                if missing:
                    text += f"  (需先取得:{', '.join(missing)})"
                out.append(
                    Suggestion(
                        host=h.ip, service=label, topic_id=t.id,
                        text=text, note=note, phase=t.phase, score=score,
                    )
                )
    out.sort(key=lambda s: (-s.score, s.host, s.service))
    return out


def gaps(eng: Engagement) -> list[str]:
    """High-level nudges about the engagement as a whole."""
    g: list[str] = []
    if not eng.scope:
        g.append("尚未設定 scope:只有在 scope 內的目標才會被接受。用 `foothold scope add <CIDR>`。")
    if not eng.hosts:
        g.append("還沒有主機:匯入 nmap 結果 `foothold import <scan.xml>`。")
    if eng.hosts and not eng.creds:
        g.append("還沒有任何憑證:列舉階段的目標就是生出第一組可用帳密。")
    ad_ports = {88, 389, 636}
    if any(s.port in ad_ports for h in eng.hosts for s in h.services) and not eng.domain:
        g.append("偵測到 AD 相關服務但未設定網域:用 `foothold set domain <name>` 以解鎖 AD 檢查。")
    if eng.domain and not eng.users and not eng.creds and any(s.port == 88 for h in eng.hosts for s in h.services):
        g.append("還沒有使用者名單:匯入 kerbrute / NetExec `--users` 輸出或 `foothold users add …`,以解鎖 AS-REP 與噴灑檢查。")
    from .responder import CRACK_NOTE, uncracked
    pending = uncracked(eng)
    if pending:
        from .roast import enc_label
        pset = {p.lower() for p in pending}
        rc4 = sorted({c.user for c in eng.creds if c.user.lower() in pset and enc_label(c.secret) == "RC4"})
        rc4_hint = f"其中 {len(rc4)} 個是 RC4(優先破:{', '.join(rc4[:3])}{'…' if len(rc4) > 3 else ''});" if rc4 else ""
        crypt_users = {c.user.lower() for c in eng.creds if c.kind == "crypt"}
        other_users = {c.user.lower() for c in eng.creds if c.kind.startswith(("netntlm", "krb5", "ipmi"))}
        note = CRACK_NOTE
        if pset <= crypt_users - other_users:
            from .shadow import NOTE as note
            what = "shadow"
        elif pset & crypt_users:
            what = "NetNTLM / Kerberos / shadow"
        else:
            what = "NetNTLM / Kerberos"
        g.append(f"{len(pending)} 個帳號的 {what} 雜湊還沒破解({', '.join(pending[:3])}{'…' if len(pending) > 3 else ''}):"
                 f"{rc4_hint}`foothold creds --uncracked --export <資料夾>` 取出雜湊檔,離線破解後把 potfile `import` 回來(見 {note})。")
    from .topology import gaps as topo_gaps
    g.extend(topo_gaps(eng))
    from .observe import observe
    n_obs = len(observe(eng))
    if n_obs:
        g.append(f"掃描輸出裡有 {n_obs} 條尚未處理的觀察(設定問題/主機名/網域):`foothold observe`。")
    open_total = sum(len(h.services) for h in eng.hosts)
    if open_total and not eng.findings:
        g.append("尚無任何 finding:確認列舉結果有被記錄下來。")
    g.extend(_milestone_gaps(eng))
    return g


# post-access nudges: once you own a host or hold domain creds, point at the
# next phase. Note paths only — the actual commands live in Pentest-Note.
MILESTONE_NOTES = {
    "reuse": "07-Active-Directory/Credential-Attacks/Local-Admin-Password-Reuse.md",
    "bloodhound": "07-Active-Directory/Enumeration/Credentialed-Enumeration-Linux.md",
}


def _milestone_gaps(eng: Engagement) -> list[str]:
    from .analysis import multi_host_creds, shared_secrets
    out: list[str] = []
    if any(ev.kind == "milestone" and "NTDS/DCSync" in ev.text for ev in eng.timeline):
        out.append("網域雜湊庫已拿下:蒐集階段大致完成,接著用 `foothold flag` 記 flag、`foothold writeup` 產報告骨架,"
                   "需要橫向到特定主機再 pass-the-hash(見憑證可用矩陣)。")
    if shared_secrets(eng) or multi_host_creds(eng):
        out.append("偵測到密碼重用:同一組密碼/雜湊常可橫向到更多主機,用 `foothold board` 看重用表,"
                    f"把成功的服務 `cred-valid` 標起來(見 {MILESTONE_NOTES['reuse']})。")
    if eng.domain:
        valid_dom = any(c.domain and c.valid_on for c in eng.creds)
        enriched = any(set(u.get("tags", [])) & {"admincount", "spn", "asrep", "disabled"} for u in eng.users)
        if valid_dom and not enriched:
            out.append("已有可用的網域帳密但還沒跑圖收集:帶憑證跑 BloodHound 收集並 `import` 回來,"
                        f"找最短攻擊路徑(見 {MILESTONE_NOTES['bloodhound']})。")
    return out


PHASE_LABEL = {"enum": "列舉(免認證)", "auth": "帶憑證"}


def grouped(sugs: list[Suggestion]) -> list[tuple[str, list[tuple[str, list[Suggestion]]]]]:
    """[(host, [(phase, [suggestion…])…])…] keeping the score order of hosts."""
    order: list[str] = []
    by: dict[str, dict[str, list[Suggestion]]] = {}
    for s in sugs:
        if s.host not in by:
            order.append(s.host)
            by[s.host] = {}
        by[s.host].setdefault(s.phase, []).append(s)
    out = []
    for h in order:
        phases = sorted(by[h].items(), key=lambda kv: 0 if kv[0] == "enum" else 1)
        out.append((h, phases))
    return out
