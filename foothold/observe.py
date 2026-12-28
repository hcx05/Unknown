"""Deterministic observations over data already stored (mostly nmap NSE output).

Two kinds:
  finding - a reportable misconfiguration (proposed, never auto-added)
  intel   - a fact worth recording (hostname from a TLS cert, AD domain name)

Script output is untrusted text: we only pattern-match it, and extracted values
(hostnames, domains) are validated before they are offered back to the user.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .nuclei import results as _nuclei
from .nxc import shares as _shares
from .store import Engagement

NOTES = (
    "07-Active-Directory/Credential-Attacks/NTLM/Relay-Attacks/NTLM-Relay-Attack-Intro.md",
    "03-Services/FTP.md",
    "02-Web/Vulnerabilities/Git-Exposure.md",
    "03-Services/SNMP.md",
    "03-Services/Redis.md",
    "03-Services/NFS.md",
    "02-Web/README.md",
    "03-Services/SMB.md",
    "07-Active-Directory/Credential-Attacks/Kerberos/Kerberos-Attacks.md",
    "07-Active-Directory/Credential-Attacks/Default-Password-Policy.md",
    "07-Active-Directory/Enumeration/Credentialed-Enumeration-Linux.md",
    "03-Services/Telnet.md",
    "03-Services/R-Services.md",
    "03-Services/Rsync.md",
    "03-Services/MySQL.md",
    "03-Services/MSSQL.md",
    "03-Services/SMTP.md",
    "03-Services/IPMI.md",
    "03-Services/DNS.md",
    "07-Active-Directory/Credential-Attacks/NTLM/Relay-Attacks/LLMNR-NBT-NS-Poisoning-Linux.md",
    "07-Active-Directory/Credential-Attacks/Kerberos/Roasting/Kerberoasting-from-Linux.md",
    "08-Password-Attacks/Hashcat-and-CeWL.md",
)

POLICY_NOTE = "07-Active-Directory/Credential-Attacks/Default-Password-Policy.md"
DESC_NOTE = "07-Active-Directory/Enumeration/Credentialed-Enumeration-Linux.md"
LLMNR_NOTE = "07-Active-Directory/Credential-Attacks/NTLM/Relay-Attacks/LLMNR-NBT-NS-Poisoning-Linux.md"
# (potfile kind, title, severity, note, detail prefix) for cracked results
CRACKED_RULES = (
    ("kerberoast", "服務帳號弱密碼(Kerberoast 可離線破解)", "high",
     "07-Active-Directory/Credential-Attacks/Kerberos/Roasting/Kerberoasting-from-Linux.md", "TGS 雜湊破解出明文的服務帳號"),
    ("asrep", "不需預驗證的帳號使用弱密碼", "high",
     "07-Active-Directory/Credential-Attacks/Kerberos/Kerberos-Attacks.md", "AS-REP 雜湊破解出明文的帳號"),
    ("netntlmv2", "使用者弱密碼(NetNTLMv2 可離線破解)", "medium",
     "08-Password-Attacks/Hashcat-and-CeWL.md", "攔截到的 NetNTLMv2 破解出明文的帳號"),
)
ASREP_NOTE = "07-Active-Directory/Credential-Attacks/Kerberos/Kerberos-Attacks.md"

DEFAULT_SHARES = {"ipc$", "netlogon", "sysvol", "print$", "admin$", "c$"}

# (script id, regex that must match its output, title, severity, note)
SIMPLE_RULES: tuple[tuple[str, str, str, str, str], ...] = (
    ("snmp-info", r"\S", "SNMP 以預設 community 回應", "medium", "03-Services/SNMP.md"),
    ("snmp-sysdescr", r"\S", "SNMP 以預設 community 回應", "medium", "03-Services/SNMP.md"),
    ("redis-info", r"(?i)version", "Redis 未要求認證", "high", "03-Services/Redis.md"),
    ("mongodb-info", r"(?i)(version|buildinfo)", "MongoDB 未要求認證", "high", ""),
    ("nfs-showmount", r"(?m)^\s*/\S*\s+\*\s*$|\(everyone\)|\s\*$", "NFS 對任意主機匯出", "medium", "03-Services/NFS.md"),
    ("http-methods", r"(?i)potentially risky methods:.*\b(PUT|DELETE)\b", "HTTP 允許 PUT/DELETE 等危險方法", "medium", "02-Web/README.md"),
    ("rsync-list-modules", r"\S", "Rsync 可匿名列出模組", "medium", "03-Services/Rsync.md"),
    ("mysql-empty-password", r"(?i)has empty password", "MySQL 帳號空密碼", "high", "03-Services/MySQL.md"),
    ("ms-sql-empty-password", r"(?i)login success", "MSSQL 帳號空密碼", "high", "03-Services/MSSQL.md"),
    ("smtp-open-relay", r"(?i)server is an open relay", "SMTP 開放轉寄", "high", "03-Services/SMTP.md"),
    ("ipmi-hashes", r"\S", "IPMI 2.0 RAKP 雜湊可被取得", "high", "03-Services/IPMI.md"),
    ("ipmi-cipher-zero", r"(?i)state:\s*vulnerable", "IPMI 接受 cipher 0(認證繞過)", "high", "03-Services/IPMI.md"),
    ("ssh-audit", r"(?m)^\d+ failing algorithms", "SSH 支援不安全的演算法", "low", "03-Services/SSH.md"),
    ("snmpwalk", r"(?m)^\d+ values look like they carry credentials", "SNMP 輸出洩漏疑似帳密", "high", "03-Services/SNMP.md"),
    ("wpscan", r"(?m)^upload directory listing enabled$", "WordPress 上傳目錄可列表", "low", "02-Web/CMS/WordPress.md"),
    ("wpscan", r"(?m)^(plugin|theme|core) .*(\[\d+ known vulns\]|\(insecure\))", "WordPress 元件有已知弱點版本", "high", "02-Web/CMS/WordPress.md"),
    ("dns-zone-transfer", r"(?i)\b(SOA|NS|A)\b", "DNS 允許 zone transfer", "medium", "03-Services/DNS.md"),
)

_HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+$")


@dataclass
class Observation:
    key: str           # stable id, used to accept/dismiss
    kind: str          # finding | intel
    host: str
    title: str
    detail: str = ""
    severity: str = "info"
    note: str = ""
    action: tuple = ()  # for intel: ("hostname", value) / ("domain", value)


def _valid_hostname(s: str) -> bool:
    return bool(_HOST_RE.match(s)) and not s.startswith("*")


def _directory(eng: Engagement) -> list[Observation]:
    """Findings from domain-level facts (user tags, password policy, host tags)."""
    out: list[Observation] = []
    dc = next((h.ip for h in eng.hosts if any(s.port == 88 for s in h.services)), "")
    asrep = [u["user"] for u in eng.users if "asrep" in u.get("tags", []) and "disabled" not in u.get("tags", [])]
    if asrep:
        out.append(Observation(
            key="domain|asrep", kind="finding", host=dc, title="帳號不需 Kerberos 預驗證", severity="medium",
            detail="啟用中的帳號設了 DONT_REQ_PREAUTH:" + "、".join(asrep[:10]) + ("…" if len(asrep) > 10 else "") + "(依匯入的帳號標記:BloodHound、LDAP、impacket 或 AS-REP 雜湊)",
            note=ASREP_NOTE,
        ))
    descpw = [u["user"] for u in eng.users if "desc-pw" in u.get("tags", [])]
    if descpw:
        out.append(Observation(
            key="domain|desc-password", kind="finding", host=dc, title="帳號描述欄疑似含密碼", severity="high",
            detail="帳號描述看起來寫著密碼:" + "、".join(descpw[:10]) + ("…" if len(descpw) > 10 else "") + "(描述欄任何網域使用者都讀得到;內容未存,請回原始輸出確認)",
            note=DESC_NOTE,
        ))
    for kind, title, sev, note, why in CRACKED_RULES:
        who = sorted({c.user for c in eng.creds if c.kind == "password" and c.source == f"cracked ({kind})"})
        if who:
            out.append(Observation(
                key=f"domain|cracked-{kind}", kind="finding", host=dc, title=title, severity=sev,
                detail=f"{why}:" + "、".join(who[:10]) + ("…" if len(who) > 10 else ""), note=note,
            ))
    if any(c.kind.startswith("netntlm") and c.source.startswith("responder") for c in eng.creds):
        out.append(Observation(
            key="domain|llmnr", kind="finding", host=dc, title="網路啟用 LLMNR/NBT-NS(可被毒化)", severity="medium",
            detail="Responder 攔截到 NetNTLM 雜湊,表示用戶端會回應 LLMNR/NBT-NS 名稱查詢", note=LLMNR_NOTE,
        ))
    pol = eng.policy or {}
    if pol.get("lockout_threshold") == 0:
        out.append(Observation(
            key="domain|no-lockout", kind="finding", host=dc, title="未設定帳號鎖定", severity="medium",
            detail="網域密碼政策的鎖定門檻為 0/None,密碼噴灑與暴力猜測不受限制", note=POLICY_NOTE,
        ))
    if isinstance(pol.get("min_length"), int) and 0 <= pol["min_length"] < 8:
        out.append(Observation(
            key="domain|short-password", kind="finding", host=dc, title="密碼最短長度過短", severity="low",
            detail=f"網域密碼政策最短長度 {pol['min_length']} 字元", note=POLICY_NOTE,
        ))
    for h in eng.hosts:
        if "unconstrained-delegation" in h.tags and not any(s.port == 88 for s in h.services):
            out.append(Observation(
                key=f"{h.ip}|unconstrained", kind="finding", host=h.ip, title="非 DC 主機啟用無限制委派", severity="high",
                detail="BloodHound 標記 unconstraineddelegation(DC 預設如此,其他主機不應該)",
            ))
    return out


def observe(eng: Engagement) -> list[Observation]:
    out: list[Observation] = []
    for h in eng.hosts:
        for s in h.services:
            sc = s.scripts or {}
            from .snmp import shown as snmp_shown
            comms = [c for c in (sc.get("snmp-communities") or "").split(",") if c]
            if comms:
                out.append(Observation(
                    key=f"{h.ip}|snmp-community", kind="finding", host=h.ip, title="SNMP community 字串可被猜中", severity="medium",
                    detail=f"{s.key}:onesixtyone 以 community {'、'.join(snmp_shown(c) for c in comms[:5])} 取得回應(非預設字串已遮蔽)", note="03-Services/SNMP.md",
                ))
            if s.proto == "tcp" and (s.port == 23 or s.name == "telnet"):
                out.append(Observation(
                    key=f"{h.ip}|telnet", kind="finding", host=h.ip, title="開放明文 Telnet 服務", severity="medium",
                    detail=f"{s.key}:Telnet 以明文傳輸帳密與內容", note="03-Services/Telnet.md",
                ))
            if s.proto == "tcp" and s.port in (512, 513, 514) and s.name in ("exec", "login", "shell", "rsh", "rlogin", "rexec", ""):
                out.append(Observation(
                    key=f"{h.ip}|rservices", kind="finding", host=h.ip, title="開放 R-Services", severity="medium",
                    detail=f"{s.key}:rexec/rlogin/rsh 明文且依信任關係認證", note="03-Services/R-Services.md",
                ))
            sm = sc.get("smb2-security-mode", "") + sc.get("smb-security-mode", "") + sc.get("nxc-smb", "")
            if re.search(r"not required|message_signing:\s*disabled|signing:\s*false", sm, re.I):
                out.append(Observation(
                    key=f"{h.ip}|smb-signing", kind="finding", host=h.ip,
                    title="SMB 簽章未強制", severity="medium",
                    detail=f"{s.key}:message signing 未設為 required(來源:{'NetExec' if 'nxc-smb' in sc else 'nmap smb2-security-mode'})",
                    note="07-Active-Directory/Credential-Attacks/NTLM/Relay-Attacks/NTLM-Relay-Attack-Intro.md",
                ))
            custom = [(n, p, w) for n, p, w in _shares(s) if n.lower() not in DEFAULT_SHARES]
            writable = sorted({f"{n}({w})" for n, p, w in custom if "WRITE" in p})
            if writable:
                out.append(Observation(
                    key=f"{h.ip}|smb-share-write", kind="finding", host=h.ip,
                    title="SMB share 可寫", severity="medium",
                    detail=f"{s.key}:可寫 share " + "、".join(writable) + "(來源:匯入的 share 列舉:NetExec、smbmap 或 enum4linux-ng)",
                    note="03-Services/SMB.md",
                ))
            anon = sorted({n for n, p, w in custom if w in ("(匿名)", "guest", "Guest") and "READ" in p})
            if anon:
                out.append(Observation(
                    key=f"{h.ip}|smb-share-anon", kind="finding", host=h.ip,
                    title="SMB 匿名可讀 share", severity="medium",
                    detail=f"{s.key}:null session / guest 可讀 " + "、".join(anon) + "(來源:匯入的 share 列舉:NetExec、smbmap 或 enum4linux-ng)",
                    note="03-Services/SMB.md",
                ))
            for sev, tid, name, url in _nuclei(s):
                if sev == "info":
                    continue
                out.append(Observation(
                    key=f"{h.ip}|{s.key}|nuclei|{tid}", kind="finding", host=h.ip,
                    title=name, severity=sev,
                    detail=f"{s.key}:Nuclei {tid} 命中 {url}(需人工確認)", note="02-Web/README.md",
                ))
            if "Anonymous FTP login allowed" in sc.get("ftp-anon", ""):
                out.append(Observation(
                    key=f"{h.ip}|{s.key}|ftp-anon", kind="finding", host=h.ip,
                    title="FTP 允許匿名登入", severity="medium",
                    detail=f"{s.key}:nmap ftp-anon 回報可匿名登入", note="03-Services/FTP.md",
                ))
            git_paths = [p for p in s.paths if re.match(r"^/\.git(/|$)", p.get("path", "")) and p.get("status") in (200, 301, 302)]
            if git_paths and not sc.get("http-git"):
                out.append(Observation(
                    key=f"{h.ip}|{s.key}|http-git", kind="finding", host=h.ip,
                    title="網站暴露 .git 目錄", severity="high",
                    detail=f"{s.key}:內容探索找到 {git_paths[0]['path']}(HTTP {git_paths[0]['status']}),需確認可下載",
                    note="02-Web/Vulnerabilities/Git-Exposure.md",
                ))
            if sc.get("http-git"):
                out.append(Observation(
                    key=f"{h.ip}|{s.key}|http-git", kind="finding", host=h.ip,
                    title="網站暴露 .git 目錄", severity="high",
                    detail=f"{s.key}:nmap http-git 偵測到版本庫",
                    note="02-Web/Vulnerabilities/Git-Exposure.md",
                ))
            for sid, rx, title, sev, note in SIMPLE_RULES:
                txt = sc.get(sid, "")
                if txt and re.search(rx, txt):
                    out.append(Observation(
                        key=f"{h.ip}|{s.key}|{title}", kind="finding", host=h.ip,
                        title=title, severity=sev,
                        detail=(f"{s.key}:{sid} " + "、".join([ln for ln in txt.splitlines() if re.search(rx, ln)][:3]))
                        if sid in ("wpscan", "snmpwalk", "ssh-audit")
                        # dns.merge writes "AXFR <zone>: …" after a dig axfr import: say so, not "nmap"
                        else f"{s.key}:dig {txt}" if sid == "dns-zone-transfer" and txt.startswith("AXFR ")
                        else f"{s.key}:nmap {sid} 有回應", note=note,
                    ))
            # intel: names from TLS certificates
            cert = sc.get("ssl-cert", "")
            names = set(re.findall(r"commonName=([^\s/,]+)", cert))
            names |= set(re.findall(r"DNS:([^\s,]+)", cert))
            for n in sorted(names):
                n = n.strip().rstrip(".").lower()
                if _valid_hostname(n) and n not in (x.lower() for x in h.hostnames):
                    out.append(Observation(
                        key=f"{h.ip}|hostname|{n}", kind="intel", host=h.ip,
                        title=f"TLS 憑證列出主機名 {n}", detail=f"{s.key} ssl-cert",
                        action=("hostname", n),
                    ))
            # intel: AD domain from smb-os-discovery / rdp-ntlm-info
            for script in ("smb-os-discovery", "rdp-ntlm-info"):
                txt = sc.get(script, "")
                m = re.search(r"(?:Domain name|DNS_Domain_Name):\s*([A-Za-z0-9.-]+)", txt)
                if m:
                    dom = m.group(1).strip().rstrip(".").lower()
                    if _valid_hostname(dom) and dom != (eng.domain or "").lower():
                        out.append(Observation(
                            key=f"domain|{dom}", kind="intel", host=h.ip,
                            title=f"偵測到 AD 網域 {dom}", detail=f"{s.key} {script}",
                            action=("domain", dom),
                        ))
    out.extend(_directory(eng))
    # de-duplicate by key, keep first
    seen, uniq = set(), []
    for o in out:
        if o.key not in seen and o.key not in eng.dismissed:
            seen.add(o.key)
            uniq.append(o)
    # findings already recorded with the same title on the same host are not re-proposed
    have = {(f.host, f.title) for f in eng.findings}
    return [o for o in uniq if not (o.kind == "finding" and (o.host, o.title) in have)]
