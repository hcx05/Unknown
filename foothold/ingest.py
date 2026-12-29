"""One entry point for every supported tool output, plus folder watching.

detect() looks at the content (not the filename) and returns one of:
  nmap | rustscan | wpscan | nuclei | enum4linux-ng | bloodhound | ldapdomaindump | mimikatz | hashdump | john-show | shadow | potfile | roast |
  responder | ldif | smbmap | smbclient | smbclient-ls | odat | msf-login | hydra | ipmi | dnsenum | axfr | gobuster-dns | showmount | onesixtyone | snmpwalk | ssh-audit | smtp-user-enum | netuser | rpcclient | net-accounts | getadusers | lookupsid | kerbrute | nxc | whatweb | web | None
Order matters: the more specific formats are checked first.
ingest_file() imports a file into the engagement and returns a summary line.
Files are only read; nothing is executed or fetched.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from . import bloodhound, dns, e4l, hashdump, ipmi, mimikatz, msf, odat, ldif, nfs, nmap, nuclei, nxc, potfile, responder, roast, rustscan, shadow, smbls, smbmap, snmp, sshaudit, users, web, whatweb, wpscan
from .store import Credential, Engagement

MAX_BYTES = 50 * 1024 * 1024  # refuse absurdly large inputs


def detect(text: str) -> str | None:
    head = text.lstrip()[:400]
    if head.startswith("<?xml") or "<nmaprun" in head:
        return "nmap"
    if "Ports:" in text and "Host:" in text:
        return "nmap"
    if "Nmap scan report for" in text:
        return "nmap"
    if ("Open " in text or "->" in text) and rustscan.looks_like(text):
        return "rustscan"
    if wpscan.looks_like(text):
        return "wpscan"
    if nuclei.looks_like(text):
        return "nuclei"
    if e4l.looks_like(text):
        return "enum4linux-ng"
    if users.looks_like_bloodhound(text):
        return "bloodhound"
    if users.looks_like_ldapdomaindump(text):
        return "ldapdomaindump"
    if ("* Username" in text or "Hash NTLM:" in text) and mimikatz.looks_like(text):
        return "mimikatz"
    if hashdump.looks_like(text) and not nxc.parse(text):
        return "hashdump"
    if shadow.looks_like_john_show(text) and shadow.parse_john_show(text):
        return "john-show"
    if shadow.looks_like(text):
        return "shadow"
    if potfile.looks_like(text):
        return "potfile"
    if roast.looks_like(text) and not nxc.parse(text):
        return "roast"
    if responder.looks_like(text):
        return "responder"
    if ldif.looks_like(text) and ldif.parse(text):
        return "ldif"
    if smbmap.looks_like(text):
        return "smbmap"
    if smbls.looks_like(text):
        return "smbclient-ls"
    if sshaudit.looks_like(text):
        return "ssh-audit"
    if " = " in text and snmp.looks_like_walk(text):
        return "snmpwalk"
    if "Sharename" in text and smbmap.parse_smbclient(text):
        return "smbclient"
    if "valid SID" in text or "Valid credentials found" in text:
        if odat.looks_like(text):
            return "odat"
    if msf.looks_like(text):
        return "msf-login"
    if "login:" in text and msf.parse_hydra(text):
        return "hydra"
    if ipmi.looks_like(text):
        return "ipmi"
    if "dnsenum" in text[:2000] and dns.looks_like_dnsenum(text):
        return "dnsenum"
    if dns.looks_like(text):
        return "axfr"
    if "Found:" in text and dns.parse_gobuster(text)["records"]:
        return "gobuster-dns"
    if nfs.looks_like(text):
        return "showmount"
    if snmp.looks_like(text):
        return "onesixtyone"
    if " exists" in text and users.parse_smtp_enum(text):
        return "smtp-user-enum"
    if "User accounts for" in text and users.parse_netuser(text):
        return "netuser"
    if "rid:[0x" in text or "Account:" in text and "Desc:" in text:
        if users.parse_rpcclient(text):
            return "rpcclient"
    if ("VALID USERNAME:" in text and users.parse_kerbrute(text)) or ("VALID LOGIN:" in text and users.parse_kerbrute_logins(text)["logins"]):
        return "kerbrute"
    if "PasswordLastSet" in text and users.parse_getadusers(text):
        return "getadusers"
    if "Lockout threshold:" in text and "Minimum password length:" in text and len(nxc.parse_policy(text)) >= 2 and not nxc.parse(text):
        return "net-accounts"
    if "SidTypeUser" in text and users.parse_ridbrute(text) and not nxc.parse(text):
        return "lookupsid"
    if nxc.parse(text) or users.parse_nxc(text):
        return "nxc"
    if "://" in text and whatweb.looks_like(text):
        return "whatweb"
    if head.startswith("{"):
        try:
            if "results" in json.loads(text):
                return "web"
        except ValueError:
            return None
    if web.parse_ferox(text):
        return "web"
    if any(web._GOBUSTER.match(l.strip()) or web._GOBUSTER_VHOST.match(l.strip()) for l in text.splitlines()[:200]):
        return "web"
    return None


def read_text(path: Path) -> str:
    if path.stat().st_size > MAX_BYTES:
        raise ValueError(f"{path.name} 超過 {MAX_BYTES // 1024 // 1024} MB,不匯入")
    return path.read_text(encoding="utf-8", errors="replace")


_FLAG = re.compile(r"\b(?:HTB|THM|FLAG|flag)\{[^\s{}]{1,120}\}")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+$")


def domain_hint(kind: str | None, text: str) -> str:
    """A domain name the imported output itself states (LDIF base DN, Kerberos realm), or ""."""
    cand = ""
    if kind == "dnsenum":
        m = re.search(r"(?m)^-{3,}[ \t]+([A-Za-z0-9.-]{3,253})[ \t]+-{3,}[ \t]*$", text)
        cand = m.group(1) if m else ""
    elif kind == "ldapdomaindump":
        # linear: take the first dn string, then read its DC= parts
        m = re.search(r'"dn":\s*"([^"]{0,4096})"', text[:200000])
        parts = re.findall(r"(?i)(?:^|,)\s*DC=([A-Za-z0-9-]{1,63})", m.group(1)) if m else []
        if len(parts) >= 2:
            cand = ".".join(parts)
    elif kind == "ldif":
        m = re.search(r"(?im)^dn:[^\n]*?((?:DC=[A-Za-z0-9-]{1,63},?[ \t]*){2,})", text)
        if m:
            cand = ".".join(p.split("=", 1)[1] for p in re.split(r",[ \t]*", m.group(1).strip(", \t")) if "=" in p)
    elif kind == "roast":
        rows = roast.parse(text)
        cand = rows[0]["domain"] if rows else ""
    elif kind == "kerbrute":
        m = re.search(r"VALID (?:USERNAME|LOGIN):\s*[^\s@]+@([^\s:]+)", text)
        cand = m.group(1) if m else ""
    cand = cand.lower()
    return cand if _DOMAIN_RE.fullmatch(cand) else ""


def _state(eng: Engagement) -> str:
    """Everything except the timeline, to tell whether an import added anything."""
    from dataclasses import asdict
    d = asdict(eng)
    d.pop("timeline", None)
    d.pop("ingested", None)
    return json.dumps(d, sort_keys=True, ensure_ascii=False, default=str)


DRIFT_HINT = ("認得這種工具,但沒解析出任何新資料:可能是空結果、資料已由別的檔案匯入過,或工具新版改了輸出格式。"
              "若是後者,改匯入機器可讀格式(nmap -oX、Nuclei -jsonl、ffuf -of json、enum4linux-ng -oJ),"
              "並見 docs/FORMATS.md 回報樣本")


# the importer already said why nothing landed (needs a scan first, no target, out of scope)
_EXPLAINED = re.compile(r"未匯入|先(?:\s*import|匯入)|還沒有掃描結果|還沒掃|找不到主機|scope 外|不在 scope|對不到|略過非 IP")


def ingest_text(eng: Engagement, text: str, name: str, base_url: str | None = None) -> str:
    kind = detect(text)
    before = _state(eng) if kind else ""
    line = _ingest(eng, text, name, base_url, kind)
    if kind and text.strip():
        seen = "sha:" + hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:32]
        if _state(eng) != before:
            eng.ingested[seen] = kind
        elif seen not in eng.ingested and not _EXPLAINED.search(line):
            # recognised, never imported before, yet nothing landed: likely a
            # format change in a newer tool version; say so instead of "+0"
            line += f" ｜ ⚠ {DRIFT_HINT}"
    if kind not in ("nxc", "enum4linux-ng", "net-accounts"):  # those record the policy themselves
        pol = nxc.parse_policy(text)
        if len(pol) >= 2:
            eng.policy.update(pol)
            eng.log(f"密碼政策:{nxc.policy_line(eng.policy)}", kind="note")
            line += f" ｜ 密碼政策:{nxc.policy_line(eng.policy)}"
    flags = {m.group(0) for m in _FLAG.finditer(text[:MAX_BYTES])}
    known = set(eng.flags.values())
    new_flags = [f for f in flags if f not in known]
    if new_flags:
        line += f" ｜ 輸出裡有 {len(new_flags)} 個像 flag 的字串(值不顯示;回原檔確認後 foothold flag <題目> <值>)"
    if not eng.domain:
        dom = domain_hint(kind, text)
        if dom:
            line += f" ｜ 網域看起來是 {dom}:foothold set domain {dom}"
    return line


def _ingest(eng: Engagement, text: str, name: str, base_url: str | None, kind: str | None) -> str:
    if kind == "nmap":
        if text.lstrip().startswith("<"):
            hosts = nmap.parse_xml(text)
        elif "Ports:" in text and "Host:" in text:
            hosts = nmap.parse_greppable(text)
        else:
            hosts = nmap.parse_normal(text)
        # RustScan piping into nmap: the Open lines come first in the same file;
        # merge them before the nmap detail so nmap's service names win
        rs = rustscan.parse(text) if "Open " in text else []
        if rs:
            st0 = nmap.merge(eng, rs)
        st = nmap.merge(eng, hosts)
        if rs:
            st["hosts_new"] += st0["hosts_new"]
            st["services_new"] += st0["services_new"]
            st["out_of_scope"] = sorted(set(st["out_of_scope"]) | set(st0["out_of_scope"]))
        eng.log(f"匯入 {name}(nmap):+{st['hosts_new']} 主機 / +{st['services_new']} 服務", kind="cmd")
        line = f"nmap:新主機 {st['hosts_new']} ｜ 新服務 {st['services_new']} ｜ 更新 {st['services_updated']}"
        if st["out_of_scope"]:
            line += f" ｜ 略過 scope 外 {len(st['out_of_scope'])}"
        if st.get("bad_address"):
            line += f" ｜ 略過非 IP 位址 {st['bad_address']}"
        return line
    if kind == "rustscan":
        st = nmap.merge(eng, rustscan.parse(text))
        eng.log(f"匯入 {name}(rustscan):+{st['hosts_new']} 主機 / +{st['services_new']} 開放埠", kind="cmd")
        line = f"rustscan:新主機 {st['hosts_new']} ｜ 新開放埠 {st['services_new']}(只知道埠開著;服務名稱要靠 nmap -sV 補)"
        if st["out_of_scope"]:
            line += f" ｜ 略過 scope 外 {len(st['out_of_scope'])}"
        return line
    vh, tool = (web.parse_ffuf_vhosts(text), "ffuf") if kind == "web" and text.lstrip().startswith("{") else ([], "")
    if kind == "web" and not vh and any(web._GOBUSTER_VHOST.match(l.strip()) for l in text.splitlines()[:200]):
        vh, tool = web.parse_gobuster_vhosts(text, base_url), "gobuster"
    if vh:
        st = web.merge_vhosts(eng, vh)
        eng.log(f"匯入 {name}({tool} vhost):+{st['added']} 主機名", kind="cmd")
        line = f"{tool} vhost:新主機名 {st['added']}" + (f"({', '.join(st['names'][:5])})" if st["names"] else "")
        if st["added"]:
            line += "(foothold hosts 產生 /etc/hosts 行)"
        if st["skipped_scope"]:
            line += f" ｜ 略過 scope 外 {st['skipped_scope']}"
        if st["unknown_host"]:
            line += f" ｜ 找不到主機:{', '.join(sorted(st['unknown_host']))}"
        return line
    if kind == "web":
        fmt, hits = web.parse(text, base=base_url)
        st = web.merge(eng, hits)
        eng.log(f"匯入 {name}({fmt}):+{st['added']} 路徑", kind="cmd")
        line = f"{fmt}:新增 {st['added']} 條路徑"
        if st["skipped_scope"]:
            line += f" ｜ 略過 scope 外 {st['skipped_scope']}"
        if st["unknown_host"]:
            line += f" ｜ 找不到主機/服務:{', '.join(st['unknown_host'])}"
        return line
    if kind == "nxc":
        st = nxc.merge(eng, nxc.parse(text))
        st["users"], _ = users.merge_nxc(eng, users.parse_nxc_tagged(text))
        st["users"] += users.merge(eng, users.parse_ridbrute(text), "netexec --rid-brute")
        logged = [u for ip, u in users.parse_nxc_loggedon(text) if eng.in_scope(ip)]
        st["users"] += users.merge(eng, logged, "netexec --loggedon-users")
        pol = nxc.parse_policy(text)
        if pol:
            eng.policy.update(pol)
            eng.log(f"密碼政策:{nxc.policy_line(eng.policy)}", kind="note")
        st["hashes"] = hashdump.merge(eng, hashdump.parse(text), source=hashdump.source_of(text))["new"] + roast.merge(eng, roast.parse(text))["new"]
        eng.log(f"匯入 {name}(netexec):+{st['creds_new']} 憑證、{st['valid_marks']} 可用標記", kind="cmd")
        for who in st["admin"]:
            eng.log(f"本機管理員權限:{who}(NetExec Pwn3d!)", kind="milestone")
        line = f"netexec:新憑證 {st['creds_new']} ｜ 可用標記 {st['valid_marks']} ｜ 資訊 {st['facts']} ｜ share {st['shares']}"
        if st["users"]:
            line += f" ｜ 新帳號 {st['users']}"
        if pol:
            line += f" ｜ 密碼政策:{nxc.policy_line(eng.policy)}"
        if st["hashes"]:
            line += f" ｜ 新雜湊 {st['hashes']}"
        if st["admin"]:
            line += f" ｜ ★ 管理員 {', '.join(st['admin'])}"
        if st["out_of_scope"]:
            line += f" ｜ 略過 scope 外 {len(st['out_of_scope'])}"
        return line
    if kind == "nuclei":
        st = nuclei.merge(eng, nuclei.parse(text))
        eng.log(f"匯入 {name}(nuclei):+{st['added']} 結果", kind="cmd")
        line = f"nuclei:新結果 {st['added']}(用 observe 檢視)"
        if st["skipped_scope"]:
            line += f" ｜ 略過 scope 外 {st['skipped_scope']}"
        if st["unknown"]:
            line += f" ｜ 找不到主機/服務 {st['unknown']}(先匯入 nmap)"
        return line
    if kind == "enum4linux-ng":
        st = e4l.merge(eng, e4l.parse(text))
        if st["out_of_scope"]:
            return "enum4linux-ng:目標不在 scope,略過"
        eng.log(f"匯入 {name}(enum4linux-ng):+{st['users']} 帳號、{st['shares']} share", kind="cmd")
        line = f"enum4linux-ng:新帳號 {st['users']} ｜ share {st['shares']}"
        if st["policy"]:
            line += f" ｜ 密碼政策:{nxc.policy_line(eng.policy)}"
        return line
    if kind == "bloodhound" and bloodhound.bh_type(text) == "computers":
        st = bloodhound.merge_computers(eng, bloodhound.parse_computers(text))
        eng.log(f"匯入 {name}(bloodhound computers):對到 {st['matched']} 台", kind="cmd")
        return f"bloodhound computers:對到已知主機 {st['matched']} ｜ 對不到 {st['unmatched']}" + (f" ｜ 新標記 {st['tags']}" if st["tags"] else "")
    if kind == "bloodhound":
        rows = users.parse_bloodhound(text)
        n = users.merge(eng, rows, "bloodhound")
        eng.log(f"匯入 {name}(bloodhound users):+{n} 帳號", kind="cmd")
        asrep, spn = users.tagged(eng, "asrep"), users.tagged(eng, "spn")
        return (f"bloodhound:帳號 {len(rows)}(新 {n})"
                + (f" ｜ 不需預驗證 {len(asrep)}" if asrep else "") + (f" ｜ 有 SPN {len(spn)}" if spn else ""))
    if kind == "hashdump":
        src = hashdump.source_of(text)
        st = hashdump.merge(eng, hashdump.parse(text), source=src)
        tag = {"secretsdump-ntds": "NTDS/DCSync 網域庫", "secretsdump-sam": "本機 SAM"}.get(src, "")
        eng.log(f"匯入 {name}(hash dump{'・' + tag if tag else ''}):+{st['new']} 雜湊", kind="cmd")
        if src == "secretsdump-ntds" and st["new"]:
            eng.log(f"匯出整個網域雜湊庫(NTDS/DCSync):{st['new']} 筆帳號雜湊", kind="milestone")
        line = f"hash dump:新雜湊 {st['new']}" + (f"(來源:{tag})" if tag else "")
        if st["machine"]:
            line += f" ｜ 略過機器帳號 {st['machine']}"
        if st["empty"]:
            line += f" ｜ 空密碼/停用 {st['empty']}"
        return line
    if kind == "john-show":
        st = shadow.merge_john_show(eng, shadow.parse_john_show(text))
        for u in st["users"]:
            eng.log(f"破解出 {u} 的密碼", kind="milestone")
        line = f"john --show:新密碼 {st['new']}" + (f"({', '.join(st['users'])})" if st["users"] else "")
        if st["ambiguous"]:
            line += f" ｜ 同名帳號有多筆 shadow 雜湊,對不到是哪一筆:{', '.join(st['ambiguous'])}(改匯入 john.pot)"
        return line
    if kind == "shadow":
        p = shadow.parse(text)
        ip = smbmap.target_from(base_url) or smbmap.target_from_name(name)
        st = shadow.merge(eng, p, ip)
        if st["skipped_scope"]:
            return f"shadow:{ip} 不在 scope,未匯入"
        algos = "、".join(f"{k} {v}" for k, v in st["algos"].items())
        eng.log(f"匯入 {name}(shadow{' ' + ip if ip else ''}):+{st['new']} 雜湊({algos})", kind="cmd")
        line = f"shadow:新雜湊 {st['new']}({algos})"
        if p["locked"]:
            line += f" ｜ 鎖定 {len(p['locked'])}"
        if p["empty"]:
            line += f" ｜ 沒有密碼(可直接 su):{', '.join(p['empty'][:5])}{'…' if len(p['empty']) > 5 else ''}"
        if st["new"]:
            line += f"(`foothold creds --uncracked --export <資料夾>` 取出,離線破解後把 john.pot / potfile import 回來;見 {shadow.NOTE})"
        return line
    if kind == "responder":
        st = responder.merge(eng, responder.parse(text))
        for u in st["users"]:
            eng.log(f"攔截到 {u} 的 NetNTLM 雜湊(Responder)", kind="milestone")
        line = f"responder:新雜湊 {st['new']}" + (f"({', '.join(st['users'])})" if st["users"] else "")
        if st["dup"]:
            line += f" ｜ 同帳號重複 {st['dup']}"
        if st["skipped_scope"]:
            line += f" ｜ scope 外用戶端 {st['skipped_scope']}"
        return line
    if kind == "roast":
        from . import users as users_mod
        tagged_n = users_mod.merge(eng, [(u, [t]) for u, t in roast.parse_tables(text)], "impacket")
        st = roast.merge(eng, roast.parse(text))
        if not st["new"] and not st["dup"] and not st["skipped_scope"]:
            tags = roast.parse_tables(text)
            eng.log(f"匯入 {name}(impacket 帳號表):{len(tags)} 帳號", kind="cmd")
            n_spn, n_asrep = sum(1 for _, t in tags if t == "spn"), sum(1 for _, t in tags if t == "asrep")
            return (f"impacket 帳號表:帳號 {len(tags)}(新 {tagged_n})"
                    + (f" ｜ 有 SPN {n_spn}" if n_spn else "") + (f" ｜ 不需預驗證 {n_asrep}" if n_asrep else ""))
        eng.log(f"匯入 {name}(Kerberos roast):+{st['new']} 雜湊", kind="cmd")
        line = f"kerberos roast:新雜湊 {st['new']}" + (f"({', '.join(st['users'])})" if st["users"] else "")
        if st["dup"]:
            line += f" ｜ 重複 {st['dup']}"
        if st["skipped_scope"]:
            line += f" ｜ 略過 scope 外 {st['skipped_scope']}"
        return line + "(離線破解後把 potfile import 回來)"
    if kind == "potfile":
        st = potfile.merge(eng, potfile.parse(text))
        for u in st["users"]:
            eng.log(f"破解出 {u} 的密碼", kind="milestone")
        line = f"破解結果:新密碼 {st['new']}" + (f"({', '.join(st['users'])})" if st["users"] else "")
        if st["unmatched"]:
            line += f" ｜ 對不到已存雜湊 {st['unmatched']}"
        return line
    if kind == "smbclient-ls":
        ip, port, share = smbls.target(base_url)
        ip = smbmap.target_from(ip)
        if not ip or not share:
            raise ValueError("smbclient 的 ls 輸出沒有主機與 share,請加 --url smb://<IP>/<SHARE>(埠不是 445 時寫 smb://<IP>:<埠>/<SHARE>)")
        entries = smbls.parse(text)
        st = smbls.merge(eng, ip, port, share, entries)
        if st["skipped_scope"]:
            return f"smbclient ls:{ip} 不在 scope,未匯入"
        if st["unknown"]:
            return f"smbclient ls:{ip} 還沒有掃描結果(先 import nmap)"
        eng.log(f"匯入 {name}(smbclient ls //{ip}/{share}):{st['files']} 個檔案", kind="cmd")
        top = "、".join(f"{p.rsplit(chr(92), 1)[-1]}({why})" for p, why in st["notable"][:5])
        return (f"smbclient ls:{share} 有 {st['files']} 個檔案,記為可讀(READ)"
                + (f" ｜ 值得先看 {len(st['notable'])} 個:{top}{'…' if len(st['notable']) > 5 else ''}" if st["notable"] else "")
                + f"(完整清單:foothold show {ip} --scripts)")
    if kind == "smbclient":
        names = smbmap.parse_smbclient(text)
        ip = smbmap.target_from(base_url) or smbmap.target_from_name(name)
        if not ip:
            raise ValueError("smbclient -L 輸出沒有目標資訊,請加 --url smb://<IP>(或檔名帶 IP,例:shares_10.0.0.5.txt)")
        st = smbmap.merge_smbclient(eng, ip, names, smbmap.port_from(base_url) or 445)
        if st["skipped_scope"]:
            return f"smbclient:{ip} 不在 scope,未匯入"
        if st["unknown"]:
            return f"smbclient:{ip} 還沒有掃描結果(先 import nmap)"
        eng.log(f"匯入 {name}(smbclient -L {ip}):{len(names)} share", kind="cmd")
        return f"smbclient:{ip} 列出 {len(names)} 個 share(新 {st['shares']}):{', '.join(names[:6])}{'…' if len(names) > 6 else ''}(權限未知,記為 LIST)"
    if kind == "smbmap":
        st = smbmap.merge(eng, smbmap.parse(text))
        eng.log(f"匯入 {name}(smbmap):{st['shares']} share", kind="cmd")
        line = f"smbmap:share {st['shares']}"
        if st["skipped_scope"]:
            line += f" ｜ 略過 scope 外 {st['skipped_scope']}"
        if st["unknown"]:
            line += f" ｜ 找不到主機 {', '.join(st['unknown'])}(先匯入 nmap)"
        return line
    if kind == "ldif":
        rows = ldif.parse(text)
        n = users.merge(eng, rows, "ldap")
        eng.log(f"匯入 {name}(LDAP LDIF):+{n} 帳號", kind="cmd")
        counts = {t: sum(1 for _, tags in rows if t in tags and "disabled" not in tags) for t in ("asrep", "spn", "desc-pw")}
        extra = "".join(f" ｜ {label} {counts[t]}" for t, label in (("asrep", "不需預驗證"), ("spn", "有 SPN"), ("desc-pw", "⚠️ 描述疑似含密碼")) if counts[t])
        return f"ldap:帳號 {len(rows)}(新 {n})" + extra
    if kind in ("msf-login", "hydra"):
        st = msf.merge(eng, msf.parse(text) if kind == "msf-login" else msf.parse_hydra(text))
        label = "metasploit login" if kind == "msf-login" else "hydra"
        eng.log(f"匯入 {name}({label}):+{st['new']} 憑證、{st['valid_marks']} 可用標記", kind="cmd")
        line = f"{label}:新憑證 {st['new']} ｜ 可用標記 {st['valid_marks']}"
        if st["skipped_scope"]:
            line += f" ｜ 略過 scope 外 {st['skipped_scope']}"
        return line
    if kind == "ipmi":
        st = ipmi.merge(eng, ipmi.parse(text))
        eng.log(f"匯入 {name}(IPMI):+{st['hashes']} 雜湊、+{st['passwords']} 密碼", kind="cmd")
        line = f"ipmi:新雜湊 {st['hashes']} ｜ 新密碼 {st['passwords']}"
        if st["hashes"]:
            line += "(離線破解後把 potfile import 回來)"
        if st["skipped_scope"]:
            line += f" ｜ 略過 scope 外 {st['skipped_scope']}"
        return line
    if kind == "whatweb":
        rows = whatweb.parse(text)
        st = whatweb.merge(eng, rows)
        eng.log(f"匯入 {name}(whatweb):{st['attached']} 個網站指紋", kind="cmd")
        line = f"whatweb:{st['attached']} 個網站指紋"
        if st["cms"]:
            line += f" ｜ 認出 {', '.join(st['cms'])}"
        if st["unknown"]:
            line += f" ｜ 還沒有掃描結果的網站:{', '.join(st['unknown'][:5])}(先 import nmap)"
        if st["skipped_scope"]:
            line += f" ｜ 略過 scope 外 {st['skipped_scope']}"
        return line
    if kind == "wpscan":
        p = wpscan.parse(text)
        st = wpscan.merge(eng, p)
        if not st["target"]:
            return "wpscan:看不出目標網址,未匯入"
        if st["skipped_scope"]:
            return f"wpscan:目標 {st['target']} 不在 scope,未匯入"
        eng.log(f"匯入 {name}(wpscan {st['target']}):+{st['users']} 帳號、+{st['new_creds']} 憑證", kind="cmd")
        parts = [f"WordPress {p['core'] or '版本未知'}", f"外掛 {len(p['plugins'])}", f"新帳號 {st['users']}"]
        if p["combos"]:
            parts.append(f"有效登入 {len(p['combos'])}(新憑證 {st['new_creds']})")
        line = "wpscan:" + " ｜ ".join(parts)
        if st["unknown"]:
            line += f" ｜ 主機 {st['unknown']} 還沒有掃描結果,WordPress 摘要沒有掛上(先 import nmap)"
        elif st["attached"]:
            line += "(foothold show 看細節)"
        return line
    if kind in ("gobuster-dns", "dnsenum"):
        p = dns.parse_gobuster(text) if kind == "gobuster-dns" else dns.parse_dnsenum(text)
        st = dns.merge(eng, p)
        label = "gobuster dns" if kind == "gobuster-dns" else "dnsenum"
        eng.log(f"匯入 {name}({label}):+{st['names']} 主機名", kind="cmd")
        line = f"{label}:找到 {len(p['a']) + len(p['names'])} 個名稱 ｜ 新主機名 {st['names']}"
        if p["names"]:
            line += f" ｜ 沒附 IP(加 --show-ips 重跑才對得到主機):{', '.join(p['names'][:5])}{'…' if len(p['names']) > 5 else ''}"
        if st["unscanned"]:
            line += f" ｜ scope 內還沒掃的 IP:{', '.join(st['unscanned'][:5])}{'…' if len(st['unscanned']) > 5 else ''}"
        if st["out_of_scope"]:
            line += f" ｜ scope 外位址 {st['out_of_scope']}(不處理)"
        return line
    if kind == "axfr":
        p = dns.parse(text)
        st = dns.merge(eng, p)
        eng.log(f"匯入 {name}(dig axfr {p['zone']}):+{st['names']} 主機名", kind="cmd")
        line = f"zone transfer {p['zone']}:{p['records']} 筆紀錄 ｜ 新主機名 {st['names']}"
        if st["unscanned"]:
            line += f" ｜ scope 內還沒掃的 IP:{', '.join(st['unscanned'][:5])}{'…' if len(st['unscanned']) > 5 else ''}"
        if st["out_of_scope"]:
            line += f" ｜ scope 外位址 {st['out_of_scope']}(不處理)"
        if st["server_marked"]:
            line += "(observe 會提議 zone transfer finding)"
        return line
    if kind == "showmount":
        st = nfs.merge(eng, nfs.parse(text))
        eng.log(f"匯入 {name}(showmount):+{st['exports']} 匯出", kind="cmd")
        line = f"showmount:新匯出 {st['exports']}"
        if st["skipped_scope"]:
            line += f" ｜ 略過 scope 外 {st['skipped_scope']}"
        if st["unknown"]:
            line += f" ｜ 找不到主機 {', '.join(st['unknown'])}(先匯入 nmap)"
        return line
    if kind == "mimikatz":
        rows = mimikatz.parse(text)
        st = mimikatz.merge(eng, rows)
        eng.log(f"匯入 {name}(mimikatz):+{st['passwords']} 密碼、+{st['hashes']} NT 雜湊", kind="cmd")
        users_ = sorted({r["user"] for r in rows})
        return (f"mimikatz:新憑證 {st['new']}(密碼 {st['passwords']}、NT 雜湊 {st['hashes']})"
                f" ｜ 帳號 {', '.join(users_[:5])}{'…' if len(users_) > 5 else ''}(來源主機不在輸出裡,驗證後用 cred-valid 標記)")
    if kind == "ssh-audit":
        p = sshaudit.parse(text)
        ip = smbmap.target_from(base_url) or smbmap.target_from_name(name)
        if not ip:
            raise ValueError("ssh-audit 輸出沒有目標資訊,請加 --url ssh://<IP>(或檔名帶 IP,例:ssh-audit_10.0.0.5.txt)")
        if not p["port_in_output"] and smbmap.port_from(base_url):
            p["port"] = smbmap.port_from(base_url)
        st = sshaudit.merge(eng, ip, p)
        if st["skipped_scope"]:
            return f"ssh-audit:{ip} 不在 scope,未匯入"
        if st["unknown"]:
            return f"ssh-audit:{ip} 還沒有掃描結果(先 import nmap)"
        eng.log(f"匯入 {name}(ssh-audit {ip}):{len(p['fail'])} 個不安全演算法", kind="cmd")
        return f"ssh-audit:{ip} {p['software'] or p['banner'] or 'SSH'} ｜ 不安全演算法 {len(p['fail'])} ｜ CVE {len(p['cves'])}"
    if kind == "odat":
        p = odat.parse(text)
        st = odat.merge(eng, p)
        if st["skipped_scope"]:
            return f"odat:{p['ip']} 不在 scope,未匯入"
        if st["unknown"]:
            return f"odat:{p['ip']} 還沒有掃描結果(先 import nmap)"
        eng.log(f"匯入 {name}(odat {p['ip']}):SID {', '.join(p['sids']) or '-'}、+{st['new_creds']} 憑證", kind="cmd")
        return f"odat:SID {', '.join(p['sids']) or '(無)'} ｜ 有效帳密 {len(p['creds'])}(新憑證 {st['new_creds']})"
    if kind == "snmpwalk":
        p = snmp.parse_walk(text)
        ip = smbmap.target_from(base_url) or smbmap.target_from_name(name)
        if not ip:
            raise ValueError("snmpwalk 輸出沒有目標資訊,請加 --url snmp://<IP>(或檔名帶 IP,例:snmpwalk_10.0.0.5.txt)")
        st = snmp.merge_walk(eng, ip, p)
        if st["skipped_scope"]:
            return f"snmpwalk:{ip} 不在 scope,未匯入"
        if st["unknown"]:
            return f"snmpwalk:{ip} 還沒有掃描結果(先 import nmap)"
        eng.log(f"匯入 {name}(snmpwalk {ip}):{p['rows']} 筆", kind="cmd")
        line = f"snmpwalk:{ip} {p['rows']} 筆" + (f" ｜ sysName {p['sysname']}" if p["sysname"] else "")
        if p["secretish"]:
            line += f" ｜ ⚠ {p['secretish']} 筆值看起來含帳密(內容沒存;回原檔看,observe 會提議 finding)"
        return line
    if kind == "onesixtyone":
        st = snmp.merge(eng, snmp.parse(text))
        eng.log(f"匯入 {name}(onesixtyone):+{st['added']} community", kind="cmd")
        line = f"onesixtyone:新 community {st['added']}"
        if st["skipped_scope"]:
            line += f" ｜ 略過 scope 外 {st['skipped_scope']}"
        if st["unknown"]:
            line += f" ｜ 找不到主機 {', '.join(st['unknown'])}(先匯入 nmap)"
        return line
    if kind == "smtp-user-enum":
        rows = users.parse_smtp_enum(text)
        inside = [u for ip, u in rows if eng.in_scope(ip)]
        n = users.merge(eng, inside, "smtp-user-enum")
        eng.log(f"匯入 {name}(smtp-user-enum、Metasploit ipmi_dumphashes / *_login、hydra):+{n} 帳號", kind="cmd")
        line = f"smtp-user-enum:帳號 {len(inside)}(新 {n})"
        if len(inside) < len(rows):
            line += f" ｜ 略過 scope 外 {len(rows) - len(inside)}"
        return line
    if kind == "netuser":
        rows = users.parse_netuser(text)
        n = users.merge(eng, rows, "net user")
        eng.log(f"匯入 {name}(net user):+{n} 帳號", kind="cmd")
        return f"net user:帳號 {len(rows)}(新 {n})"
    if kind == "rpcclient":
        rows = users.parse_rpcclient(text)
        n = users.merge(eng, rows, "rpcclient")
        eng.log(f"匯入 {name}(rpcclient):+{n} 帳號", kind="cmd")
        pw = [u for u, t in rows if "desc-pw" in t]
        return f"rpcclient:帳號 {len(rows)}(新 {n})" + (f" ｜ ⚠️ 描述疑似含密碼 {', '.join(pw[:5])}" if pw else "")
    if kind == "ldapdomaindump":
        rows = users.parse_ldapdomaindump(text)
        n = users.merge(eng, rows, "ldapdomaindump")
        eng.log(f"匯入 {name}(ldapdomaindump):+{n} 帳號", kind="cmd")
        counts = {t: sum(1 for _, tags in rows if t in tags) for t in users.TAGS}
        tagline = "、".join(f"{t} {c}" for t, c in counts.items() if c)
        return f"ldapdomaindump:{len(rows)} 個帳號 ｜ 新帳號 {n}" + (f" ｜ 標記:{tagline}" if tagline else "")
    if kind == "net-accounts":
        pol = nxc.parse_policy(text)
        eng.policy.update(pol)
        eng.log(f"密碼政策:{nxc.policy_line(eng.policy)}", kind="note")
        return f"net accounts:密碼政策:{nxc.policy_line(eng.policy)}"
    if kind == "getadusers":
        names = users.parse_getadusers(text)
        n = users.merge(eng, names, "GetADUsers")
        eng.log(f"匯入 {name}(GetADUsers):+{n} 帳號", kind="cmd")
        return f"GetADUsers:{len(names)} 個帳號 ｜ 新帳號 {n}(foothold users)"
    if kind == "lookupsid":
        names = users.parse_ridbrute(text)
        n = users.merge(eng, names, "lookupsid")
        eng.log(f"匯入 {name}(RID 列舉):+{n} 帳號", kind="cmd")
        return f"RID 列舉:{len(names)} 個使用者帳號 ｜ 新帳號 {n}(foothold users)"
    if kind == "kerbrute":
        n = users.merge(eng, users.parse_kerbrute(text), "kerbrute")
        kb = users.parse_kerbrute_logins(text)
        n += users.merge(eng, [u for u, _d, _p in kb["logins"]], "kerbrute")
        new_creds = marks = 0
        kdc = kb["kdc"] if kb["kdc"] and eng.in_scope(kb["kdc"]) and eng.host(kb["kdc"]) else ""
        for user, dom, pw in kb["logins"]:
            before = len(eng.creds)
            c = eng.add_cred(Credential(user=user, secret=pw, kind="password", domain=dom, source="kerbrute"))
            new_creds += len(eng.creds) - before
            if kdc and f"{kdc}:kerberos" not in c.valid_on:
                c.valid_on.append(f"{kdc}:kerberos")
                marks += 1
        eng.log(f"匯入 {name}(kerbrute):+{n} 帳號、+{new_creds} 憑證", kind="cmd")
        line = f"kerbrute:新帳號 {n}"
        if kb["logins"]:
            line += f" ｜ 有效登入 {len(kb['logins'])}(新憑證 {new_creds}" + (f",標記 {kdc}:kerberos)" if marks else ")")
        return line
    from . import local
    if local.parse(text):
        raise ValueError("這看起來是本機列舉輸出(id、sudo -l、LinPEAS…),請用 `foothold local <IP> <檔>` 記到那台主機")
    raise ValueError("看不出是哪種工具的輸出(支援 nmap -oX/-oG/-oN、RustScan、feroxbuster、gobuster dir、ffuf JSON、NetExec、kerbrute、hashcat potfile / john.pot、john --show、/etc/shadow 或 unshadow 輸出、BloodHound users.json、enum4linux-ng JSON、Responder、Nuclei JSONL、secretsdump、mimikatz、GetUserSPNs/GetNPUsers 雜湊、smbmap、smbclient -L(加 --url smb://IP)、smbclient 的 ls / recurse ls(加 --url smb://IP/SHARE)、rpcclient enumdomusers/querydispinfo、ldapsearch LDIF、net user、net accounts、onesixtyone、snmpwalk(加 --url snmp://IP)、ssh-audit(加 --url ssh://IP)、showmount -e、dig axfr、gobuster dns、dnsenum、smtp-user-enum、wpscan、whatweb、lookupsid / --rid-brute、GetADUsers、ldapdomaindump、hydra、ODAT、Metasploit *_login / ipmi_dumphashes)")


MAX_ZIP_MEMBERS = 16  # BloodHound zips hold one users.json and one computers.json


def _zip_texts(path: Path):
    """users.json / computers.json members of a BloodHound zip, one at a time
    (read in memory, never extracted). The decompressed total across members
    is capped at MAX_BYTES, checked against what is actually read."""
    import zipfile
    try:
        z = zipfile.ZipFile(path)
    except zipfile.BadZipFile as e:
        raise ValueError(f"壞掉的 zip:{e}") from None
    mb = MAX_BYTES // 1024 // 1024
    with z:
        wanted = [i for i in z.infolist()
                  if not i.is_dir() and i.filename.lower().endswith(("users.json", "computers.json"))]
        if not wanted:
            raise ValueError("zip 裡沒有 *users.json / *computers.json(目前只讀這兩種)")
        if len(wanted) > MAX_ZIP_MEMBERS:
            raise ValueError(f"zip 裡有 {len(wanted)} 個 users/computers JSON,超過 {MAX_ZIP_MEMBERS} 個,不匯入")
        if sum(i.file_size for i in wanted) > MAX_BYTES:
            raise ValueError(f"zip 解壓後合計超過 {mb} MB,不匯入")
        budget = MAX_BYTES
        for info in wanted:
            with z.open(info) as f:
                data = f.read(budget + 1)  # the header size can lie; count real bytes
            if len(data) > budget:
                raise ValueError(f"zip 解壓後合計超過 {mb} MB,不匯入")
            budget -= len(data)
            yield info.filename, data.decode("utf-8-sig", errors="replace")
            del data


def ingest_file(eng: Engagement, path: Path, base_url: str | None = None) -> str:
    if path.suffix.lower() == ".zip":
        if path.stat().st_size > MAX_BYTES:
            raise ValueError(f"{path.name} 超過 {MAX_BYTES // 1024 // 1024} MB,不匯入")
        # all or nothing: a failure part-way leaves the engagement as it was
        import copy
        from dataclasses import fields
        snap = copy.deepcopy(eng)
        try:
            return " / ".join(ingest_text(eng, text, f"{path.name}:{name}") for name, text in _zip_texts(path))
        except BaseException:
            for f in fields(eng):
                setattr(eng, f.name, getattr(snap, f.name))
            raise
    return ingest_text(eng, read_text(path), path.name, base_url)


def fingerprint(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


_NEEDS_SCAN = re.compile(r"先(?:\s*import|匯入)\s*nmap")


def _looks_nmap(p: Path) -> bool:
    """Cheap check on the first bytes, so nmap files can go first."""
    try:
        with p.open("rb") as f:
            head = f.read(4096).decode("utf-8", "replace")
    except OSError:
        return False
    return ("<nmaprun" in head or "Nmap scan report for" in head or head.startswith("# Nmap") or ("Host:" in head and "Ports:" in head)
            or rustscan.looks_like(head))


def scan_dir(eng: Engagement, folder: Path, stat_cache: dict | None = None) -> list[tuple[Path, str]]:
    """Import every new/changed recognised file in folder (non-recursive).

    Seen fingerprints live in eng.ingested so re-runs are cheap and idempotent.
    Returns [(path, summary or 'skip: reason')].
    """
    out = []
    files = [p for p in sorted(folder.iterdir()) if p.is_file() and not p.name.startswith(".")]
    # nmap first: other importers attach to hosts that a scan creates
    files.sort(key=lambda p: 0 if _looks_nmap(p) else 1)
    for p in files:
        try:
            st = p.stat()
            hit = stat_cache.get(str(p)) if stat_cache is not None else None
            if hit and hit[:2] == (st.st_size, st.st_mtime_ns):
                fp = hit[2]  # same size and mtime as last tick: reuse the hash
            else:
                fp = fingerprint(p)
                if stat_cache is not None:
                    stat_cache[str(p)] = (st.st_size, st.st_mtime_ns, fp)
        except OSError as e:
            out.append((p, f"skip: {e}"))
            continue
        # imported; failed and unchanged; or waiting for a scan and no new hosts since
        if eng.ingested.get(str(p.resolve())) in (fp, "fail:" + fp, f"wait:{len(eng.hosts)}:{fp}"):
            continue
        try:
            if p.suffix.lower() == ".zip":
                out.append((p, ingest_file(eng, p)))
                eng.ingested[str(p.resolve())] = fp
                continue
            text = read_text(p)
            if detect(text) is None:
                eng.ingested[str(p.resolve())] = fp  # remember, don't retry every tick
                continue
            line = ingest_text(eng, text, p.name)
            out.append((p, line))
            # target host not scanned yet: try again once the engagement gains hosts
            eng.ingested[str(p.resolve())] = f"wait:{len(eng.hosts)}:{fp}" if _NEEDS_SCAN.search(line) else fp
        except (ValueError, SyntaxError) as e:  # XML ParseError is a SyntaxError
            # e.g. gobuster without base URL, or file still being written: retry once it changes
            eng.ingested[str(p.resolve())] = "fail:" + fp
            out.append((p, f"skip: {e}"))
    return out
