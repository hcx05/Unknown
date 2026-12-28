"""Foothold CLI — a progress board for a single pentest engagement.

No network, no command execution: Foothold records what you found, checks scope,
and tells you what to look at next (pointing into your own Pentest-Note). You run
the tools yourself.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

from . import board, nxc, report, store, web
from .advisor import gaps, suggest
from .store import (
    Credential,
    Engagement,
    Finding,
    get_current,
    list_names,
    load,
    save,
    set_current,
    slugify,
)

_HOSTISH = re.compile(r"^(\*\.)?(?=.{1,253}$)[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*$")


def _bad_scope(entries) -> list[str]:
    """Entries that are neither a valid IP/CIDR nor a hostname / *.domain."""
    bad = []
    for e in entries:
        if re.fullmatch(r"[0-9./:]+", e) or ("/" in e) or (":" in e):
            try:
                ipaddress.ip_network(e, strict=False)
                continue
            except ValueError:
                bad.append(e)
                continue
        if not _HOSTISH.match(e) or re.fullmatch(r"[0-9.]+", e):
            bad.append(e)
    return bad

PROG = "foothold"


def _err(msg: str) -> int:
    print(f"{PROG}: {msg}", file=sys.stderr)
    return 1


def _resolve(name: str | None) -> Engagement:
    name = name or get_current()
    if not name:
        raise SystemExit(_err("沒有選定的 engagement。先 `foothold new <name>` 或 `foothold use <name>`。"))
    return load(name)


# ---------------- commands ----------------

def cmd_new(a) -> int:
    name = a.name
    try:
        slug = slugify(name)
    except ValueError as e:
        return _err(str(e))
    if slug in list_names():
        return _err(f"engagement {name!r} 已存在(資料夾 {slug});換個名字或先 `foothold archive {slug}`。")
    bad = _bad_scope(a.scope or [])
    if bad:
        return _err(f"scope 格式錯誤:{', '.join(bad)}")
    eng = Engagement(name=name, platform=a.platform or "", domain=a.domain or "", attacker_ip=a.attacker_ip or "")
    if a.scope:
        eng.scope = list(a.scope)
    eng.log("engagement 建立", kind="milestone")
    p = save(eng)
    set_current(name)
    print(f"✓ 建立 {name} → {p}")
    if not eng.scope:
        print("  提醒:還沒設 scope,先 `foothold scope add <CIDR>`。")
    return 0


def cmd_use(a) -> int:
    try:
        slug = slugify(a.name)
    except ValueError as e:
        return _err(str(e))
    if slug not in list_names():
        return _err(f"找不到 engagement {a.name!r}。現有:{', '.join(list_names()) or '(無)'}")
    set_current(a.name)
    print(f"✓ 目前 engagement:{a.name}")
    return 0


def cmd_list(a) -> int:
    cur = get_current()
    names = list_names()
    if getattr(a, "plain", False):
        print("\n".join(names))
        return 0
    if not names:
        print("(還沒有任何 engagement)")
        return 0
    for n in names:
        print(f"{'*' if n == cur else ' '} {n}")
    return 0


def cmd_scope(a) -> int:
    eng = _resolve(a.engagement)
    if a.action == "add":
        bad = _bad_scope(a.value)
        if bad:
            return _err(f"scope 格式錯誤:{', '.join(bad)}(接受 IP、CIDR、主機名、*.網域)")
        for entry in a.value:
            if entry not in eng.scope:
                eng.scope.append(entry)
        eng.log(f"scope += {', '.join(a.value)}")
    elif a.action == "rm":
        eng.scope = [s for s in eng.scope if s not in a.value]
    save(eng)
    print("Scope:", ", ".join(eng.scope) or "(空)")
    return 0


def cmd_set(a) -> int:
    eng = _resolve(a.engagement)
    field = a.field
    if field not in ("domain", "attacker_ip", "platform"):
        return _err(f"未知欄位 {field!r};可設 domain / attacker_ip / platform。")
    setattr(eng, field, a.value)
    if field == "domain":
        for cr in eng.creds:
            cr.domain = eng.canonical_domain(cr.domain)
    eng.log(f"set {field} = {a.value}")
    save(eng)
    print(f"✓ {field} = {a.value}")
    return 0


def cmd_import(a) -> int:
    """Auto-detecting import: nmap, feroxbuster/gobuster/ffuf, NetExec."""
    from . import ingest
    import copy
    eng = _resolve(a.engagement)
    work = copy.deepcopy(eng) if a.dry_run else eng
    failed = 0
    # nmap output first, so other imports find the hosts it creates
    files = sorted(a.files, key=lambda f: 0 if f != "-" and ingest._looks_nmap(Path(f)) else 1)
    for f in files:
        if f == "-":
            label = getattr(a, "name", None) or "stdin"
            text = sys.stdin.read(ingest.MAX_BYTES + 1)
            if len(text) > ingest.MAX_BYTES:
                _err(f"{label}:超過 {ingest.MAX_BYTES // 1024 // 1024} MB,不匯入")
                failed += 1
                continue
            try:
                line = ingest.ingest_text(work, text, label, base_url=getattr(a, "url", None))
            except (ValueError, SyntaxError) as e:
                _err(f"{label}:{e}")
                failed += 1
                continue
            print(f"{'(試跑) ' if a.dry_run else '✓ '}匯入 {label} — {line}")
            continue
        path = Path(f)
        if not path.exists():
            _err(f"找不到檔案 {path}")
            failed += 1
            continue
        try:
            line = ingest.ingest_file(work, path, base_url=getattr(a, "url", None))
        except (ValueError, SyntaxError, OSError) as e:
            _err(f"{path.name}:{e}")
            failed += 1
            continue
        print(f"{'(試跑) ' if a.dry_run else '✓ '}匯入 {path.name} — {line}")
    if a.dry_run:
        print("(--dry-run:沒有存檔)")
    elif failed < len(a.files):
        save(eng)
        from .observe import observe
        n_obs = len(observe(eng))
        if n_obs:
            print(f"→ {n_obs} 條觀察待確認:foothold observe;再看 foothold next")
    return 1 if failed else 0


def cmd_watch(a) -> int:
    """Poll a folder and import new/changed tool output. Never runs any tool."""
    import time
    from . import ingest
    folder = Path(a.dir)
    if not folder.is_dir():
        return _err(f"不是資料夾:{folder}")
    name = a.engagement or get_current()
    if not name:
        return _err("沒有選定的 engagement。")
    if not a.once:
        print(f"監看 {folder}(每 {a.interval}s,Ctrl-C 結束)— 只讀檔,不執行任何工具")
    stat_cache: dict = {}  # path -> (size, mtime_ns, sha256): skip re-hashing unchanged files
    retried = False
    try:
        while True:
            eng = load(name)
            seen = dict(eng.ingested)
            results = ingest.scan_dir(eng, folder, stat_cache)
            # save when anything changed, including "seen, not a tool output"
            # cache entries that produce no message
            if results or eng.ingested != seen:
                try:
                    save(eng)
                except store.ConflictError:
                    # someone edited the engagement meanwhile: their change wins,
                    # this scan is redone on top of it
                    print("· engagement 剛被其他指令修改,重新載入後再掃一次")
                    if a.once and retried:
                        return _err("engagement 一直在變動,這次沒有存;稍後再跑")
                    retried = True
                    continue
                for p, line in results:
                    print(f"{'·' if line.startswith('skip') else '✓'} {p.name} — {line}")
            if a.once:
                return 0
            retried = False
            time.sleep(a.interval)
    except KeyboardInterrupt:
        print()
        return 0


def cmd_import_web(a) -> int:
    eng = _resolve(a.engagement)
    path = Path(a.file)
    if not path.exists():
        return _err(f"找不到檔案 {path}")
    try:
        fmt, hits = web.parse(path.read_text(encoding="utf-8", errors="replace"), base=a.url)
    except ValueError as e:
        return _err(str(e))
    stats = web.merge(eng, hits)
    eng.log(f"匯入 {path.name}({fmt}):+{stats['added']} 路徑", kind="cmd")
    save(eng)
    print(f"✓ 匯入 {path.name}({fmt}):新增 {stats['added']} 條路徑")
    if stats["skipped_scope"]:
        print(f"  ⚠️ 略過 scope 外 {stats['skipped_scope']} 條")
    if stats["unknown_host"]:
        print(f"  ⚠️ 找不到對應主機/服務:{', '.join(stats['unknown_host'])}(先 import nmap,或把 hostname 記到主機上)")
    return 0


def cmd_import_nxc(a) -> int:
    eng = _resolve(a.engagement)
    path = Path(a.file)
    if not path.exists():
        return _err(f"找不到檔案 {path}")
    from . import users
    text = path.read_text(encoding="utf-8", errors="replace")
    rows, urows = nxc.parse(text), users.parse_nxc_tagged(text)
    if not rows and not urows:
        return _err("沒有可辨識的 NetExec/CrackMapExec 行")
    st = nxc.merge(eng, rows)
    st["users"], _ = users.merge_nxc(eng, urows)
    pol = nxc.parse_policy(text)
    if pol:
        eng.policy.update(pol)
        print(f"  密碼政策:{nxc.policy_line(eng.policy)}")
    eng.log(f"匯入 {path.name}(netexec):+{st['creds_new']} 憑證、{st['valid_marks']} 可用標記", kind="cmd")
    for who in st["admin"]:
        eng.log(f"本機管理員權限:{who}(NetExec Pwn3d!)", kind="milestone")
    save(eng)
    print(f"✓ 匯入 {path.name}:{len(rows)} 行")
    print(f"  新憑證 {st['creds_new']} ｜ 可用標記 {st['valid_marks']} ｜ 主機/網域/簽章資訊 {st['facts']} ｜ share {st['shares']} ｜ 新帳號 {st['users']}")
    for who in st["admin"]:
        print(f"  ★ 管理員權限:{who}")
    if st["out_of_scope"]:
        print(f"  ⚠️ 略過 scope 外:{', '.join(st['out_of_scope'])}")
    return 0


def cmd_cred(a) -> int:
    eng = _resolve(a.engagement)
    c = eng.add_cred(Credential(
        user=a.user, secret=a.secret or "", kind=a.kind,
        domain=a.domain or eng.domain or "", source=a.source or "manual",
    ))
    who = f"{c.domain}\\{c.user}" if c.domain else c.user
    eng.log(f"憑證 #{c.id} {who} ({c.kind})", kind="milestone")
    save(eng)
    print(f"✓ 憑證 #{c.id}:{c.user} ({c.kind})")
    return 0


def cmd_finding(a) -> int:
    eng = _resolve(a.engagement)
    f = eng.add_finding(Finding(
        title=a.title, host=a.host or "", severity=a.severity, detail=a.detail or "",
        evidence=a.evidence or "",
    ))
    eng.log(f"finding #{f.id} [{f.severity}] {f.title}", kind="finding")
    save(eng)
    print(f"✓ finding #{f.id} [{f.severity}] {f.title}")
    return 0


def _question_label(eng, label: str) -> str:
    """Exact question, or the one question whose first word is `label` (e.g. "Q3")."""
    if label in eng.questions:
        return label
    hits = [q for q in eng.questions if q.split(" ", 1)[0].lower() == label.lower()]
    return hits[0] if len(hits) == 1 else label


_HTB_Q = re.compile(r"^\+\s*\d+\s+(\S.{2,})$")
_BOILER = re.compile(r"(?i)^(submit( your answer here\.\.\.)?|hint|questions|target\(s\):.*|answer the question\(s\).*|"
                     r"click here to spawn.*|reset target|cheat sheet|\d+\s*cubes?)$")


def parse_questions(text: str) -> list[str]:
    """Question texts from a pasted HTB Academy section ("+ 1 <question>" lines),
    otherwise one question per non-empty line."""
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    htb = [m.group(1).strip() for l in lines if (m := _HTB_Q.match(l))]
    if htb:
        return htb
    return [l for l in lines if not _BOILER.match(l) and len(l) <= 500]


def cmd_flag(a) -> int:
    eng = _resolve(a.engagement)
    a.label = _question_label(eng, a.label)
    eng.flags[a.label] = a.value
    eng.log(f"flag {a.label}", kind="flag")
    save(eng)
    print(f"✓ flag {a.label} = {a.value}")
    return 0


def cmd_note(a) -> int:
    eng = _resolve(a.engagement)
    host = a.host or ""
    if host and eng.host(host) is None:
        return _err(f"沒有主機 {host}")
    eng.log(" ".join(a.text), kind="note", host=host)
    save(eng)
    print("✓ 已記錄")
    return 0


def cmd_done(a) -> int:
    eng = _resolve(a.engagement)
    from . import kb
    from .store import now_iso
    h = eng.host(a.host)
    if h is None:
        return _err(f"沒有主機 {a.host}")
    if a.service == "local":
        keys = [x["key"] for x in h.local]
        if a.topic not in keys:
            return _err(f"{h.ip} 沒有本機線索 {a.topic!r};可用:{', '.join(keys) or '(無)'}")
        key = f"{h.ip}|local|{a.topic}"
        eng.done[key] = now_iso()
        save(eng)
        print(f"✓ 標記完成:{key}")
        return 0
    svc_key = a.service if "/" in a.service else f"{a.service}/tcp"
    port, _, proto = svc_key.partition("/")
    svc = h.service(int(port), proto) if port.isdigit() else None
    if svc is None:
        return _err(f"{a.host} 沒有服務 {svc_key};有:{', '.join(x.key for x in h.services) or '(無)'}")
    pb = kb.for_service(svc.port, svc.name)
    ids = [t.id for t in pb.topics] if pb else []
    if a.topic not in ids:
        return _err(f"{svc_key} 沒有檢查項 {a.topic!r};可用:{', '.join(ids) or '(無)'}")
    key = f"{h.ip}|{svc.key}|{a.topic}"
    eng.done[key] = now_iso()
    save(eng)
    print(f"✓ 標記完成:{key}")
    return 0


def cmd_next(a) -> int:
    eng = _resolve(a.engagement)
    from . import timer
    tl = timer.line(eng)
    if tl:
        print(tl)
    for g in gaps(eng):
        print(f"⚠️  {g}")
    sug = suggest(eng, host_ip=a.host, include_blocked=a.all)
    wh = [x for x in web.hints(eng) if a.host in (None, x[0].split(":")[0])]
    if wh:
        print()
        print("Web 路徑線索:")
        for where, p, text, note in wh[: a.limit]:
            print(f"  {where:<18} {p:<28} {text}  →  {note}")
    from .topology import REUSE_NOTE, reuse_candidates
    ru = [x for x in reuse_candidates(eng) if a.host in (None, x[2])]
    if ru:
        print()
        print(f"憑證重用(已驗證的憑證還沒試過這些主機)→ {REUSE_NOTE}:")
        for cid, user, ip, svc in ru[: a.limit]:
            print(f"  #{cid} {user:<16} {ip:<15} {svc:<6}  結果:foothold cred-valid {cid} {ip} {svc} [--failed]")
    lc = [(h.ip, x) for h in eng.hosts if a.host in (None, h.ip) for x in h.local
          if f"{h.ip}|local|{x['key']}" not in eng.done]
    if lc:
        print()
        print("本機提權線索(來自你匯入的列舉輸出):")
        for ip, x in lc[: a.limit]:
            print(f"  {ip:<15} {x['text']}  →  {x['note']}")
            print(f"  {'':<15} └ done: {ip} local '{x['key']}'")
    if not sug and not wh and not ru and not lc:
        print("(沒有待辦建議;若剛匯入掃描結果卻沒建議,檢查 scope。)")
        return 0
    if not sug:
        return 0
    print()
    if a.flat:
        for s in sug[: a.limit]:
            print(s.line())
        return 0
    from .advisor import IMPORTS, PHASE_LABEL, grouped
    for host, phases in grouped(sug[: a.limit]):
        h = eng.host(host)
        names = f"  ({', '.join(h.hostnames)})" if h and h.hostnames else ""
        print(f"■ {host}{names}")
        for phase, items in phases:
            print(f"  ▸ {PHASE_LABEL.get(phase, phase)}")
            for s in items:
                port = s.service.split()[0]
                title = s.service[len(port) + 1:]
                note = f"  →  {s.note}" if s.note else ""
                print(f"     {title:<11} {s.text}{note}")
                print(f"     {'':<11} └ done: {host} {port} {s.topic_id}")
                tools = IMPORTS.get(s.topic_id)
                if tools and not a.quiet:
                    print(f"     {'':<11}   輸出可 import:{'、'.join(tools)}")
    return 0


def cmd_brief(a) -> int:
    eng = _resolve(a.engagement)
    if getattr(a, "json", False):
        import json
        from .brief import snapshot
        print(json.dumps(snapshot(eng, steps=a.steps), ensure_ascii=False, indent=2))
        return 0
    from .brief import render
    print(render(eng, steps=a.steps), end="")
    return 0


def cmd_status(a) -> int:
    eng = _resolve(a.engagement)
    ns = sum(len(h.services) for h in eng.hosts)
    print(f"engagement : {eng.name}")
    print(f"scope      : {', '.join(eng.scope) or '(空)'}")
    if eng.domain:
        print(f"domain     : {eng.domain}")
    print(f"hosts      : {len(eng.hosts)}  services: {ns}")
    print(f"creds      : {len(eng.creds)}  users: {len(eng.users)}  findings: {len(eng.findings)}  flags: {len(eng.flags)}")
    from .summary import headline
    hl = headline(eng)
    if hl:
        print(f"狀態       : {hl}")
    from . import timer
    tl = timer.line(eng)
    if tl:
        print(f"timer      : {tl}")
    return 0


def cmd_board(a) -> int:
    if not a.live:
        eng = _resolve(a.engagement)
        sys.stdout.write(board.render(eng, sys.stdout))
        return 0
    import time
    name = a.engagement or get_current()
    if not name:
        return _err("沒有選定的 engagement。")
    try:
        while True:
            eng = load(name)
            frame = board.render(eng, sys.stdout)
            if sys.stdout.isatty():
                sys.stdout.write("\033[H\033[2J")
            sys.stdout.write(frame)
            sys.stdout.write(f"\n(每 {a.interval:g}s 更新 · Ctrl-C 結束)\n")
            sys.stdout.flush()
            if a.frames and a.frames > 0:
                a.frames -= 1
                if a.frames == 0:
                    return 0
            time.sleep(a.interval)
    except KeyboardInterrupt:
        print()
        return 0


def cmd_search(a) -> int:
    from .search import search
    eng = _resolve(a.engagement)
    hits = search(eng, a.text, include_secrets=a.secrets)
    if not hits:
        print("(沒有結果)")
        return 1
    for where, text in hits:
        print(f"{where:<32} {text}")
    return 0


def cmd_cred_valid(a) -> int:
    """Record that credential #id works on host:service (scope-checked)."""
    eng = _resolve(a.engagement)
    cred = next((c for c in eng.creds if c.id == a.id), None)
    if cred is None:
        return _err(f"沒有憑證 #{a.id}")
    if not eng.in_scope(a.host):
        return _err(f"{a.host} 不在 scope 內,不記錄。")
    host = a.host
    for h in eng.hosts:  # normalise a known hostname to its IP so reuse hints line up
        if host.lower() in (n.lower() for n in h.hostnames):
            host = h.ip
            break
    where = f"{host}:{a.service.lower()}"
    if a.remove:
        cred.valid_on = [v for v in cred.valid_on if v != where]
        cred.invalid_on = [v for v in cred.invalid_on if v != where]
        msg = f"✓ 移除 #{cred.id} @ {where}"
    elif a.failed:
        if where not in cred.invalid_on:
            cred.invalid_on.append(where)
        cred.valid_on = [v for v in cred.valid_on if v != where]
        msg = f"✓ 記錄 #{cred.id} {cred.user} 在 {where} 無效"
    else:
        cred.invalid_on = [v for v in cred.invalid_on if v != where]
        if where not in cred.valid_on:
            cred.valid_on.append(where)
            eng.log(f"憑證 #{cred.id} {cred.user} 可用於 {where}", kind="milestone")
        msg = f"✓ 憑證 #{cred.id} {cred.user} 可用於 {where}"
    save(eng)
    print(msg)
    return 0


def notes_root(explicit: str | None = None) -> Path | None:
    """Locate the Pentest-Note repo: --root, $FOOTHOLD_NOTES, or a sibling ../Pentest-Note."""
    import os
    for cand in (explicit, os.environ.get("FOOTHOLD_NOTES"), "../Pentest-Note", "Pentest-Note"):
        if cand and Path(cand).expanduser().is_dir():
            return Path(cand).expanduser().resolve()
    return None


def cmd_notes(a) -> int:
    """Check that every note Foothold points to exists in the user's Pentest-Note."""
    root = notes_root(a.root)
    if root is None:
        return _err("找不到 Pentest-Note;用 --root 或設 FOOTHOLD_NOTES。")
    from .links import all_note_refs
    pairs = all_note_refs()
    missing = 0
    for owner, rel in pairs:
        ok = (root / rel).is_file()
        missing += not ok
        if a.verbose or not ok:
            print(f"{'✓' if ok else '✗ 缺'}  {rel}  ({owner})")
    total = len(pairs)
    print(f"{root}:{total - missing}/{total} 篇筆記存在")
    return 0 if missing == 0 else 4


def cmd_export(a) -> int:
    from . import obsidian
    eng = _resolve(a.engagement)
    kept: list = []
    files = obsidian.export(eng, a.out, reveal=a.reveal, kept=kept, omit_free_text=a.no_free_text)
    print(f"✓ 匯出 {len(files)} 個檔案到 {Path(a.out) / files[0].parent.name if files else a.out}")
    for p in kept:
        print(f"  保留你手寫/手改的檔案:{p.name}")
    if not a.reveal:
        print("  密碼/flag 已遮蔽;放進 Pentest-Note vault 內,[[...]] 連結會直接連到你的筆記。")
    return 0


def cmd_vault(a) -> int:
    from . import cptsvault
    eng = _resolve(a.engagement)
    try:
        res = cptsvault.export(eng, a.vault, reveal=a.reveal)
    except FileNotFoundError as e:
        return _err(str(e))
    print(f"✓ 寫入 {len(res['written'])} 個檔案到 {a.vault}(Exam/Targets、Exam/Findings、Exam/Foothold)")
    for p in res["kept"]:
        print(f"  保留你改過的檔案,沒有覆寫:{p.name}")
    for p in res["removed"]:
        print(f"  刪除不再需要、也沒被你改過的檔案:{p.name}")
    if not a.reveal:
        print("  密碼/flag 已遮蔽;加 --reveal 才寫原值(檔案只有你能讀)。")
    return 0


def cmd_observe(a) -> int:
    from .observe import observe
    from .store import now_iso
    eng = _resolve(a.engagement)
    obs = observe(eng)

    def pick(sel: str):
        if sel == "all":
            return obs
        if sel.isdigit() and 1 <= int(sel) <= len(obs):
            return [obs[int(sel) - 1]]
        hit = [o for o in obs if o.key == sel]
        if not hit:
            raise SystemExit(_err(f"找不到觀察 {sel!r}(用 `foothold observe` 看編號)"))
        return hit

    if a.accept:
        chosen = pick(a.accept)
        for o in chosen:
            if o.kind == "finding":
                f = eng.add_finding(Finding(title=o.title, host=o.host, severity=o.severity, detail=o.detail))
                eng.log(f"finding #{f.id} [{f.severity}] {f.title}(observe)", kind="finding")
                print(f"✓ finding #{f.id} {o.title}")
            elif o.action and o.action[0] == "hostname":
                h = eng.host(o.host)
                if h and o.action[1] not in h.hostnames:
                    h.hostnames.append(o.action[1])
                    eng.log(f"{o.host} 主機名 += {o.action[1]}(observe)")
                print(f"✓ {o.host} 主機名 += {o.action[1]}")
            elif o.action and o.action[0] == "domain":
                eng.domain = o.action[1]
                eng.log(f"set domain = {o.action[1]}(observe)")
                print(f"✓ domain = {o.action[1]}")
        save(eng)
        return 0
    if a.dismiss:
        for o in pick(a.dismiss):
            eng.dismissed[o.key] = now_iso()
            print(f"✓ 不再提示:{o.title}")
        save(eng)
        return 0
    if not obs:
        print("(沒有新的觀察;匯入含 -sC 腳本輸出的 nmap XML 會有更多線索)")
        return 0
    for i, o in enumerate(obs, 1):
        tag = f"[{o.severity}]" if o.kind == "finding" else "[intel]"
        note = f"  →  {o.note}" if o.note else ""
        print(f"{i:>2}. {tag:<9} {o.host:<15} {o.title}{note}")
        if o.detail:
            print(f"    {'':<9} {o.detail}")
    print()
    print("接受:foothold observe --accept <編號|all>   忽略:foothold observe --dismiss <編號>")
    return 0


def cmd_pivot(a) -> int:
    from . import topology
    eng = _resolve(a.engagement)
    if a.action == "add":
        if not a.host or not a.network:
            return _err("用法:foothold pivot add <host> <CIDR> [--via 方式]")
        try:
            p = topology.add_pivot(eng, a.host, a.network, a.via or "")
        except ValueError as e:
            return _err(str(e))
        eng.log(f"樞紐 {p['host']} → {p['network']}" + (f"({p['via']})" if p["via"] else ""), kind="milestone")
        save(eng)
        print(f"✓ 樞紐 {p['host']} → {p['network']}")
        return 0
    if a.action == "rm":
        if not topology.remove_pivot(eng, a.host or "", a.network or ""):
            return _err("沒有這筆樞紐")
        save(eng)
        print("✓ 已移除")
        return 0
    segs = topology.segments(eng)
    if not segs:
        print("(scope 沒有網段)")
        return 0
    for sg in segs:
        print(f"{sg.network:<20} {len(sg.hosts):>2} 台  {sg.reach}")
        for ip in sg.hosts:
            h = eng.host(ip)
            names = f" ({', '.join(h.hostnames)})" if h.hostnames else ""
            print(f"    {ip}{names}")
    return 0


def cmd_writeup(a) -> int:
    from . import writeup
    eng = _resolve(a.engagement)
    text = writeup.render(eng, reveal=a.reveal)
    if a.out:
        out = Path(a.out)
        if out.exists() and not a.force:
            return _err(f"{out} 已存在;怕覆蓋你寫好的內容,加 --force 才覆寫")
        from .store import write_output
        write_output(out, text, private=a.reveal)
        print(f"✓ writeup 骨架寫入 {out}(<!-- TODO --> 處待補)")
    else:
        print(text)
    return 0


def cmd_undo(a) -> int:
    from .store import history, undo
    name = a.engagement or get_current()
    if not name:
        return _err("沒有選定的 engagement。")
    if a.list:
        snaps = history(name)
        if not snaps:
            print("(沒有歷史版本)")
        for sp in reversed(snaps):
            print(sp.stem)
        return 0
    try:
        used = undo(name)
    except (FileNotFoundError, ValueError) as e:
        return _err(str(e))
    print(f"✓ 已還原到 {used.stem} 之前的狀態(剩 {len(history(name))} 個歷史版本)")
    return 0


def cmd_timer(a) -> int:
    from . import timer
    eng = _resolve(a.engagement)
    if a.action == "start":
        try:
            timer.start(eng, a.hours)
        except ValueError as e:
            return _err(str(e))
        eng.log(f"計時開始:{a.hours:g} 小時", kind="milestone")
        save(eng)
    elif a.action == "stop":
        timer.stop(eng)
        eng.log("計時停止")
        save(eng)
        print("✓ 計時已停止")
        return 0
    print(timer.line(eng) or "(沒有計時;`foothold timer start --hours 24`)")
    return 0


def cmd_completion(a) -> int:
    from . import completion
    parser = build_parser()
    print(completion.bash(parser) if a.shell == "bash" else completion.zsh(parser))
    return 0


def cmd_hosts(a) -> int:
    """Print /etc/hosts lines for known hostnames (in-scope hosts only). Never writes /etc/hosts."""
    import re
    eng = _resolve(a.engagement)
    ok = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*$")
    lines = []
    for h in sorted(eng.hosts, key=lambda x: x.ip):
        if not eng.in_scope(h.ip):
            continue
        names = [n for n in h.hostnames if ok.match(n)]
        if a.with_domain and eng.domain and ok.match(eng.domain) and any(n.lower().endswith("." + eng.domain.lower()) for n in names):
            if eng.domain not in names:
                names.append(eng.domain)
        if names:
            lines.append(f"{h.ip}\t{' '.join(names)}")
    if not lines:
        print("# (沒有已知主機名)", file=sys.stderr)
        return 0
    print("# foothold: " + eng.name)
    print("\n".join(lines))
    return 0


def cmd_targets(a) -> int:
    """Print in-scope host IPs (one per line), e.g. for `nmap -iL`."""
    eng = _resolve(a.engagement)
    ips = [h.ip for h in eng.hosts if eng.in_scope(h.ip)]
    if a.port:
        ips = [h.ip for h in eng.hosts if eng.in_scope(h.ip) and h.service(a.port)]
    if a.scope:
        for entry in eng.scope:
            print(entry)
        return 0
    from .store import ip_sort_key
    for ip in sorted(set(ips), key=ip_sort_key):
        print(ip)
    return 0


def cmd_rename(a) -> int:
    from . import manage
    try:
        eng = manage.rename(a.old, a.new)
    except (ValueError, FileNotFoundError) as e:
        return _err(str(e))
    print(f"✓ {a.old} → {eng.name}")
    return 0


def cmd_archive(a) -> int:
    from . import manage
    if a.list:
        arcs = manage.list_archives()
        print("\n".join(p.name for p in arcs) or "(沒有封存)")
        return 0
    if a.restore:
        p = Path(a.restore)
        if not p.exists():
            p = manage.archive_dir() / a.restore
        try:
            slug = manage.unarchive(p)
        except (ValueError, FileNotFoundError, OSError) as e:
            return _err(str(e))
        print(f"✓ 已還原 {slug}(封存檔保留在原處)")
        return 0
    name = a.name or get_current()
    if not name:
        return _err("要封存哪個?foothold archive <name>")
    try:
        out = manage.archive(name)
    except (FileNotFoundError, RuntimeError) as e:
        return _err(str(e))
    print(f"✓ 已封存到 {out}(還原:foothold archive --restore {out.name})")
    return 0


def cmd_doctor(a) -> int:
    from . import manage
    res = manage.doctor(notes_root=notes_root(None))
    icon = {"ok": "✓", "warn": "⚠️ ", "error": "✗"}
    for level, msg in res:
        print(f"{icon[level]} {msg}")
    return 2 if any(l == "error" for l, _ in res) else 0


def cmd_demo(a) -> int:
    from . import demo
    try:
        eng = demo.create(force=a.force)
    except FileExistsError as e:
        return _err(str(e))
    print(f"✓ 建立示範 engagement {eng.name}(全部虛構資料),並設為目前")
    print("  試試:foothold board ・ foothold next ・ foothold observe ・ foothold report --out demo.html")
    return 0


def cmd_rm(a) -> int:
    """Delete one recorded item. Every delete is snapshotted, so `undo` brings it back."""
    eng = _resolve(a.engagement)
    kind, key = a.kind, a.key
    if kind == "cred":
        before = len(eng.creds)
        eng.creds = [c for c in eng.creds if str(c.id) != key]
        ok = len(eng.creds) != before
    elif kind == "finding":
        before = len(eng.findings)
        eng.findings = [f for f in eng.findings if str(f.id) != key]
        ok = len(eng.findings) != before
    elif kind == "flag":
        ok = eng.flags.pop(key, None) is not None
    elif kind == "host":
        before = len(eng.hosts)
        eng.hosts = [h for h in eng.hosts if h.ip != key]
        ok = len(eng.hosts) != before
        if ok:
            eng.done = {k: v for k, v in eng.done.items() if not k.startswith(key + "|")}
            eng.pivots = [p for p in eng.pivots if p["host"] != key]
            for c in eng.creds:
                c.valid_on = [v for v in c.valid_on if v.rsplit(":", 1)[0] != key]
                c.invalid_on = [v for v in c.invalid_on if v.rsplit(":", 1)[0] != key]
    elif kind == "undone":
        ok = eng.done.pop(key, None) is not None
    else:
        return _err(f"不能刪 {kind}")
    if not ok:
        return _err(f"找不到 {kind} {key!r}")
    eng.log(f"刪除 {kind} {key}")
    save(eng)
    print(f"✓ 已刪除 {kind} {key}(`foothold undo` 可復原)")
    return 0


def cmd_edit_finding(a) -> int:
    eng = _resolve(a.engagement)
    f = next((x for x in eng.findings if x.id == a.id), None)
    if f is None:
        return _err(f"沒有 finding #{a.id}")
    changed = []
    for attr in ("title", "severity", "host", "detail", "evidence"):
        val = getattr(a, attr)
        if val is not None:
            setattr(f, attr, val)
            changed.append(attr)
    if not changed:
        return _err("沒有要改的欄位(--title/--severity/--host/--detail/--evidence)")
    eng.log(f"finding #{f.id} 修改 {', '.join(changed)}")
    save(eng)
    print(f"✓ finding #{f.id} 已更新:{', '.join(changed)}")
    return 0


def cmd_show(a) -> int:
    from . import kb
    from .report import mask
    from .store import short_time
    eng = _resolve(a.engagement)
    h = eng.host(a.host)
    if h is None:
        for cand in eng.hosts:  # accept a hostname too
            if a.host.lower() in (n.lower() for n in cand.hostnames):
                h = cand
                break
    if h is None:
        return _err(f"沒有主機 {a.host}")
    scope_tag = "" if eng.in_scope(h.ip) else "  ⚠️ 不在 scope 內"
    print(f"■ {h.ip}{scope_tag}")
    if h.hostnames:
        print(f"  名稱:{', '.join(h.hostnames)}")
    if h.os:
        print(f"  OS:{h.os}")
    if h.tags:
        print(f"  標記:{', '.join(h.tags)}")
    if h.local:
        print("  本機提權線索:")
        for x in h.local:
            mark = "✓" if f"{h.ip}|local|{x['key']}" in eng.done else "·"
            print(f"    {mark} {x['text']}  →  {x['note']}")
    for s in sorted(h.services, key=lambda x: (x.proto, x.port)):
        pb = kb.for_service(s.port, s.name)
        d, t = board.progress(eng, h.ip, s)
        print(f"\n  {s.key:<9} {s.label()}" + (f"   [{d}/{t}]" if t else ""))
        if pb:
            for tp in pb.topics:
                mark = "✓" if f"{h.ip}|{s.key}|{tp.id}" in eng.done else "·"
                print(f"      {mark} {tp.id:<14} {tp.text}")
        for share, perm, who in nxc.shares(s):
            print(f"      share {share:<16} {perm:<10} {who}")
        for sid, out in s.scripts.items():
            if sid == "nxc-shares":
                continue
            if sid == "snmp-communities":
                from .snmp import shown
                out = ", ".join(shown(c, getattr(a, "reveal", False)) for c in out.split(",") if c)
            body = out if a.scripts else (out.splitlines()[0][:90] if out else "")
            print(f"      [{sid}] {body}")
        live = [p for p in s.paths if p.get("status") != 404]
        for p in live[:15]:
            print(f"      {p.get('status')} {p['path']}")
        if len(live) > 15:
            print(f"      …另 {len(live) - 15} 條路徑")
    creds = [c for c in eng.creds if any(v.rsplit(":", 1)[0] == h.ip for v in c.valid_on)]
    if creds:
        print("\n  可用憑證:")
        for c in creds:
            svcs = [v.rsplit(":", 1)[1] for v in c.valid_on if v.rsplit(":", 1)[0] == h.ip]
            who = f"{c.domain}\\{c.user}" if c.domain else c.user
            print(f"      #{c.id} {who} {mask(c.secret)} → {', '.join(svcs)}")
    fs = [f for f in eng.findings if f.host == h.ip]
    if fs:
        print("\n  Findings:")
        for f in fs:
            print(f"      #{f.id} [{f.severity}] {f.title}")
    notes = [e for e in eng.timeline if e.host == h.ip]
    if notes:
        print("\n  筆記:")
        for e in notes:
            print(f"      {short_time(e.at)} {e.text}")
    return 0


def cmd_stats(a) -> int:
    from . import stats
    engs = []
    for n in list_names():
        try:
            engs.append(load(n))
        except Exception:  # noqa: BLE001 - a broken file shouldn't hide the rest
            print(f"⚠️ 略過讀不進來的 {n}(跑 foothold doctor)", file=sys.stderr)
    if a.platform:
        engs = [e for e in engs if a.platform.lower() in e.platform.lower()]
    if not engs:
        print("(沒有 engagement)")
        return 0
    s = stats.summary(engs)
    print(f"engagement {s['engagements']} 場,拿到 flag 的 {s['with_flag']} 場"
          + (f",題目 {s['answered']}/{s['questions']}" if s["questions"] else ""))
    print(f"中位耗時:第一組憑證 {stats.fmt(s['median_first_cred'])} ・ 第一個 flag {stats.fmt(s['median_first_flag'])} ・ 管理員 {stats.fmt(s['median_admin'])}")
    print()
    print(f"{'engagement':<24} {'平台':<12} {'主機':>4} {'服務':>4} {'→憑證':>7} {'→flag':>7} {'→admin':>7} {'題目':>6}")
    for m in s["rows"]:
        print(f"{m.name[:24]:<24} {m.platform[:12]:<12} {m.hosts:>4} {m.services:>4} "
              f"{stats.fmt(m.to_first_cred):>7} {stats.fmt(m.to_first_flag):>7} {stats.fmt(m.to_admin):>7} {(f'{m.answered}/{m.questions}' if m.questions else '—'):>6}")
    if s["top_services"]:
        print("\n最常見服務:" + "、".join(f"{k}×{v}" for k, v in s["top_services"]))
    if s["top_findings"]:
        print("最常見 finding:" + "、".join(f"{k}×{v}" for k, v in s["top_findings"]))
    if s["top_clues"]:
        print("用過的提權線索:" + "、".join(f"{k}×{v}" for k, v in s["top_clues"]))
    if s["cracked"]:
        print("破解類型:" + "、".join(f"{k}×{v}" for k, v in s["cracked"]))
    return 0


def cmd_serve(a) -> int:
    from . import demo, serve
    if getattr(a, "demo", False):
        preview = demo.build_preview()

        def loader():
            return preview
    else:
        name = a.engagement or get_current()
        if not name:
            return _err("沒有選定的 engagement。")

        def loader():
            return load(name)
    try:
        srv = serve.make_app_server(loader, host=a.host, port=a.port, refresh=a.refresh)
    except (ValueError, OSError) as e:
        return _err(str(e))
    mode = "虛構案件預覽" if getattr(a, "demo", False) else "唯讀看板"
    refresh_msg = f"每 {a.refresh} 秒刷新," if a.refresh > 0 else "手動刷新,"
    print(f"✓ {mode}:http://{a.host}:{srv.server_address[1]}/  ({refresh_msg}密碼遮蔽;Ctrl-C 結束)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


def cmd_local(a) -> int:
    from . import ingest, local
    eng = _resolve(a.engagement)
    h = eng.host(a.host)
    if h is None or not eng.in_scope(h.ip):
        return _err(f"沒有 scope 內主機 {a.host}")
    if a.file:
        text = sys.stdin.read() if a.file == "-" else ingest.read_text(Path(a.file).expanduser())
        known = {x["key"] for x in h.local}
        new = [cl for cl in local.parse(text) if cl.key not in known]
        h.local.extend(cl.as_dict() for cl in new)
        if new:
            eng.log(f"本機列舉:{len(new)} 條提權線索", kind="note", host=h.ip)
        save(eng)
        print(f"✓ 新增 {len(new)} 條線索" + ("" if new else "(沒有辨識到新的;支援 id、sudo -l、getcap、SUID 清單、whoami /priv、whoami /groups、/etc/exports、pspy、cmdkey、wmic service,與存檔的 LinPEAS/WinPEAS 報告)"))
        flags = {m.group(0) for m in ingest._FLAG.finditer(text)} - set(eng.flags.values())
        if flags:
            print(f"  輸出裡有 {len(flags)} 個像 flag 的字串(值不顯示;確認後 foothold flag <題目> <值>)")
    for x in h.local:
        mark = "✓" if f"{h.ip}|local|{x['key']}" in eng.done else "·"
        print(f"  {mark} {x['text']}  →  {x['note']}")
    if not h.local and not a.file:
        print("(沒有線索;`foothold local <IP> enum.txt`,或 `… | foothold local <IP> -`)")
    return 0


def cmd_cmds(a) -> int:
    from . import ingest, shell
    from .store import short_time
    eng = _resolve(a.engagement)
    if a.action == "import":
        if not a.file:
            return _err("用法:foothold cmds import ~/.zsh_history")
        path = Path(a.file).expanduser()
        if not path.exists():
            return _err(f"找不到檔案 {path}")
        st = shell.merge(eng, shell.parse(ingest.read_text(path)))
        save(eng)
        print(f"✓ 收進 {st['added']} 條與 scope 有關的指令(重複 {st['dup']},無關略過 {st['unrelated']})")
        if st["untimed"]:
            print(f"⚠️ {st['untimed']} 條相關指令沒有時間戳,沒收;zsh 開 `setopt EXTENDED_HISTORY`,bash 設 HISTTIMEFORMAT")
        return 0
    if a.action == "clear":
        n = len(eng.shell)
        eng.shell = []
        save(eng)
        print(f"✓ 清掉 {n} 條指令")
        return 0
    rows = [c for c in eng.shell if a.host in (None, c["host"])]
    if not rows:
        print("(沒有指令;`foothold cmds import ~/.zsh_history`)")
        return 0
    from .report import mask_cmd
    for c in rows[-a.limit:]:
        text = mask_cmd(eng, c["cmd"], a.reveal)
        print(f"{short_time(c['at'])}  {c['host'] or '-':<15} {text}")
    return 0


def _export_hashes(rows, out_dir: Path) -> int:
    """One file per hash type, one hash per line, for the operator's own offline cracking."""
    import os
    groups: dict[str, list[str]] = {}
    for c in rows:
        if c.kind == "password" or not c.secret or "\n" in c.secret:
            continue
        key = c.kind
        if c.kind == "crypt":  # hashcat takes one mode per file, so split shadow hashes by algorithm
            from .shadow import algo
            key = f"crypt-{algo(c.secret)[0] or 'other'}"
        lines = groups.setdefault(key, [])
        if c.secret not in lines:
            lines.append(c.secret)
    if not groups:
        print("(沒有可匯出的雜湊)")
        return 0
    targets = {kind: out_dir / f"{kind}.txt" for kind in groups}
    exists = [str(p) for p in targets.values() if p.exists()]
    if exists:
        return _err(f"檔案已存在,不覆蓋:{', '.join(exists)}")
    out_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    for kind, p in targets.items():
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(groups[kind]) + "\n")
        note = ""
        if kind.startswith("krb5"):
            from .roast import enc_label
            rc4 = sum(1 for h in groups[kind] if enc_label(h) == "RC4")
            if rc4:
                note = f",其中 {rc4} 筆 RC4(破解較快,建議先跑)"
        if kind.startswith("crypt-"):
            from .shadow import algo
            note = f",{algo(groups[kind][0])[1]}" if algo(groups[kind][0])[1] else ""
        print(f"✓ {p}({len(groups[kind])} 筆 {kind}{note})")
    print("破解方式與模式見你的筆記;破解後把 potfile `foothold import` 回來")
    return 0


def cmd_creds(a) -> int:
    from .report import mask
    from .responder import uncracked
    eng = _resolve(a.engagement)
    rows = list(eng.creds)
    if a.kind:
        rows = [c for c in rows if c.kind == a.kind or (a.kind == "hash" and c.kind.startswith(("hash", "netntlm", "krb5", "ipmi", "crypt")))]
    if a.uncracked:
        pending = {u.lower() for u in uncracked(eng)}
        have_pw = {(c.user.lower(), eng.canonical_domain(c.domain).lower()) for c in eng.creds if c.kind == "password"}
        rows = [c for c in rows if c.kind != "password"
                and (c.user.lower(), eng.canonical_domain(c.domain).lower()) not in have_pw
                and (c.kind == "hash" or c.user.lower() in pending)]
    if not rows:
        print("(沒有符合的憑證)")
        return 0
    if a.export:
        return _export_hashes(rows, Path(a.export).expanduser())
    for c in rows:
        who = f"{c.domain}\\{c.user}" if c.domain else c.user
        secret = c.secret if a.reveal else mask(c.secret)
        if not a.reveal and len(secret) > 20:
            secret = secret[:19] + "…"  # long hashes: the masked form carries no information
        where = ", ".join(c.valid_on) or "—"
        if c.kind == "crypt":
            from .shadow import algo
            name, how = algo(c.secret)
            if name:
                where = f"[{name}・{how}] {where}" if where != "—" else f"[{name}・{how}]"
        if c.kind.startswith("krb5"):
            from .roast import crack_hint
            hint = crack_hint(c.secret)
            if hint:
                where = f"[{hint}] {where}" if where != "—" else f"[{hint}]"
        print(f"#{c.id:<3} {who:<32} {c.kind:<10} {secret:<20} {c.source or '-':<22} {where}")
    if not a.reveal:
        print("(密碼/雜湊已遮蔽;--reveal 顯示明文,注意螢幕與紀錄)")
    return 0


def cmd_users(a) -> int:
    from . import users
    eng = _resolve(a.engagement)
    if a.action == "add":
        bad = [n for n in a.names if not users.valid(n)]
        if bad:
            return _err(f"帳號名稱格式不對:{', '.join(bad)}")
        n = users.merge(eng, a.names, "manual")
        save(eng)
        print(f"✓ 新增 {n} 個帳號;共 {len(eng.users)}")
        return 0
    if a.action == "rm":
        n = users.remove(eng, a.names)
        save(eng)
        print(f"✓ 移除 {n} 個帳號")
        return 0
    rows = users.all_names(eng)
    tags = {u["user"].lower(): u.get("tags", []) for u in eng.users}
    if a.tag:
        rows = [r for r in rows if a.tag in tags.get(r[0].lower(), [])]
    if a.plain:
        for name, _src in rows:
            print(name)
        return 0
    if not rows:
        print("(沒有帳號;import NetExec --users 或 kerbrute 輸出,或 `foothold users add 名稱…`)")
        return 0
    print(f"帳號 {len(rows)}(只有名稱,不含密碼;--plain 一行一個)")
    for name, src in rows:
        t = tags.get(name.lower(), [])
        print(f"  {name:<24} {src:<10} {' '.join(t)}".rstrip())
    return 0


def cmd_question(a) -> int:
    eng = _resolve(a.engagement)
    if a.action == "add":
        added = [q for q in a.labels if q not in eng.questions]
        eng.questions.extend(added)
        save(eng)
        print(f"✓ 新增 {len(added)} 題;共 {len(eng.questions)} 題")
        return 0
    if a.action == "import":
        if len(a.labels) != 1:
            return _err("用法:foothold question import <檔案|->(貼上 HTB Academy 的題目區)")
        from . import ingest
        src = a.labels[0]
        text = sys.stdin.read() if src == "-" else ingest.read_text(Path(src).expanduser())
        found = parse_questions(text)
        start = len(eng.questions)
        added = []
        for i, q in enumerate(found, start + 1):
            short = q if len(q) <= 60 else q[:57].rstrip() + "…"
            label = f"Q{i} {short}"
            if not any(x.split(" ", 1)[-1] == short for x in eng.questions):
                added.append(label)
        eng.questions.extend(added)
        save(eng)
        print(f"✓ 匯入 {len(added)} 題;共 {len(eng.questions)} 題(作答:foothold flag Q<n> <答案>)")
        for q in added:
            print(f"  · {q}")
        targets = sorted(set(re.findall(r"(?im)^\s*Target\(s\):[^\n]*?\b(\d{1,3}(?:\.\d{1,3}){3})\b", text)))
        for ip in targets:
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue
            if not eng.in_scope(ip):
                print(f"ℹ️ 題目區的 Target 是 {ip},不在 scope;確認是你被授權的靶機後:foothold scope add {ip}")
        return 0
    if a.action == "rm":
        a.labels = [_question_label(eng, x) for x in a.labels]
        eng.questions = [q for q in eng.questions if q not in a.labels]
        save(eng)
        print(f"✓ 剩 {len(eng.questions)} 題")
        return 0
    if not eng.questions:
        print("(沒有登錄題目;`foothold question add q1 q2 …`)")
        return 0
    from .report import mask
    answered = sum(1 for q in eng.questions if eng.flags.get(q))
    print(f"題目 {answered}/{len(eng.questions)}")
    for q in eng.questions:
        v = eng.flags.get(q)
        print(f"  {'✓' if v else '·'} {q}" + (f"  {mask(v)}" if v else ""))
    return 0


def cmd_report(a) -> int:
    eng = _resolve(a.engagement)
    fmt = a.format or ("html" if a.out and a.out.lower().endswith((".html", ".htm")) else "md")
    if fmt == "html":
        from . import html_report
        text = html_report.render(eng, reveal=a.reveal, omit_free_text=a.no_free_text)
    else:
        text = report.render(eng, reveal=a.reveal, omit_free_text=a.no_free_text)
    if a.out:
        from .store import write_output
        write_output(Path(a.out), text, private=a.reveal)
        print(f"✓ 報告寫入 {a.out}" + ("(含明文,權限 0600)" if a.reveal else ""))
    else:
        print(text)
    return 0


def cmd_check(a) -> int:
    """Scope gate: is a target authorised? Exit 0 = yes, 3 = no."""
    eng = _resolve(a.engagement)
    ok = eng.in_scope(a.target)
    print(f"{a.target}: {'IN SCOPE ✓' if ok else 'OUT OF SCOPE ✗'}")
    return 0 if ok else 3


def build_parser() -> argparse.ArgumentParser:
    from . import __version__
    p = argparse.ArgumentParser(prog=PROG, description="滲透測試進度戰情板(本機、無網路、不執行指令)")
    p.add_argument("-V", "--version", action="version", version=f"{PROG} {__version__}")
    p.add_argument("-e", "--engagement", help="指定 engagement(預設用目前選定的)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("new", help="建立 engagement"); sp.add_argument("name")
    sp.add_argument("--scope", nargs="*"); sp.add_argument("--platform"); sp.add_argument("--domain")
    sp.add_argument("--attacker-ip", dest="attacker_ip"); sp.set_defaults(func=cmd_new)

    sp = sub.add_parser("use", help="切換目前 engagement"); sp.add_argument("name"); sp.set_defaults(func=cmd_use)
    sp = sub.add_parser("list", help="列出 engagements"); sp.add_argument("--plain", action="store_true", help="只印名稱(給補全用)")
    sp.set_defaults(func=cmd_list)

    sp = sub.add_parser("scope", help="管理 scope")
    sp.add_argument("action", choices=["add", "rm"]); sp.add_argument("value", nargs="+"); sp.set_defaults(func=cmd_scope)

    sp = sub.add_parser("set", help="設定 domain/attacker_ip/platform")
    sp.add_argument("field"); sp.add_argument("value"); sp.set_defaults(func=cmd_set)

    sp = sub.add_parser("import", help="匯入工具輸出(自動辨識;可一次多檔)")
    sp.add_argument("files", nargs="+", metavar="file", help="檔案;- 代表 stdin"); sp.add_argument("--url", help="gobuster 需要掃描的 base URL;smbclient -L 需要 smb://<IP>、snmpwalk 需要 snmp://<IP>、ssh-audit 需要 ssh://<IP>")
    sp.add_argument("--dry-run", action="store_true", help="只顯示會匯入什麼,不存檔")
    sp.add_argument("--name", help="從 stdin(-)匯入時的名稱;名稱帶 IP 可當 smbclient/snmpwalk/ssh-audit 的目標")
    sp.set_defaults(func=cmd_import)

    sp = sub.add_parser("watch", help="監看資料夾,新檔自動匯入(只讀檔,不執行工具)")
    sp.add_argument("dir"); sp.add_argument("--interval", type=float, default=5.0)
    sp.add_argument("--once", action="store_true", help="掃一次就結束"); sp.set_defaults(func=cmd_watch)

    sp = sub.add_parser("import-web", help="匯入 feroxbuster / gobuster dir / ffuf JSON 結果")
    sp.add_argument("file"); sp.add_argument("--url", help="gobuster 需要:掃描的 base URL"); sp.set_defaults(func=cmd_import_web)

    sp = sub.add_parser("import-nxc", help="匯入 NetExec/CrackMapExec 輸出(成功登入→憑證與可用標記)")
    sp.add_argument("file"); sp.set_defaults(func=cmd_import_nxc)

    sp = sub.add_parser("cred", help="記錄憑證")
    sp.add_argument("user"); sp.add_argument("secret", nargs="?", default="")
    sp.add_argument("--kind", default="password", choices=["password", "hash", "ticket", "key", "token"])
    sp.add_argument("--domain"); sp.add_argument("--source"); sp.set_defaults(func=cmd_cred)

    sp = sub.add_parser("creds", help="列出憑證(預設遮蔽;--kind、--uncracked 篩選)")
    sp.add_argument("--reveal", action="store_true"); sp.add_argument("--kind", choices=["password", "hash", "ticket", "key", "token", "netntlmv2", "netntlmv1", "krb5tgs", "krb5asrep", "ipmi", "crypt"])
    sp.add_argument("--uncracked", action="store_true", help="只列還沒有對應明文密碼的雜湊")
    sp.add_argument("--export", metavar="DIR", help="把符合的雜湊依類型寫成 DIR/<類型>.txt(0600,不覆蓋)")
    sp.set_defaults(func=cmd_creds)

    sp = sub.add_parser("finding", help="記錄 finding")
    sp.add_argument("title"); sp.add_argument("--host"); sp.add_argument("--detail"); sp.add_argument("--evidence")
    sp.add_argument("--severity", default="info", choices=["info", "low", "medium", "high", "critical"])
    sp.set_defaults(func=cmd_finding)

    sp = sub.add_parser("flag", help="記錄 flag"); sp.add_argument("label"); sp.add_argument("value"); sp.set_defaults(func=cmd_flag)
    sp = sub.add_parser("note", help="加一條時間線筆記(--host 綁定主機)")
    sp.add_argument("text", nargs="+"); sp.add_argument("--host"); sp.set_defaults(func=cmd_note)

    sp = sub.add_parser("show", help="單機詳情:服務、腳本輸出、路徑、憑證、finding、進度、筆記")
    sp.add_argument("host"); sp.add_argument("--scripts", action="store_true", help="完整顯示 NSE 輸出")
    sp.set_defaults(func=cmd_show)

    sp = sub.add_parser("done", help="標記某主機某服務的檢查項完成")
    sp.add_argument("host"); sp.add_argument("service"); sp.add_argument("topic"); sp.set_defaults(func=cmd_done)

    sp = sub.add_parser("next", help="下一步建議")
    sp.add_argument("--host"); sp.add_argument("--limit", type=int, default=12)
    sp.add_argument("--all", action="store_true", help="連同尚未解鎖(缺憑證/網域)的也列")
    sp.add_argument("--flat", action="store_true", help="不分組,依分數逐條列")
    sp.add_argument("--quiet", "-q", action="store_true", help="不顯示「輸出可 import」提示"); sp.set_defaults(func=cmd_next)

    sub.add_parser("status", help="摘要").set_defaults(func=cmd_status)
    sp = sub.add_parser("brief", help="給 Claude 讀的精簡現況(Markdown,秘密遮蔽)")
    sp.add_argument("--steps", type=int, default=8, help="列出幾條下一步")
    sp.add_argument("--json", action="store_true", help="輸出結構化 JSON(秘密仍遮蔽)"); sp.set_defaults(func=cmd_brief)
    sp = sub.add_parser("board", help="一頁總覽:主機 × 服務進度 + 憑證可用矩陣")
    sp.add_argument("--live", action="store_true", help="定時重繪(放 tmux 側欄)")
    sp.add_argument("--interval", type=float, default=3.0)
    sp.add_argument("--frames", type=int, default=0, help=argparse.SUPPRESS)
    sp.set_defaults(func=cmd_board)

    sp = sub.add_parser("search", help="跨主機/服務/路徑/憑證使用者/finding/時間線搜尋")
    sp.add_argument("text"); sp.add_argument("--secrets", action="store_true", help="也搜尋並顯示密碼/flag 內容")
    sp.set_defaults(func=cmd_search)

    sp = sub.add_parser("cred-valid", help="記錄某組憑證在 host:service 上驗證可用")
    sp.add_argument("id", type=int); sp.add_argument("host"); sp.add_argument("service")
    g = sp.add_mutually_exclusive_group()
    g.add_argument("--remove", action="store_true", help="移除此主機服務的紀錄")
    g.add_argument("--failed", action="store_true", help="試過但無效(不再出現在重用建議)")
    sp.set_defaults(func=cmd_cred_valid)

    sp = sub.add_parser("report", help="產生 Markdown 報告")
    sp.add_argument("--out"); sp.add_argument("--reveal", action="store_true", help="顯示明文密碼/雜湊")
    sp.add_argument("--format", choices=["md", "html"], help="預設 md;--out 結尾是 .html 時自動用 html")
    sp.add_argument("--no-free-text", action="store_true", help="對外分享用:不含你打的筆記、finding 說明/證據與指令(已登錄的密碼/flag 本來就會遮蔽,這個選項處理沒登錄過的)"); sp.set_defaults(func=cmd_report)

    sp = sub.add_parser("notes", help="檢查建議指向的 Pentest-Note 筆記是否都存在(exit 0/4)")
    sp.add_argument("--root"); sp.add_argument("-v", "--verbose", action="store_true"); sp.set_defaults(func=cmd_notes)

    sp = sub.add_parser("pivot", help="網段與樞紐:list / add <host> <CIDR> [--via] / rm <host> <CIDR>")
    sp.add_argument("action", nargs="?", default="list", choices=["list", "add", "rm"])
    sp.add_argument("host", nargs="?"); sp.add_argument("network", nargs="?"); sp.add_argument("--via")
    sp.set_defaults(func=cmd_pivot)

    sp = sub.add_parser("observe", help="從已存的掃描輸出找可報告的設定問題與情報(只提議,接受才寫入)")
    g = sp.add_mutually_exclusive_group()
    g.add_argument("--accept", metavar="N|key|all"); g.add_argument("--dismiss", metavar="N|key|all")
    sp.set_defaults(func=cmd_observe)

    sp = sub.add_parser("export", help="匯出成 Obsidian 資料夾(README、hosts/、creds、timeline)")
    sp.add_argument("out", help="輸出目錄,例如 ../Pentest-Note/Engagements")
    sp.add_argument("--reveal", action="store_true")
    sp.add_argument("--no-free-text", action="store_true", help="對外分享用:不含你打的筆記、finding 說明/證據與指令(已登錄的密碼/flag 本來就會遮蔽,這個選項處理沒登錄過的)"); sp.set_defaults(func=cmd_export)

    sp = sub.add_parser("vault", help="填 cpts-prep-vault 的 Exam:Targets、Findings 筆記(給 Bases 表格用)與 Exam/Foothold/ 的憑證、flag、網段圖")
    sp.add_argument("vault", help="cpts-prep-vault 的根目錄(裡面要有 Exam/)")
    sp.add_argument("--reveal", action="store_true", help="寫入密碼與 flag 原值")
    sp.set_defaults(func=cmd_vault)

    sp = sub.add_parser("writeup", help="依 HTB-Academy writeup 版型產生骨架(答案表、偵察、步驟、攻擊鏈、防禦)")
    sp.add_argument("--out"); sp.add_argument("--reveal", action="store_true"); sp.add_argument("--force", action="store_true")
    sp.set_defaults(func=cmd_writeup)

    sp = sub.add_parser("undo", help="還原上一次存檔前的狀態(自動保留最近 20 版)")
    sp.add_argument("--list", action="store_true", help="列出歷史版本"); sp.set_defaults(func=cmd_undo)

    sp = sub.add_parser("timer", help="考試模式計時:start --hours N / stop / (無參數)顯示剩餘")
    sp.add_argument("action", nargs="?", default="show", choices=["show", "start", "stop"])
    sp.add_argument("--hours", type=float, default=24.0); sp.set_defaults(func=cmd_timer)

    sp = sub.add_parser("completion", help="輸出 shell 補全腳本:eval \"$(foothold completion zsh)\"")
    sp.add_argument("shell", choices=["bash", "zsh"]); sp.set_defaults(func=cmd_completion)

    sp = sub.add_parser("hosts", help="印出 /etc/hosts 行(只印,不寫檔):foothold hosts | sudo tee -a /etc/hosts")
    sp.add_argument("--with-domain", dest="with_domain", action="store_true", help="同時加上網域名本身")
    sp.set_defaults(func=cmd_hosts)

    sp = sub.add_parser("targets", help="印出 scope 內主機 IP(給 nmap -iL 等)")
    sp.add_argument("--port", type=int, help="只列開了此 port 的主機")
    sp.add_argument("--scope", action="store_true", help="改印 scope 條目"); sp.set_defaults(func=cmd_targets)

    sp = sub.add_parser("rename", help="改名 engagement"); sp.add_argument("old"); sp.add_argument("new"); sp.set_defaults(func=cmd_rename)

    sp = sub.add_parser("archive", help="封存(打包成 tar.gz 後從清單移除;--restore 還原)")
    sp.add_argument("name", nargs="?"); sp.add_argument("--list", action="store_true")
    sp.add_argument("--restore", metavar="ARCHIVE"); sp.set_defaults(func=cmd_archive)

    sub.add_parser("doctor", help="健檢:JSON、scope、快照、Pentest-Note、.gitignore").set_defaults(func=cmd_doctor)

    sp = sub.add_parser("demo", help="建立虛構的示範 engagement,用來試所有功能")
    sp.add_argument("--force", action="store_true"); sp.set_defaults(func=cmd_demo)

    sp = sub.add_parser("rm", help="刪除一筆:cred <id> / finding <id> / flag <label> / host <ip> / undone <done-key>(可 undo)")
    sp.add_argument("kind", choices=["cred", "finding", "flag", "host", "undone"]); sp.add_argument("key")
    sp.set_defaults(func=cmd_rm)

    sp = sub.add_parser("edit-finding", help="修改 finding 欄位")
    sp.add_argument("id", type=int)
    for f in ("title", "host", "detail", "evidence"):
        sp.add_argument(f"--{f}")
    sp.add_argument("--severity", choices=["info", "low", "medium", "high", "critical"])
    sp.set_defaults(func=cmd_edit_finding)

    sp = sub.add_parser("stats", help="跨所有 engagement 的學習統計(到第一組憑證/flag/管理員的耗時、常見服務與 finding)")
    sp.add_argument("--platform", help="只看某平台,例如 HTB"); sp.set_defaults(func=cmd_stats)

    sp = sub.add_parser("serve", help="本機唯讀網頁看板(只綁 127.0.0.1,自動刷新,密碼遮蔽)")
    sp.add_argument("--host", default="127.0.0.1"); sp.add_argument("--port", type=int, default=8765)
    sp.add_argument("--refresh", type=int, default=5, help="秒;0 = 不自動刷新")
    sp.add_argument("--demo", action="store_true", help="以內建虛構案件啟動唯讀預覽看板(不寫入磁碟)")
    sp.set_defaults(func=cmd_serve)

    sp = sub.add_parser("local", help="本機提權線索:讀你存下的 id / sudo -l / getcap / SUID 清單 / whoami /priv,/groups 輸出,對應到筆記")
    sp.add_argument("host"); sp.add_argument("file", nargs="?", help="檔案,或 - 讀 stdin")
    sp.set_defaults(func=cmd_local)

    sp = sub.add_parser("cmds", help="shell 歷史:import <檔> 只收與 scope 有關且有時間戳的指令,writeup 會依步驟填入;clear 清空")
    sp.add_argument("action", nargs="?", default="list", choices=["list", "import", "clear"])
    sp.add_argument("file", nargs="?"); sp.add_argument("--host"); sp.add_argument("--limit", type=int, default=40)
    sp.add_argument("--reveal", action="store_true", help="不遮蔽已知密碼")
    sp.set_defaults(func=cmd_cmds)

    sp = sub.add_parser("users", help="收集到的帳號名稱:add <名稱…> / rm <名稱…> / (無參數)列出;--plain 一行一個")
    sp.add_argument("action", nargs="?", default="list", choices=["list", "add", "rm"])
    sp.add_argument("names", nargs="*"); sp.add_argument("--plain", action="store_true")
    sp.add_argument("--tag", choices=["asrep", "spn", "disabled", "admincount", "desc-pw"], help="只列有此標記的帳號(BloodHound、LDAP、impacket 等;desc-pw = 描述疑似含密碼)")
    sp.set_defaults(func=cmd_users)

    sp = sub.add_parser("question", help="HTB Academy 題目:add <label…> / rm <label…> / import <檔|-> / (無參數)進度;答案用 flag <label 或 Qn> <答案>")
    sp.add_argument("action", nargs="?", default="list", choices=["list", "add", "rm", "import"])
    sp.add_argument("labels", nargs="*"); sp.set_defaults(func=cmd_question)

    sp = sub.add_parser("check", help="scope 閘門:目標在授權範圍內嗎(exit 0/3)"); sp.add_argument("target"); sp.set_defaults(func=cmd_check)
    return p


QUICKSTART = """Foothold:滲透測試/靶場進度戰情板(本機、無網路、不執行指令)

開始:
  foothold new <名稱> --scope 10.129.0.0/16   建立 engagement
  foothold import scan.xml …                    匯入工具輸出(自動辨識)
  foothold next                                 下一步(指向你的 Pentest-Note)
  foothold demo                                 先看虛構示範

全部指令:foothold -h"""


def _bare() -> int:
    from .store import get_current
    cur = get_current()
    if not cur:
        print(QUICKSTART)
        return 0
    print(f"目前 engagement:{cur}")
    print("  foothold board    一頁總覽\n  foothold next     下一步\n  foothold brief    給 Claude 讀的現況\n  foothold -h       全部指令")
    return 0


def main(argv: list[str] | None = None) -> int:
    if (sys.argv[1:] if argv is None else argv) == []:
        return _bare()
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except SystemExit as e:
        return int(e.code or 0)
    except BrokenPipeError:
        # output piped into `head` etc.: stop quietly, like other Unix tools
        import os
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        return 0
    except FileNotFoundError as e:
        return _err(str(e))
    except (store.ConflictError, store.NewerSchemaError) as e:
        return _err(str(e))
    except (json.JSONDecodeError, TypeError, KeyError) as e:
        return _err(f"engagement 檔讀不進來({type(e).__name__}: {e});`foothold undo` 可還原上一版,或跑 `foothold doctor`")


if __name__ == "__main__":
    raise SystemExit(main())
