"""Engagement lifecycle (rename / archive / unarchive) and a health check."""

from __future__ import annotations

import json
import os
import shutil
import tarfile
from datetime import datetime
from pathlib import Path

from . import store
from .store import Engagement, get_current, home, list_names, load, path_for, save, set_current, slugify


def rename(old: str, new: str, root: Path | None = None) -> Engagement:
    """All or nothing: folder, the name inside the JSON and the current
    pointer change together, or none of them do."""
    root = root or home()
    if slugify(new) in list_names(root):
        raise ValueError(f"{new!r} 已存在")
    # lock both names in a fixed order (no deadlock with another rename)
    first, second = sorted((slugify(old), slugify(new)))
    with store.lock(first, root), store.lock(second, root):
        eng = load(old, root)
        store.check_writable(eng)  # refuse before anything moves
        src = path_for(old, root).parent
        dst = path_for(new, root).parent
        if dst.exists():
            raise ValueError(f"{new!r} 已存在")
        src.rename(dst)
        try:
            eng.name = new
            eng.log(f"engagement 改名:{old} → {new}", kind="milestone")
            save(eng, root)
            cur = store.current_file(root)
            if cur.exists() and cur.read_text(encoding="utf-8").strip() == slugify(old):
                set_current(new, root)
        except BaseException:
            # put everything back; the JSON on disk was not changed if save failed
            if dst.exists() and not src.exists():
                dst.rename(src)
            raise
    return eng


def archive_dir(root: Path | None = None) -> Path:
    return (root or home()) / ".archive"


def archive(name: str, root: Path | None = None) -> Path:
    """Pack the engagement folder into .archive/<slug>-<stamp>.tar.gz, then remove the folder.
    The tarball is verified before anything is deleted."""
    root = root or home()
    with store.lock(name, root):  # no save/undo can land between packing and deleting
        return _archive_locked(name, root)


def _archive_locked(name: str, root: Path) -> Path:
    load(name, root)  # must be a valid engagement
    folder = path_for(name, root).parent
    ad = archive_dir(root)
    store._private_dir(ad)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    out = ad / f"{folder.name}-{stamp}.tar.gz"
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, store.PRIVATE_FILE)
    with os.fdopen(fd, "wb") as fh, tarfile.open(fileobj=fh, mode="w:gz") as tf:
        tf.add(folder, arcname=folder.name)
    with tarfile.open(out, "r:gz") as tf:  # verify before deleting
        names = tf.getnames()
    if f"{folder.name}/engagement.json" not in names:
        out.unlink()
        raise RuntimeError("封存驗證失敗,未刪除原資料")
    shutil.rmtree(folder)
    cur = store.current_file(root)
    if cur.exists() and cur.read_text(encoding="utf-8").strip() == folder.name:
        cur.unlink()
    return out


def list_archives(root: Path | None = None) -> list[Path]:
    ad = archive_dir(root)
    return sorted(ad.glob("*.tar.gz")) if ad.exists() else []


def unarchive(tar_path: Path, root: Path | None = None) -> str:
    root = root or home()
    with tarfile.open(tar_path, "r:gz") as tf:
        members = tf.getmembers()
        tops = {m.name.split("/", 1)[0] for m in members}
        if len(tops) != 1:
            raise ValueError("封存檔格式不對")
        top = tops.pop()
        slug = slugify(top)
        # extract only what was validated: the folder name must already be a
        # slug and the archive must hold an engagement
        if top != slug or f"{top}/engagement.json" not in {m.name for m in members}:
            raise ValueError("封存檔格式不對")
        for m in members:  # refuse anything that could escape the root
            if not (m.isfile() or m.isdir()) or m.name.startswith("/") or ".." in Path(m.name).parts:
                raise ValueError(f"封存檔含不安全項目:{m.name}")
        if (root / slug).exists():
            raise ValueError(f"{slug} 已存在,先改名或封存目前那份")
        if hasattr(tarfile, "data_filter"):  # 3.10.12+ / 3.11.4+
            tf.extractall(root, members=members, filter="data")
        else:  # members were validated above (regular files/dirs, no absolute or .. paths)
            tf.extractall(root, members=members)
    return slug


def doctor(root: Path | None = None, notes_root: Path | None = None) -> list[tuple[str, str]]:
    """[(level, message)] with level in ok | warn | error."""
    root = root or home()
    out: list[tuple[str, str]] = [("ok", f"資料目錄:{root.resolve()}")]
    names = list_names(root)
    if not names:
        out.append(("warn", "還沒有任何 engagement"))
    cur = get_current(root)
    if cur and cur not in names:
        out.append(("warn", f"目前選定的 {cur!r} 不存在(可能已封存或改名);用 `foothold use`"))
    for n in names:
        p = path_for(n, root)
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
            eng = load(n, root)
        except Exception as e:  # noqa: BLE001 - report any corruption
            out.append(("error", f"{n}:JSON 讀不進來({e});可試 `foothold -e {n} undo`"))
            continue
        if raw.get("schema") != store.SCHEMA_VERSION:
            out.append(("warn", f"{n}:schema {raw.get('schema')} 與程式 {store.SCHEMA_VERSION} 不同"))
        if not eng.scope:
            out.append(("warn", f"{n}:scope 是空的,所有目標都會被拒絕"))
        for entry in eng.scope:
            try:
                import ipaddress
                net = ipaddress.ip_network(entry, strict=False)
                if net.num_addresses > 65536:
                    out.append(("warn", f"{n}:scope {entry} 很大({net.num_addresses} 個位址),確認授權真的這麼寬"))
            except ValueError:
                pass
        outside = [h.ip for h in eng.hosts if not eng.in_scope(h.ip)]
        if outside:
            out.append(("warn", f"{n}:有主機已不在 scope 內:{', '.join(outside)}"))
        mode = p.stat().st_mode & 0o777
        if mode & 0o077:
            out.append(("warn", f"{n}:engagement.json 權限 {oct(mode)} 讓其他使用者可讀;下次存檔會自動改成 0600"))
        snaps = store.history(n, root)
        out.append(("ok", f"{n}:{len(eng.hosts)} 主機、{len(eng.creds)} 憑證、{len(snaps)} 個快照"))
    if notes_root is None:
        out.append(("warn", "找不到 Pentest-Note;設 FOOTHOLD_NOTES 讓 `notes` 與連結檢查可用"))
    else:
        from .links import all_note_refs
        missing = [r for _, r in all_note_refs() if not (notes_root / r).is_file()]
        if missing:
            out.append(("warn", f"Pentest-Note 缺 {len(missing)} 篇建議會指到的筆記(`foothold notes` 看清單)"))
        else:
            out.append(("ok", f"Pentest-Note:{notes_root}(連結全數存在)"))
    if (Path(".git").exists() and Path("engagements").is_dir()):
        gi = Path(".gitignore")
        if not gi.exists() or "engagements" not in gi.read_text(encoding="utf-8"):
            out.append(("error", "目前目錄是 git repo 且有 ./engagements,但 .gitignore 沒排除它——憑證可能被 commit"))
    return out
