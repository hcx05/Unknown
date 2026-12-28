"""Engagement state: one JSON file per engagement, plain and diffable."""

from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import os
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = 1


def ip_sort_key(ip: str):
    """Sort key for IP strings that works when IPv4 and IPv6 are mixed.

    ipaddress refuses to compare an IPv4Address with an IPv6Address, so
    sorting a mixed list by ip_address() alone raises TypeError. Ordering by
    (version, address) puts IPv4 first and keeps numeric order within each.
    """
    addr = ipaddress.ip_address(ip)
    return (addr.version, addr)


class ConflictError(RuntimeError):
    """The engagement file changed on disk after this copy was loaded."""


class NewerSchemaError(RuntimeError):
    """The file was written by a newer Foothold; writing it back could drop data."""


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def short_time(iso: str) -> str:
    """'2026-11-28T02:10:33+08:00' -> '2026-11-28 02:10' (display only)."""
    return iso[:16].replace("T", " ") if len(iso) >= 16 else iso


def home() -> Path:
    """Root folder holding all engagements.

    Order: $FOOTHOLD_HOME, then ./engagements if it already exists (repo-local
    use), else $XDG_DATA_HOME/foothold (default ~/.local/share/foothold).
    """
    env = os.environ.get("FOOTHOLD_HOME")
    if env:
        return Path(env).expanduser()
    local = Path("engagements")
    if (local / ".current").exists() or any(local.glob("*/engagement.json")):
        return local
    xdg = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(xdg).expanduser() / "foothold"


_SLUG_RE = re.compile(r"[^a-z0-9._-]+")


def slugify(name: str) -> str:
    slug = _SLUG_RE.sub("-", name.strip().lower()).strip("-.")
    if not slug:
        raise ValueError(f"invalid engagement name: {name!r}")
    return slug


@dataclass
class Service:
    port: int
    proto: str = "tcp"
    name: str = ""
    product: str = ""
    version: str = ""
    extra: str = ""
    scripts: dict = field(default_factory=dict)
    paths: list = field(default_factory=list)  # web content discovery: {path,status,size,vhost}

    @property
    def key(self) -> str:
        return f"{self.port}/{self.proto}"

    def label(self) -> str:
        parts = [self.name or "?", self.product, self.version, self.extra]
        return " ".join(p for p in parts if p)


@dataclass
class Host:
    ip: str
    hostnames: list = field(default_factory=list)
    os: str = ""
    services: list = field(default_factory=list)  # list[Service]
    tags: list = field(default_factory=list)
    local: list = field(default_factory=list)  # [{"key","text","note"}] privesc clues from captured enum output

    def service(self, port: int, proto: str = "tcp") -> Service | None:
        for s in self.services:
            if s.port == port and s.proto == proto:
                return s
        return None


@dataclass
class Credential:
    user: str
    secret: str = ""
    kind: str = "password"  # password | hash | ticket | key | token
    domain: str = ""
    source: str = ""
    valid_on: list = field(default_factory=list)  # e.g. ["10.0.0.5:smb"]
    invalid_on: list = field(default_factory=list)  # tried and failed, same format
    added: str = field(default_factory=now_iso)
    id: int = 0


@dataclass
class Finding:
    title: str
    host: str = ""
    severity: str = "info"  # info | low | medium | high | critical
    detail: str = ""
    evidence: str = ""
    added: str = field(default_factory=now_iso)
    id: int = 0


@dataclass
class Event:
    text: str
    kind: str = "note"  # note | cmd | flag | milestone | finding
    at: str = field(default_factory=now_iso)
    host: str = ""      # optional: the host this entry is about


@dataclass
class Engagement:
    name: str
    scope: list = field(default_factory=list)  # CIDRs / IPs / hostnames
    platform: str = ""  # e.g. HTB, HTB Academy, THM, OSCP lab
    attacker_ip: str = ""
    domain: str = ""
    hosts: list = field(default_factory=list)  # list[Host]
    creds: list = field(default_factory=list)  # list[Credential]
    findings: list = field(default_factory=list)  # list[Finding]
    flags: dict = field(default_factory=dict)  # label -> value
    timeline: list = field(default_factory=list)  # list[Event]
    done: dict = field(default_factory=dict)  # "ip|port/proto|check_id" -> iso time
    dismissed: dict = field(default_factory=dict)  # observation key -> iso time
    pivots: list = field(default_factory=list)  # [{host, network, via, added}]
    ingested: dict = field(default_factory=dict)  # watched file path -> sha256
    timer: dict = field(default_factory=dict)  # {"started", "deadline"} ISO times
    questions: list = field(default_factory=list)  # ordered question labels; answers live in flags
    users: list = field(default_factory=list)      # [{"user", "source"}] account names, no secrets
    policy: dict = field(default_factory=dict)     # domain password policy facts (lockout threshold, min length…)
    shell: list = field(default_factory=list)      # [{"at", "cmd", "host"}] in-scope commands from shell history
    created: str = field(default_factory=now_iso)
    schema: int = SCHEMA_VERSION

    # ---------- hosts ----------
    def host(self, ip: str, create: bool = False) -> Host | None:
        for h in self.hosts:
            if h.ip == ip:
                return h
        if create:
            h = Host(ip=ip)
            self.hosts.append(h)
            return h
        return None

    def primary_ip(self) -> str:
        if self.hosts:
            return self.hosts[0].ip
        for s in self.scope:
            try:
                net = ipaddress.ip_network(s, strict=False)
            except ValueError:
                continue
            if net.num_addresses == 1:
                return str(net.network_address)
        return ""

    # ---------- scope ----------
    def in_scope(self, target: str) -> bool:
        """True when target (IP or hostname) is covered by scope.

        An empty scope means "nothing is authorised yet" and returns False.
        """
        if not self.scope:
            return False
        try:
            addr = ipaddress.ip_address(target)
        except ValueError:
            addr = None
        for entry in self.scope:
            if addr is not None:
                try:
                    if addr in ipaddress.ip_network(entry, strict=False):
                        return True
                except ValueError:
                    pass
            elif entry.lower() == target.lower() or (
                entry.startswith("*.") and target.lower().endswith(entry[1:].lower())
            ):
                return True
        # hostnames that resolve (per our own notes) to in-scope hosts
        if addr is None:
            for h in self.hosts:
                if target.lower() in (n.lower() for n in h.hostnames):
                    return self.in_scope(h.ip)
        return False

    # ---------- creds / findings ----------
    def canonical_domain(self, domain: str) -> str:
        """Map a NetBIOS domain (INLANEFREIGHT) to the engagement's DNS domain
        (inlanefreight.local) when they obviously name the same domain."""
        d = (domain or "").strip()
        if not d or d == ".":
            return d
        if self.domain:
            full = self.domain.lower()
            if d.lower() == full or d.lower() == full.split(".")[0]:
                return self.domain
        return d

    def add_cred(self, cred: Credential) -> Credential:
        cred.domain = self.canonical_domain(cred.domain)
        for c in self.creds:
            if (c.user.lower(), c.secret, self.canonical_domain(c.domain).lower(), c.kind) == (
                cred.user.lower(),
                cred.secret,
                cred.domain.lower(),
                cred.kind,
            ):
                for v in cred.valid_on:
                    if v not in c.valid_on:
                        c.valid_on.append(v)
                return c
        cred.id = max((c.id for c in self.creds), default=0) + 1
        self.creds.append(cred)
        return cred

    def add_finding(self, f: Finding) -> Finding:
        f.id = max((x.id for x in self.findings), default=0) + 1
        self.findings.append(f)
        return f

    def answers(self) -> list[tuple[str, str | None]]:
        """Registered questions in order (None = unanswered), then extra flags."""
        rows = [(q, self.flags.get(q) or None) for q in self.questions]
        return rows + [(k, v) for k, v in self.flags.items() if k not in self.questions]

    def log(self, text: str, kind: str = "note", host: str = "") -> Event:
        ev = Event(text=text, kind=kind, host=host)
        self.timeline.append(ev)
        return ev


# ---------------- persistence ----------------


def _from_dict(d: dict) -> Engagement:
    d = dict(d)
    extra = {k: v for k, v in d.items() if k not in Engagement.__dataclass_fields__}
    unknown: set[str] = set()

    def build(cls, obj: dict):
        # keep only fields this version knows; remember the rest so the file
        # is not written back (that would drop them)
        unknown.update(f"{cls.__name__}.{k}" for k in obj if k not in cls.__dataclass_fields__)
        return cls(**{k: v for k, v in obj.items() if k in cls.__dataclass_fields__})

    hosts = []
    for h in d.pop("hosts", []):
        h = dict(h)
        h["services"] = [build(Service, s) for s in h.get("services", [])]
        hosts.append(build(Host, h))
    eng = Engagement(**{k: v for k, v in d.items() if k in Engagement.__dataclass_fields__ and k not in ("creds", "findings", "timeline")})
    eng.hosts = hosts
    eng.creds = [build(Credential, c) for c in d.get("creds", [])]
    eng.findings = [build(Finding, f) for f in d.get("findings", [])]
    eng.timeline = [build(Event, e) for e in d.get("timeline", [])]
    if unknown:
        eng._readonly = "含這版不認得的欄位(" + "、".join(sorted(unknown)[:5]) + ")"
    # top-level fields this version does not know are kept and written back
    eng._extra = extra
    return eng


def path_for(name: str, root: Path | None = None) -> Path:
    return (root or home()) / slugify(name) / "engagement.json"


HISTORY_KEEP = 20

PRIVATE_FILE = 0o600
PRIVATE_DIR = 0o700


def _private_dir(d: Path, existing_too: bool = True) -> None:
    """mkdir -p with owner-only permissions (engagement data holds credentials).
    With existing_too=False a folder that already exists keeps its permissions
    (the data root may be a shared folder the user pointed FOOTHOLD_HOME at)."""
    existed = d.is_dir()
    d.mkdir(parents=True, exist_ok=True)
    if existed and not existing_too:
        return
    try:
        d.chmod(PRIVATE_DIR)
    except OSError:
        pass  # e.g. filesystems without POSIX permissions


def write_output(path: Path, text: str, private: bool) -> None:
    """Write a user-requested output file; owner-only when it holds plaintext secrets."""
    if private:
        _private_write(path, text.encode("utf-8"))
    else:
        path.write_text(text, encoding="utf-8")


def _private_write(path: Path, data: bytes) -> None:
    """Atomic write of an owner-only file."""
    # unique per writer: two processes never share (and clobber) one temp file
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{os.urandom(4).hex()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, PRIVATE_FILE)
    try:
        view = memoryview(data)
        while view:  # os.write may write less than asked
            n = os.write(fd, view)
            if n <= 0:
                raise OSError("short write")
            view = view[n:]
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
    os.close(fd)
    try:
        tmp.chmod(PRIVATE_FILE)  # O_CREAT mode is ignored when tmp already existed
    except OSError:
        pass
    tmp.replace(path)


def history_dir(name: str, root: Path | None = None) -> Path:
    return path_for(name, root).parent / ".history"


def _backup(p: Path) -> None:
    """Copy the current file into .history/ before it is replaced; keep the last N."""
    if not p.exists():
        return
    hd = p.parent / ".history"
    _private_dir(hd)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    _private_write(hd / f"{stamp}.json", p.read_bytes())
    snaps = sorted(hd.glob("*.json"))
    for old in snaps[:-HISTORY_KEEP]:
        old.unlink()


def history(name: str, root: Path | None = None) -> list[Path]:
    hd = history_dir(name, root)
    return sorted(hd.glob("*.json")) if hd.exists() else []


def undo(name: str, root: Path | None = None) -> Path:
    """Restore the newest snapshot (it is consumed, so repeated undo walks back)."""
    snaps = history(name, root)
    if not snaps:
        raise FileNotFoundError("沒有可還原的歷史版本")
    with lock(name, root):  # same lock as save: no write can interleave
        snaps = history(name, root)
        if not snaps:
            raise FileNotFoundError("沒有可還原的歷史版本")
        latest = snaps[-1]
        target = path_for(name, root)
        json.loads(latest.read_text(encoding="utf-8"))  # refuse to restore a corrupt snapshot
        _private_write(target, latest.read_bytes())
        latest.unlink()
    return latest


def _digest(data: bytes | None) -> str | None:
    return hashlib.sha256(data).hexdigest() if data is not None else None


_HELD: dict[str, int] = {}  # lock path -> depth, so one process can nest locks


def _lock_path(name: str, root: Path | None = None) -> Path:
    """Locks live under the data root, not in the engagement folder, so they
    still mean the same engagement while a rename or archive moves that folder."""
    d = (root or home()) / ".locks"
    _private_dir(d)
    return d / f"{slugify(name)}.lock"


@contextlib.contextmanager
def lock(name: str, root: Path | None = None):
    """Cross-process exclusive lock for one engagement, shared by save, undo,
    rename and archive. Reentrant within a process."""
    path = _lock_path(name, root)
    key = str(path)
    if _HELD.get(key):
        _HELD[key] += 1
        try:
            yield
        finally:
            _HELD[key] -= 1
        return
    fd = os.open(path, os.O_RDWR | os.O_CREAT, PRIVATE_FILE)
    try:
        try:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX)
        except ImportError:  # Windows: lock the first byte of the lock file
            import msvcrt
            while True:
                try:
                    msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
                    break
                except OSError:  # LK_LOCK gives up after ~10s; keep waiting
                    continue
        _HELD[key] = 1
        try:
            yield
        finally:
            _HELD.pop(key, None)
            try:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_UN)
            except ImportError:
                import msvcrt
                os.lseek(fd, 0, 0)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    finally:
        os.close(fd)


def check_writable(eng: Engagement) -> None:
    """Raise unless this version may write the engagement back."""
    newer = getattr(eng, "_newer_schema", None)
    if newer:
        raise NewerSchemaError(f"{eng.name} 是較新版 Foothold 寫的(schema {newer}),這版只讀不寫,以免刪掉新欄位;請更新 Foothold")
    why = getattr(eng, "_readonly", None)
    if why:
        raise NewerSchemaError(f"{eng.name} {why},這版只讀不寫,以免刪掉資料;請更新 Foothold")


def save(eng: Engagement, root: Path | None = None) -> Path:
    """Write the engagement. A copy that came from load() is only written if
    the file is still what was loaded; otherwise ConflictError (nobody's change
    is silently lost). A file from a newer Foothold is never written back."""
    check_writable(eng)
    p = path_for(eng.name, root)
    _private_dir(p.parent.parent, existing_too=False)
    d = asdict(eng)
    for k, v in getattr(eng, "_extra", {}).items():
        d.setdefault(k, v)
    new_text = json.dumps(d, ensure_ascii=False, indent=2) + "\n"
    # lone surrogates (from \ud800 in imported JSON) cannot be UTF-8 encoded:
    # replace them, and encode before taking a snapshot so a failure costs none
    data = new_text.encode("utf-8", errors="replace")
    with lock(eng.name, root):
        cur = p.read_bytes() if p.exists() else None
        expected = getattr(eng, "_disk", "unset")
        if expected != "unset" and _digest(cur) != expected:
            if cur is None:
                raise ConflictError(f"{eng.name} 在你這次操作期間被封存、改名或刪除;這次的變更沒有存")
            raise ConflictError(f"{eng.name} 在你這次操作期間被另一個指令(例如 watch、undo)改過;這次的變更沒有存,請重新執行")
        # create the folder only after the check, so a save that lost the
        # race to archive/rename cannot resurrect a half-empty folder
        _private_dir(p.parent)
        if cur != data:
            _backup(p)
            _private_write(p, data)
    eng._disk = _digest(data)
    return p


def load(name: str, root: Path | None = None) -> Engagement:
    p = path_for(name, root)
    if not p.exists():
        raise FileNotFoundError(f"no engagement named {name!r} under {p.parent.parent}")
    raw = p.read_bytes()
    d = json.loads(raw.decode("utf-8"))
    eng = _from_dict(d)
    eng._disk = _digest(raw)  # save() refuses to overwrite a newer version
    if isinstance(d.get("schema"), int) and d["schema"] > SCHEMA_VERSION:
        eng._newer_schema = d["schema"]
    return eng


def list_names(root: Path | None = None) -> list[str]:
    r = root or home()
    if not r.exists():
        return []
    return sorted(p.parent.name for p in r.glob("*/engagement.json"))


def current_file(root: Path | None = None) -> Path:
    return (root or home()) / ".current"


def set_current(name: str, root: Path | None = None) -> None:
    f = current_file(root)
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(slugify(name) + "\n", encoding="utf-8")


def get_current(root: Path | None = None) -> str | None:
    env = os.environ.get("FOOTHOLD_ENGAGEMENT")
    if env:
        return slugify(env)
    f = current_file(root)
    if f.exists():
        val = f.read_text(encoding="utf-8").strip()
        return val or None
    return None
