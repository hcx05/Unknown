"""/etc/shadow or `unshadow` output -> crypt hashes to crack offline (bookkeeping only).

  user:$6$salt$hash:19000:0:99999:7:::                      /etc/shadow (9 fields)
  user:$6$salt$hash:1000:1000:GECOS:/home/user:/bin/bash    unshadow passwd shadow (7 fields)

Locked fields (`*`, `!`, `!!`, `!$6$...`) are counted but not stored; an empty field
(`user::`) means the account has no password at all and is reported, not stored.
Hashes become credentials of kind "crypt"; crack them offline and import the
john.pot / hashcat potfile back (potfile.py links them by the exact hash).
"""

from __future__ import annotations

import re

from .store import Credential, Engagement

NOTE = "05-Privilege-Escalation/Linux/Shadow-File-Cracking.md"

# crypt(5) (libxcrypt 4.4.36): a hashed passphrase is printable ASCII with no whitespace and
# none of : ; * ! \ ; $id$ selects the method, and traditional DES is 13 chars of [./0-9A-Za-z]
CRYPT = re.compile(r"^(?:\$(?:1|5|6|y|gy|7|2[abxy])\$[!-~]{8,400}|[./0-9A-Za-z]{13})$")
_FORBIDDEN = re.compile(r"[:;*!\\]")
_USER = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,31}\$?$")
_DAYS = re.compile(r"^\d{0,6}$")
_ID = re.compile(r"^\d{1,10}$")

# hashcat 6.2.6 --example-hashes lists these modes; it has no yescrypt mode (checked 2026-12-28)
_ALGO = {
    "1": ("md5crypt", "hashcat -m 500"),
    "5": ("sha256crypt", "hashcat -m 7400"),
    "6": ("sha512crypt", "hashcat -m 1800"),
    "2": ("bcrypt", "hashcat -m 3200"),
    "y": ("yescrypt", "john --format=crypt"),
    "gy": ("gost-yescrypt", "john --format=crypt"),
    "7": ("scrypt", "john --format=crypt"),
    "des": ("descrypt", "hashcat -m 1500"),
}


def is_crypt(h: str) -> bool:
    return bool(CRYPT.match(h)) and not _FORBIDDEN.search(h)


def algo(h: str) -> tuple[str, str]:
    """("sha512crypt", "hashcat -m 1800") for a crypt hash, ("", "") if unknown."""
    if re.fullmatch(r"[./0-9A-Za-z]{13}", h):
        return _ALGO["des"]
    m = re.match(r"^\$(1|5|6|y|gy|7|2)[abxy]?\$", h)
    return _ALGO.get(m.group(1), ("", "")) if m else ("", "")


def _split(line: str) -> list[str] | None:
    """The fields of a shadow or unshadow line, or None if the line is neither."""
    f = line.split(":")
    if len(f) == 9 and all(_DAYS.match(x) for x in f[2:8]):
        return f
    if len(f) == 7 and _ID.match(f[2]) and _ID.match(f[3]):
        return f
    return None


def parse(text: str) -> dict:
    out: dict = {"hashes": [], "locked": [], "empty": [], "lines": 0}
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        f = _split(line)
        if not f or not _USER.match(f[0]):
            continue
        out["lines"] += 1
        user, pw = f[0], f[1]
        if pw == "":
            out["empty"].append(user)
        elif is_crypt(pw):
            if all(h["user"] != user or h["hash"] != pw for h in out["hashes"]):
                out["hashes"].append({"user": user, "hash": pw})
        elif pw[0] in "!*" or pw == "x":
            # x only appears in an unshadow line when shadow had no entry for that user
            if pw != "x":
                out["locked"].append(user)
    return out


def looks_like(text: str) -> bool:
    lines = [l for l in text.splitlines() if l.strip()]
    if not lines:
        return False
    p = parse(text)
    return bool(p["hashes"]) and p["lines"] * 2 >= len(lines)


def merge(eng: Engagement, p: dict, ip: str = "") -> dict:
    st = {"new": 0, "skipped_scope": False, "algos": {}}
    if ip and not eng.in_scope(ip):
        st["skipped_scope"] = True
        return st
    source = f"shadow ({ip})" if ip else "shadow"
    for h in p["hashes"]:
        before = len(eng.creds)
        eng.add_cred(Credential(user=h["user"], secret=h["hash"], kind="crypt", source=source))
        if len(eng.creds) > before:
            st["new"] += 1
        name = algo(h["hash"])[0] or "crypt"
        st["algos"][name] = st["algos"].get(name, 0) + 1
    return st


# `john --show <unshadowed.txt|shadow>`: "user:plain:<the rest of that line>" + a summary line
_JOHN_SUMMARY = re.compile(r"(?m)^\d+ password hash(?:es)? cracked, \d+ left\s*$")


def parse_john_show(text: str) -> list[tuple[str, str]]:
    """[(user, plaintext)]. The plaintext may hold ':', so the tail is matched from the right."""
    out = []
    for raw in text.splitlines():
        f = raw.rstrip("\r\n").split(":")
        if len(f) < 3 or not _USER.match(f[0]):
            continue
        if len(f) >= 9 and all(_DAYS.match(x) for x in f[-7:]):
            plain = ":".join(f[1:-7])          # shadow input: 7 trailing day fields
        elif len(f) >= 7 and _ID.match(f[-5]) and _ID.match(f[-4]):
            plain = ":".join(f[1:-5])          # unshadow input: uid:gid:gecos:home:shell
        else:
            continue
        if plain and (f[0], plain) not in out:
            out.append((f[0], plain))
    return out


def looks_like_john_show(text: str) -> bool:
    return bool(_JOHN_SUMMARY.search(text))


def merge_john_show(eng: Engagement, rows: list[tuple[str, str]]) -> dict:
    """Each cracked account becomes a password credential. When several stored crypt
    hashes share the user name (root on two hosts), the result is ambiguous and skipped."""
    st = {"new": 0, "users": [], "ambiguous": []}
    for user, plain in rows:
        hashes = {c.secret for c in eng.creds if c.kind == "crypt" and c.user == user}
        if len(hashes) > 1:
            st["ambiguous"].append(user)
            continue
        before = len(eng.creds)
        eng.add_cred(Credential(user=user, secret=plain, kind="password", source="cracked (john --show)"))
        if len(eng.creds) > before:
            st["new"] += 1
            st["users"].append(user)
    return st
