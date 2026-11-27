"""Exam / time-box mode: a start time and a deadline on the engagement."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .store import Engagement


def _parse(iso: str) -> datetime:
    return datetime.fromisoformat(iso)


def start(eng: Engagement, hours: float, now: datetime | None = None) -> None:
    if hours <= 0 or hours > 24 * 30:
        raise ValueError("時數要在 0 到 720 之間")
    now = now or datetime.now(timezone.utc).astimezone()
    eng.timer = {
        "started": now.isoformat(timespec="seconds"),
        "deadline": (now + timedelta(hours=hours)).isoformat(timespec="seconds"),
    }


def stop(eng: Engagement) -> None:
    eng.timer = {}


def remaining(eng: Engagement, now: datetime | None = None) -> timedelta | None:
    if not eng.timer:
        return None
    now = now or datetime.now(timezone.utc).astimezone()
    return _parse(eng.timer["deadline"]) - now


def fmt(td: timedelta) -> str:
    secs = int(td.total_seconds())
    sign = "-" if secs < 0 else ""
    secs = abs(secs)
    return f"{sign}{secs // 3600}:{secs % 3600 // 60:02d}"


def line(eng: Engagement, now: datetime | None = None) -> str | None:
    rem = remaining(eng, now)
    if rem is None:
        return None
    total = _parse(eng.timer["deadline"]) - _parse(eng.timer["started"])
    deadline = eng.timer["deadline"][:16].replace("T", " ")
    if rem.total_seconds() <= 0:
        return f"⏱ 時間到(超過 {fmt(-rem)},截止 {deadline})"
    warn = " ⚠️ 剩不到一成,先收尾、補報告證據" if rem <= total * 0.1 else ""
    return f"⏱ 剩 {fmt(rem)}(截止 {deadline}){warn}"
