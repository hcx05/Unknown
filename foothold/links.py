"""Every Pentest-Note page Foothold can point to, in one place."""

from __future__ import annotations


def all_note_refs() -> list[tuple[str, str]]:
    """[(owner, note path)] sorted by path, de-duplicated."""
    from . import advisor, kb, local, observe, responder, topology, web

    refs: dict[str, str] = {}
    for owner, rel in kb.all_notes():
        refs.setdefault(rel, owner)
    for _, text, rel in web.PATH_HINTS:
        refs.setdefault(rel, "web: " + text.split(":")[0])
    for rel in observe.NOTES:
        refs.setdefault(rel, "observe")
    for rel in sorted(local.notes()):
        refs.setdefault(rel, "local")
    refs.setdefault(responder.CRACK_NOTE, "responder")
    refs.setdefault(topology.PIVOT_NOTE, "pivot")
    refs.setdefault(topology.REUSE_NOTE, "reuse")
    for rel in advisor.MILESTONE_NOTES.values():
        refs.setdefault(rel, "advisor")
    return sorted(((o, r) for r, o in refs.items()), key=lambda x: x[1])
