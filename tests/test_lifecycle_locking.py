"""Rename / archive / undo share the save lock; nested unknown fields;
two real processes writing the same engagement (all data fictional)."""

import json
import multiprocessing as mp
import os

import pytest

from foothold import manage, store
from foothold.store import Engagement


def _make(root, name="old"):
    store.save(Engagement(name=name, scope=["10.0.0.0/24"]), root)
    store.set_current(name, root)


def _state(root):
    names = sorted(p.parent.name for p in root.glob("*/engagement.json"))
    inner = {n: json.loads((root / n / "engagement.json").read_text(encoding="utf-8"))["name"] for n in names}
    return names, inner, store.current_file(root).read_text(encoding="utf-8").strip()


def test_rename_refused_before_anything_moves(tmp_path):
    _make(tmp_path)
    p = store.path_for("old", tmp_path)
    d = json.loads(p.read_text(encoding="utf-8"))
    d["schema"] = store.SCHEMA_VERSION + 1
    p.write_text(json.dumps(d), encoding="utf-8")
    with pytest.raises(store.NewerSchemaError):
        manage.rename("old", "new", tmp_path)
    assert _state(tmp_path) == (["old"], {"old": "old"}, "old")


def test_rename_rolls_back_when_save_fails(tmp_path, monkeypatch):
    _make(tmp_path)

    def boom(eng, root=None):
        raise OSError("disk full")
    monkeypatch.setattr(manage, "save", boom)
    with pytest.raises(OSError):
        manage.rename("old", "new", tmp_path)
    assert _state(tmp_path) == (["old"], {"old": "old"}, "old")
    monkeypatch.undo()
    manage.rename("old", "new", tmp_path)
    assert _state(tmp_path) == (["new"], {"new": "new"}, "new")


def test_save_after_archive_is_a_conflict_not_a_resurrection(tmp_path):
    _make(tmp_path, "arc")
    stale = store.load("arc", tmp_path)  # e.g. watch holding a copy
    manage.archive("arc", tmp_path)
    stale.log("late write")
    with pytest.raises(store.ConflictError, match="封存"):
        store.save(stale, tmp_path)
    assert not (tmp_path / "arc").exists()


def test_save_after_undo_is_a_conflict(tmp_path):
    _make(tmp_path, "u")
    e = store.load("u", tmp_path)
    e.log("one")
    store.save(e, tmp_path)
    stale = store.load("u", tmp_path)
    store.undo("u", tmp_path)
    stale.log("two")
    with pytest.raises(store.ConflictError):
        store.save(stale, tmp_path)


def test_nested_unknown_fields_load_read_only(tmp_path):
    eng = Engagement(name="n", scope=["10.0.0.0/24"])
    eng.host("10.0.0.5", create=True)
    store.save(eng, tmp_path)
    p = store.path_for("n", tmp_path)
    d = json.loads(p.read_text(encoding="utf-8"))
    d["hosts"][0]["future"] = 1
    p.write_text(json.dumps(d), encoding="utf-8")
    e = store.load("n", tmp_path)  # no TypeError
    assert e.host("10.0.0.5") is not None
    with pytest.raises(store.NewerSchemaError, match="Host.future"):
        store.save(e, tmp_path)


def test_lock_is_reentrant(tmp_path):
    with store.lock("x", tmp_path), store.lock("x", tmp_path):
        pass


def _writer(root, tag, n):
    for i in range(n):
        while True:
            e = store.load("race", root)
            e.log(f"{tag}-{i}")
            try:
                store.save(e, root)
                break
            except store.ConflictError:
                continue


@pytest.mark.skipif(os.name != "posix" or "fork" not in mp.get_all_start_methods(), reason="needs fork")
def test_two_processes_lose_nothing(tmp_path):
    store.save(Engagement(name="race"), tmp_path)
    ctx = mp.get_context("fork")
    ps = [ctx.Process(target=_writer, args=(tmp_path, t, 25)) for t in ("a", "b")]
    for p in ps:
        p.start()
    for p in ps:
        p.join(60)
        assert p.exitcode == 0
    texts = {ev.text for ev in store.load("race", tmp_path).timeline}
    assert {f"{t}-{i}" for t in "ab" for i in range(25)} <= texts
