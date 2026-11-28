"""Concurrent edits, partial writes, permissions, newer schema, watch cache,
Obsidian export ownership and ZIP limits (all data fictional)."""

import io
import json
import os
import stat
import zipfile

import pytest

from foothold import ingest, obsidian, store
from foothold.store import Engagement


def _new(tmp_path, name="E"):
    eng = Engagement(name=name, scope=["10.0.0.0/24"])
    store.save(eng, tmp_path)
    return eng


def test_two_writers_never_lose_a_change_silently(tmp_path):
    _new(tmp_path)
    a = store.load("E", tmp_path)
    b = store.load("E", tmp_path)
    a.log("first note")
    store.save(a, tmp_path)
    b.log("second note")
    with pytest.raises(store.ConflictError):
        store.save(b, tmp_path)
    texts = [e.text for e in store.load("E", tmp_path).timeline]
    assert "first note" in texts  # the first change survived; the second was refused loudly
    a.log("third note")  # a copy that saved can keep saving
    store.save(a, tmp_path)


def test_partial_write_never_replaces_the_file(tmp_path, monkeypatch):
    eng = _new(tmp_path)
    real = os.write
    monkeypatch.setattr(os, "write", lambda fd, data: real(fd, bytes(data[: max(1, len(data) // 2)])))
    eng.log("x" * 5000)
    store.save(eng, tmp_path)  # short writes are completed, not ignored
    monkeypatch.setattr(os, "write", real)
    json.loads(store.path_for("E", tmp_path).read_text(encoding="utf-8"))
    monkeypatch.setattr(os, "write", lambda fd, data: 0)
    eng.log("y")
    with pytest.raises(OSError):
        store.save(eng, tmp_path)
    monkeypatch.setattr(os, "write", real)
    assert json.loads(store.path_for("E", tmp_path).read_text(encoding="utf-8"))  # still the last good version


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_existing_data_root_keeps_its_permissions(tmp_path):
    root = tmp_path / "shared"
    root.mkdir()
    root.chmod(0o750)
    store.save(Engagement(name="E"), root)
    assert stat.S_IMODE(root.stat().st_mode) == 0o750
    assert stat.S_IMODE((root / "e").stat().st_mode) == 0o700


def test_newer_schema_is_read_only_and_unknown_fields_survive(tmp_path):
    eng = _new(tmp_path)
    p = store.path_for("E", tmp_path)
    d = json.loads(p.read_text(encoding="utf-8"))
    d["future_field"] = {"keep": True}
    p.write_text(json.dumps(d), encoding="utf-8")
    e = store.load("E", tmp_path)
    e.log("note")
    store.save(e, tmp_path)
    assert json.loads(p.read_text(encoding="utf-8"))["future_field"] == {"keep": True}
    d = json.loads(p.read_text(encoding="utf-8"))
    d["schema"] = store.SCHEMA_VERSION + 1
    p.write_text(json.dumps(d), encoding="utf-8")
    e = store.load("E", tmp_path)
    e.log("note")
    with pytest.raises(store.NewerSchemaError):
        store.save(e, tmp_path)
    assert eng is not None


def test_watch_remembers_unrecognised_files(tmp_path, monkeypatch):
    monkeypatch.setenv("FOOTHOLD_HOME", str(tmp_path / "home"))
    from foothold import cli
    folder = tmp_path / "out"
    folder.mkdir()
    (folder / "readme.txt").write_text("just some words\n", encoding="utf-8")
    cli.main(["new", "W", "--scope", "10.0.0.0/24"])
    assert cli.main(["watch", str(folder), "--once"]) == 0
    assert store.load("W").ingested  # cached, so the next tick does not re-read it
    calls = []
    real = ingest.fingerprint
    monkeypatch.setattr(ingest, "fingerprint", lambda p: calls.append(p) or real(p))
    cache: dict = {}
    eng = store.load("W")
    ingest.scan_dir(eng, folder, cache)
    ingest.scan_dir(eng, folder, cache)
    assert len(calls) == 1  # unchanged size+mtime: hashed once


def test_obsidian_export_keeps_hand_written_and_edited_notes(tmp_path):
    eng = Engagement(name="O", scope=["10.0.0.0/24"])
    eng.host("10.0.0.5", create=True)
    eng.host("10.0.0.6", create=True)
    obsidian.export(eng, tmp_path)
    hosts = tmp_path / "o" / "hosts"
    mine = hosts / "192.0.2.17.md"
    mine.write_text("my own notes\n", encoding="utf-8")
    edited = hosts / "10.0.0.6.md"
    edited.write_text(edited.read_text(encoding="utf-8") + "\nhand-added line\n", encoding="utf-8")
    eng.hosts = [h for h in eng.hosts if h.ip == "10.0.0.5"]  # 10.0.0.6 went away
    kept: list = []
    obsidian.export(eng, tmp_path, kept=kept)
    assert mine.read_text(encoding="utf-8") == "my own notes\n"
    assert "hand-added line" in edited.read_text(encoding="utf-8")
    eng.host("10.0.0.7", create=True)
    obsidian.export(eng, tmp_path)
    obsidian.export(eng, tmp_path)
    eng.hosts = [h for h in eng.hosts if h.ip != "10.0.0.7"]
    obsidian.export(eng, tmp_path)
    assert not (hosts / "10.0.0.7.md").exists()  # untouched generated page is cleaned up


def _zip(tmp_path, members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members:
            z.writestr(name, data)
    p = tmp_path / "bh.zip"
    p.write_bytes(buf.getvalue())
    return p


def test_zip_total_cap_and_all_or_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(ingest, "MAX_BYTES", 1000)
    p = _zip(tmp_path, [("a_users.json", "x" * 600), ("b_users.json", "y" * 600)])
    with pytest.raises(ValueError, match="合計"):
        list(ingest._zip_texts(p))
    monkeypatch.setattr(ingest, "MAX_BYTES", 50 * 1024 * 1024)
    from tests.test_users import BH
    p = _zip(tmp_path, [("a_users.json", BH), ("b_users.json", BH)])
    eng = Engagement(name="Z", scope=["10.0.0.0/24"])
    before = json.dumps(store.asdict(eng), sort_keys=True)
    real, seen = ingest.ingest_text, []

    def second_fails(e, text, name, base_url=None):
        seen.append(name)
        if len(seen) == 2:
            raise ValueError("boom")
        return real(e, text, name, base_url)
    monkeypatch.setattr(ingest, "ingest_text", second_fails)
    with pytest.raises(ValueError):
        ingest.ingest_file(eng, p)
    assert json.dumps(store.asdict(eng), sort_keys=True) == before  # first member rolled back
