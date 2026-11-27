import tarfile

import pytest

from foothold import manage, store
from foothold.cli import main
from foothold.store import Engagement


def test_rename_moves_and_updates_current(home):
    store.save(Engagement(name="Old Box", scope=["10.0.0.0/24"])); store.set_current("Old Box")
    manage.rename("Old Box", "New Box")
    assert store.list_names() == ["new-box"]
    assert store.get_current() == "new-box"
    assert store.load("New Box").name == "New Box"
    store.save(Engagement(name="Other"))
    with pytest.raises(ValueError):
        manage.rename("Other", "new box")


def test_archive_roundtrip(home):
    eng = Engagement(name="Arc", scope=["10.0.0.0/24"]); eng.domain = "x.local"
    store.save(eng); store.set_current("Arc")
    out = manage.archive("Arc")
    assert out.exists() and store.list_names() == [] and store.get_current() is None
    assert manage.unarchive(out) == "arc"
    assert store.load("Arc").domain == "x.local"
    with pytest.raises(ValueError):
        manage.unarchive(out)  # already present


def test_unarchive_rejects_traversal(home, tmp_path):
    evil = tmp_path / "evil.tar.gz"
    payload = tmp_path / "p.txt"; payload.write_text("x")
    with tarfile.open(evil, "w:gz") as tf:
        tf.add(payload, arcname="box/../../escape.txt")
    with pytest.raises(ValueError):
        manage.unarchive(evil)


def test_doctor_flags(home, tmp_path, monkeypatch):
    store.save(Engagement(name="Empty"))
    res = manage.doctor(notes_root=None)
    msgs = " ".join(m for _, m in res)
    assert "scope 是空的" in msgs and "找不到 Pentest-Note" in msgs
    # repo with engagements/ but no .gitignore entry -> error
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".git").mkdir(); (tmp_path / "engagements").mkdir(exist_ok=True)
    assert any(l == "error" for l, _ in manage.doctor(notes_root=None))


def test_cli(home, capsys):
    main(["new", "C", "--scope", "10.0.0.0/24"])
    assert main(["rename", "C", "D"]) == 0
    assert main(["archive"]) == 0
    capsys.readouterr()
    main(["archive", "--list"])
    name = capsys.readouterr().out.strip()
    assert name.startswith("d-")
    assert main(["archive", "--restore", name]) == 0
    assert main(["doctor"]) in (0, 2)
