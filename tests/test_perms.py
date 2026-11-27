import os
import stat
import sys

import pytest

from foothold import manage, store
from foothold.store import Engagement

pytestmark = pytest.mark.skipif(sys.platform.startswith("win"), reason="POSIX permissions")


def _mode(p):
    return stat.S_IMODE(os.stat(p).st_mode)


def test_engagement_files_are_private(home):
    eng = Engagement(name="p", scope=["10.0.0.0/24"])
    store.save(eng)
    eng.domain = "x.local"; store.save(eng)
    f = home / "p" / "engagement.json"
    assert _mode(f) == 0o600
    assert _mode(home / "p") == 0o700 and _mode(home) == 0o700
    snap = store.history("p")[0]
    assert _mode(snap) == 0o600 and _mode(snap.parent) == 0o700
    store.undo("p")
    assert _mode(f) == 0o600


def test_loose_existing_file_is_tightened_and_flagged(home):
    store.save(Engagement(name="q", scope=["10.0.0.0/24"]))
    f = home / "q" / "engagement.json"
    os.chmod(f, 0o644)
    assert any("權限" in m for _, m in manage.doctor(notes_root=None))
    e = store.load("q"); e.domain = "y.local"; store.save(e)
    assert _mode(f) == 0o600


def test_archive_is_private(home):
    store.save(Engagement(name="a", scope=["10.0.0.0/24"]))
    out = manage.archive("a")
    assert _mode(out) == 0o600 and _mode(out.parent) == 0o700


def test_revealed_outputs_are_private(home, tmp_path):
    from foothold.cli import main
    main(["new", "R", "--scope", "10.0.0.0/24"])
    main(["cred", "u", "secret"])
    main(["report", "--reveal", "--out", str(tmp_path / "r.md")])
    main(["export", str(tmp_path / "v"), "--reveal"])
    assert _mode(tmp_path / "r.md") == 0o600
    assert _mode(tmp_path / "v/r/creds.md") == 0o600
