from datetime import datetime, timedelta, timezone

import pytest

from foothold import timer
from foothold.cli import main
from foothold.store import Engagement, load

T0 = datetime(2026, 11, 28, 9, 0, tzinfo=timezone(timedelta(hours=8)))


def test_line_states():
    eng = Engagement(name="x")
    assert timer.line(eng) is None
    timer.start(eng, 24, now=T0)
    assert timer.line(eng, now=T0 + timedelta(hours=1)).startswith("⏱ 剩 23:00")
    assert "剩不到一成" in timer.line(eng, now=T0 + timedelta(hours=22, minutes=30))
    assert "時間到" in timer.line(eng, now=T0 + timedelta(hours=25))
    timer.stop(eng)
    assert timer.line(eng) is None


def test_bounds():
    with pytest.raises(ValueError):
        timer.start(Engagement(name="x"), 0)


def test_cli(home, capsys):
    main(["new", "T", "--scope", "10.0.0.0/24"])
    assert main(["timer", "start", "--hours", "23.75"]) == 0
    assert "剩 23:4" in capsys.readouterr().out
    main(["board"])
    assert "⏱" in capsys.readouterr().out
    main(["timer", "stop"])
    assert load("T").timer == {}
