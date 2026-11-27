import shutil
import subprocess

import pytest

from foothold.cli import main


def test_scripts_mention_all_subcommands(capsys):
    from foothold.cli import build_parser
    from foothold.completion import _subcommands
    subs = _subcommands(build_parser())
    assert {"import", "watch", "next", "writeup", "pivot"} <= set(subs)
    main(["completion", "bash"])
    b = capsys.readouterr().out
    main(["completion", "zsh"])
    z = capsys.readouterr().out
    for name in subs:
        assert name in b and name in z


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not installed")
def test_bash_script_parses(tmp_path, capsys):
    main(["completion", "bash"])
    f = tmp_path / "c.sh"; f.write_text(capsys.readouterr().out)
    assert subprocess.run(["bash", "-n", str(f)]).returncode == 0


@pytest.mark.skipif(shutil.which("zsh") is None, reason="zsh not installed")
def test_zsh_script_parses(tmp_path, capsys):
    main(["completion", "zsh"])
    f = tmp_path / "c.zsh"; f.write_text(capsys.readouterr().out)
    assert subprocess.run(["zsh", "-n", str(f)]).returncode == 0


def test_list_plain(home, capsys):
    main(["new", "A", "--scope", "10.0.0.0/24"]); main(["new", "B", "--scope", "10.0.0.0/24"])
    capsys.readouterr()
    main(["list", "--plain"])
    assert capsys.readouterr().out.split() == ["a", "b"]
