"""Report stale ledger trees and unavailable checks."""
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from mnemogate import ledger, names


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    monkeypatch.setattr(ledger._paths, "UPSTREAM", "origin/main")
    monkeypatch.setattr(ledger, "_TREE_ANNOUNCED", False)
    monkeypatch.delenv(ledger.TREE_CHECK_ENV, raising=False)
    monkeypatch.delenv(ledger.LEDGER_ENV, raising=False)


def _git_says(monkeypatch, out="0\n", rc=0, boom=None):
    def fake(cmd, **kw):
        assert cmd[:2] == ["git", "-C"] and cmd[-1] == "HEAD..origin/main"
        if boom:
            raise boom
        return SimpleNamespace(returncode=rc, stdout=out)
    monkeypatch.setattr(subprocess, "run", fake)


def test_behind_tree_warns_loudly(monkeypatch, capsys):
    _git_says(monkeypatch, "6\n")
    ledger._warn_if_tree_behind(Path("x/ledger.jsonl"))
    err = capsys.readouterr().err
    assert "ledger tree is 6 commit(s) behind origin/main" in err and "ff-only" in err


def test_stale_hint_uses_shipped_commands(monkeypatch, capsys):
    _git_says(monkeypatch, out="3\n")
    ledger._warn_if_tree_behind(Path("cards/ledger.jsonl"))
    message = capsys.readouterr().err
    assert "git fetch" in message
    assert "ledger_push" not in message


def test_current_tree_is_silent(monkeypatch, capsys):
    _git_says(monkeypatch, "0\n")
    ledger._warn_if_tree_behind(Path("x/ledger.jsonl"))
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("kw", [dict(rc=128, out=""), dict(boom=OSError("no git")), dict(out="not-a-number")])
def test_unverifiable_is_announced_not_silent(monkeypatch, capsys, kw):
    _git_says(monkeypatch, **kw)
    ledger._warn_if_tree_behind(Path("x/ledger.jsonl"))
    assert "could not check whether the ledger tree is behind" in capsys.readouterr().err


def test_env_switch_off_announces_itself(monkeypatch, capsys):
    monkeypatch.setenv(ledger.TREE_CHECK_ENV, "0")
    _git_says(monkeypatch, boom=AssertionError("Git should not run"))
    ledger._warn_if_tree_behind(Path("x/ledger.jsonl"))
    assert f"{ledger.TREE_CHECK_ENV}=0" in capsys.readouterr().err


def test_warns_once_per_process(monkeypatch, capsys):
    _git_says(monkeypatch, "3\n")
    ledger._warn_if_tree_behind(Path("x/ledger.jsonl"))
    capsys.readouterr()
    ledger._warn_if_tree_behind(Path("x/ledger.jsonl"))
    assert capsys.readouterr().err == ""


def test_explicit_ledger_path_is_not_checked(monkeypatch, tmp_path, capsys):
    called = []
    monkeypatch.setattr(ledger, "_warn_if_tree_behind", lambda p: called.append(p))
    ledger._append({"seq": 1}, str(tmp_path / "ledger.jsonl"))
    assert called == [], "Explicit ledger paths bypass the check"


def test_live_ledger_path_is_checked(monkeypatch, tmp_path):
    called = []
    monkeypatch.setattr(ledger, "_warn_if_tree_behind", lambda p: called.append(p))
    monkeypatch.setattr(ledger._paths, "LEDGER", tmp_path / "live.jsonl")
    ledger._append({"seq": 1}, None)
    assert called == [tmp_path / "live.jsonl"]


@pytest.mark.parametrize("configured, ref, merge", [
    ("origin/trunk", "origin/trunk", "git merge --ff-only origin/trunk`"),
    ("", "@{upstream}", "git merge --ff-only`"),
    (None, "@{upstream}", "git merge --ff-only`"),
])
def test_ref_comes_from_settings_or_the_tracking_branch(monkeypatch, capsys, configured, ref, merge):
    seen = []
    monkeypatch.setattr(ledger._paths, "UPSTREAM", configured, raising=False)
    monkeypatch.setattr(subprocess, "run",
                        lambda cmd, **kw: seen.append(cmd[-1]) or SimpleNamespace(returncode=0, stdout="4\n"))
    ledger._warn_if_tree_behind(Path("x/ledger.jsonl"))
    assert seen == [f"HEAD..{ref}"]
    err = capsys.readouterr().err
    assert f"ledger tree is 4 commit(s) behind {ref}" in err and merge in err
    assert "origin/main" not in err


@pytest.mark.parametrize("ref", ["--output=x", "-x"])
def test_option_like_ref_never_reaches_git(monkeypatch, capsys, ref):
    called = []
    monkeypatch.setattr(ledger._paths, "UPSTREAM", ref, raising=False)
    monkeypatch.setattr(subprocess, "run",
                        lambda cmd, **kw: called.append(cmd) or SimpleNamespace(returncode=0, stdout="0\n"))
    ledger._warn_if_tree_behind(Path("x/ledger.jsonl"))
    err = capsys.readouterr().err
    assert called == [] and "could not check whether the ledger tree is behind" in err and repr(ref) in err


def test_tree_diagnostics_in_english(monkeypatch, capsys):
    _git_says(monkeypatch, "6\n")
    ledger._warn_if_tree_behind(Path("x/ledger.jsonl"))
    monkeypatch.setattr(ledger, "_TREE_ANNOUNCED", False)
    _git_says(monkeypatch, rc=128, out="")
    ledger._warn_if_tree_behind(Path("x/ledger.jsonl"))
    monkeypatch.setattr(ledger, "_TREE_ANNOUNCED", False)
    monkeypatch.setenv(ledger.TREE_CHECK_ENV, "0")
    ledger._warn_if_tree_behind(Path("x/ledger.jsonl"))
    assert capsys.readouterr().err.splitlines() == [
        f"{names.NAME}: WARNING: ledger tree is 6 commit(s) behind origin/main. The link will extend a stale chain "
        "and may diverge from the upstream ledger. First run `git fetch` and `git merge --ff-only origin/main` in the main tree.",
        f"{names.NAME}: could not check whether the ledger tree is behind origin/main (Git or upstream unavailable). "
        "The ledger may diverge on push.",
        f"{names.NAME}: {ledger.TREE_CHECK_ENV}=0 disabled the ledger tree check against origin/main",
    ]
