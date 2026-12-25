"""Resolve ordinary repositories and linked worktrees."""
import subprocess
from types import SimpleNamespace

from mnemogate import ledger, paths


def test_plain_repo_is_its_own_main_tree(tmp_path):
    (tmp_path / ".git").mkdir()
    assert paths.main_tree_of(tmp_path) == tmp_path


def test_stale_tree_warning_is_once_per_process_across_ledger_paths(tmp_path, monkeypatch, capsys):
    first = tmp_path / "board-game" / "ledger.jsonl"
    second = tmp_path / "garden" / "ledger.jsonl"
    calls = []

    def git(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=0, stdout="3\n")

    monkeypatch.setattr(ledger, "_TREE_ANNOUNCED", False)
    monkeypatch.setattr(ledger._paths, "UPSTREAM", "")
    monkeypatch.delenv(ledger.TREE_CHECK_ENV, raising=False)
    monkeypatch.setattr(subprocess, "run", git)

    ledger._warn_if_tree_behind(first)
    assert "ledger tree is 3 commit(s) behind" in capsys.readouterr().err
    ledger._warn_if_tree_behind(second)
    assert capsys.readouterr().err == ""
    assert calls == [["git", "-C", str(first.parent), "rev-list", "--count", "HEAD..@{upstream}"]]


def test_linked_worktree_points_to_main_tree(tmp_path):
    main = tmp_path / "board-game"
    (main / ".git" / "worktrees" / "game-rules").mkdir(parents=True)
    wt = main / ".worktrees" / "game-rules"
    wt.mkdir(parents=True)
    (wt / ".git").write_text(f"gitdir: {main / '.git' / 'worktrees' / 'game-rules'}\n", encoding="utf-8")
    assert paths.main_tree_of(wt) == main


def test_garbage_dotgit_falls_back_to_repo(tmp_path):
    (tmp_path / ".git").write_text("invalid git pointer\n", encoding="utf-8")
    assert paths.main_tree_of(tmp_path) == tmp_path
