"""Run concurrent writers against a disposable memory project."""

import json
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from mnemogate import cli, ledger
from .test_claude_code import command, event, package, project, tool_payload, write_note


@pytest.mark.integration
@pytest.mark.parametrize("hooks", [6, 2])
def test_parallel_project_writers(package, hooks):
    root, journal = project(package, "cards")
    (root / "_pending").mkdir()
    index = root / "MEMORY.md"
    index.write_bytes(b"# Memory\n")
    notes = []
    with ThreadPoolExecutor(max_workers=hooks + 1) as pool:
        for round_number in range(3):
            batch = [write_note(root, f"feedback_card_{round_number}_{i}") for i in range(hooks)]
            notes.extend(batch)
            jobs = [pool.submit(event, package, "PostToolUse", tool_payload(path)) for path in batch]
            if hooks == 2:
                pending = write_note(root / "_pending", f"feedback_tray_{round_number}", origin="owner")
                notes.append(root / pending.name)
                jobs.append(pool.submit(command, package, "admit", pending.stem, "--project", "cards"))
            for job in jobs:
                result = job.result()
                assert result.returncode == 0, (result.stdout, result.stderr)
                assert b"taken out" not in result.stdout
    verification = command(package, "verify", "--project", "cards")
    assert verification.returncode == 0, (verification.stdout, verification.stderr)
    assert ledger.verify(root, journal)["chain_ok"]
    rows = [json.loads(line) for line in journal.read_bytes().splitlines()]
    assert [row["seq"] for row in rows] == list(range(1, len(rows) + 1))
    for path in notes:
        assert path.is_file()
        assert not (root / "_pending" / path.name).exists()
        assert index.read_bytes().count(f"]({path.name})".encode()) == 1
    assert not (root / ledger.INDEX_LINE_ARCHIVE).exists()


def test_lock_reenters_and_times_out_for_another_thread(tmp_path):
    journal = tmp_path / "cards.jsonl"
    with ledger.exclusive(journal), ledger.exclusive(journal, timeout=0):
        with ThreadPoolExecutor() as pool:
            def try_lock():
                with ledger.exclusive(journal, timeout=0.1):
                    pytest.fail("Another thread acquired the held ledger")

            started = time.monotonic()
            with pytest.raises(ledger.LedgerBusy, match="cards"):
                pool.submit(try_lock).result(timeout=2)
            assert 0.08 <= time.monotonic() - started < 2
        with ledger.exclusive(tmp_path / "garden.jsonl", timeout=0):
            pass


def test_lock_reenters_when_the_path_is_spelled_differently(tmp_path, monkeypatch):
    """Windows may resolve a journal that is just being created to its extended form."""
    journal = tmp_path / "cards.jsonl"
    other = tmp_path / "tray" / ".." / "cards.jsonl"
    (tmp_path / "tray").mkdir()
    monkeypatch.setattr(ledger.Path, "resolve", lambda self, strict=False: self)
    with ledger.exclusive(journal), ledger.exclusive(other, timeout=0):
        pass


@pytest.mark.integration
def test_killed_writer_releases_lock(package):
    root, journal = project(package, "cards")
    marker = root / "ready"
    script = """
import sys
import time
from pathlib import Path
from mnemogate.ledger import exclusive
with exclusive(sys.argv[1]):
    Path(sys.argv[2]).touch()
    time.sleep(60)
"""
    argv = [sys.executable, "-c", script, str(journal), str(marker)]
    child = subprocess.Popen(argv, cwd=package.home, env=package.env)
    try:
        deadline = time.monotonic() + 10
        while not marker.exists() and child.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        assert marker.exists()
        with pytest.raises(ledger.LedgerBusy):
            with ledger.exclusive(journal, timeout=0.1):
                pass
    finally:
        if child.poll() is None:
            print(f"Killing fixture writer PID {child.pid}: {argv}", flush=True)
            child.kill()
        child.wait(timeout=10)
    with ledger.exclusive(journal, timeout=0.5):
        pass


def test_merge_driver_leaves_nothing_beside_the_files_of_git(tmp_path):
    root = tmp_path / "memory"
    root.mkdir()
    (root / "card.md").write_text("card", encoding="utf-8")
    work = tmp_path / "work"
    work.mkdir()
    ours, theirs = work / ".merge_file_a", work / ".merge_file_b"
    ledger.seal("card.md", "seal", "first", "player", root=root, ledger_path=tmp_path / "cards.jsonl")
    for path in (ours, theirs):
        path.write_bytes((tmp_path / "cards.jsonl").read_bytes())
    assert cli.main(["merge-driver", "base", str(ours), str(theirs)]) == 0
    assert sorted(path.name for path in work.iterdir()) == [ours.name, theirs.name]
