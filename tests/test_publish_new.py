"""Publish a new file on file systems with and without hard links."""

import errno

import pytest

from mnemogate import settings


def _no_links(source, target):
    raise OSError(errno.EPERM, "Operation not permitted")


@pytest.fixture(params=["hard links", "no hard links"])
def file_system(request, monkeypatch):
    if request.param == "no hard links":
        monkeypatch.setattr(settings.os, "link", _no_links)


def test_a_new_file_is_published_whole(file_system, tmp_path):
    staged, target = tmp_path / "staged", tmp_path / "target"
    staged.write_bytes(b"text\r\n\xff")
    settings.publish_new(staged, target)
    assert target.read_bytes() == b"text\r\n\xff"


def test_an_existing_file_is_never_replaced(file_system, tmp_path):
    staged, target = tmp_path / "staged", tmp_path / "target"
    staged.write_bytes(b"new")
    target.write_bytes(b"old")
    with pytest.raises(FileExistsError):
        settings.publish_new(staged, target)
    assert target.read_bytes() == b"old"


def test_the_copy_is_whole_and_never_replaces(tmp_path):
    staged, target = tmp_path / "staged", tmp_path / "target"
    staged.write_bytes(b"new")
    settings._copy_new(staged, target)
    assert target.read_bytes() == b"new"
    staged.write_bytes(b"newer")
    with pytest.raises(FileExistsError):
        settings._copy_new(staged, target)
    assert target.read_bytes() == b"new"


def test_a_failed_copy_leaves_no_partial_file(monkeypatch, tmp_path):
    staged, target = tmp_path / "staged", tmp_path / "target"
    staged.write_bytes(b"new")

    def full(descriptor):
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(settings.os, "fsync", full)
    with pytest.raises(OSError, match="No space"):
        settings._copy_new(staged, target)
    assert not target.exists()


def test_the_writers_work_without_hard_links(monkeypatch, tmp_path):
    from mnemogate import cli, client_settings, quarantine

    monkeypatch.setattr(settings.os, "link", _no_links)
    file = tmp_path / "config" / "settings.json"
    assert client_settings.bootstrap(file) is True and file.is_file()
    assert client_settings.bootstrap(file) is False

    memory = tmp_path / "memory"
    memory.mkdir()
    note = memory / "note.md"
    quarantine._write(note, "text", expected=None)
    assert note.read_bytes() == b"text"

    journal = tmp_path / "ledger" / "ledger.jsonl"
    cli._adopt_project(memory, None, journal, ["note.md"], adopt=True, dry_run=False)
    entries, bad = cli._ledger_snapshot(journal)
    assert len(entries) == 1 and bad == 0
    assert sorted(p.name for p in tmp_path.rglob("*") if p.is_file()) == ["ledger.jsonl", "note.md", "settings.json"]
