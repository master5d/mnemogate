"""Admission preserves quarantine and restores files when a write fails."""
import io
import json
import sys
from types import SimpleNamespace

import pytest

from .helpers import record as rec
from mnemogate import cli, index, ledger, quarantine


@pytest.fixture
def memory(tmp_path, monkeypatch):
    monkeypatch.setenv(quarantine.AUTO_ENV, "1")
    root = tmp_path / "memory"
    pending = root / "_pending" / "note.md"
    pending.parent.mkdir(parents=True)
    pending.write_bytes(rec("note", origin="agent:writer").replace("\n", "\r\n").encode())
    return SimpleNamespace(root=root, pending=pending, dest=root / pending.name,
                           ledger=tmp_path / "ledger.jsonl", index=root / "MEMORY.md")


def assert_rolled_back(memory, original, reason, result):
    assert result == {"admitted": False, "reason": reason, "index_line": ""}
    assert not memory.dest.exists()
    assert memory.pending.read_bytes() == original


def test_first_note_without_an_index(memory):
    result = quarantine.auto_admit("note", memory.root, memory.ledger)
    assert result["admitted"]
    assert not memory.pending.exists()
    assert memory.dest.is_file()
    text = memory.index.read_text(encoding="utf-8")
    assert text.splitlines()[0] == "# Memory"
    assert "[note](note.md)" in text
    verdict = ledger.verify(memory.root, memory.ledger)
    assert verdict["chain_ok"]
    assert verdict["unsealed"] == verdict["changed"] == verdict["missing"] == []


def test_a_failed_ledger_write_returns_the_note(memory):
    memory.index.write_bytes(b"# Memory\r\n")
    original = memory.pending.read_bytes()
    memory.ledger.write_bytes(b"occupied")
    blocked_ledger = memory.ledger / "ledger.jsonl"
    result = quarantine.admit("note", memory.root, blocked_ledger, auto=True)
    assert_rolled_back(memory, original, "Admission rolled back: FileExistsError", result)
    assert memory.index.read_bytes() == b"# Memory\r\n"
    assert memory.ledger.read_bytes() == b"occupied"


def test_ledger_directory_refuses_admission(memory):
    memory.ledger.mkdir()
    original = memory.pending.read_bytes()
    result = quarantine.admit("note", memory.root, memory.ledger, auto=True)
    error = "PermissionError" if sys.platform == "win32" else "IsADirectoryError"
    assert_rolled_back(memory, original, f"Admission rolled back: {error}", result)
    assert not memory.index.exists()


def test_a_failed_index_write_returns_the_note(memory, monkeypatch):
    original = memory.pending.read_bytes()
    memory.index.write_bytes(b"# Memory\r\n")
    write = quarantine._write

    def fail_index(path, data):
        if path == memory.index:
            assert memory.pending.read_bytes() == original
            raise PermissionError
        write(path, data)

    monkeypatch.setattr(quarantine, "_write", fail_index)
    result = quarantine.admit("note", memory.root, memory.ledger, auto=True)
    assert_rolled_back(memory, original, "Admission rolled back: PermissionError", result)
    assert memory.index.read_bytes() == b"# Memory\r\n"
    assert not memory.ledger.exists()


def test_a_failed_supersedes_update_restores_the_old_note(memory, monkeypatch):
    old = memory.root / "old.md"
    old_bytes = rec("old").replace("\n", "\r\n").encode()
    old.write_bytes(old_bytes)
    memory.index.write_bytes(b"# Memory\r\n")
    original = rec("note", extra_gate="supersedes: old").encode()
    memory.pending.write_bytes(original)
    ledger.genesis(memory.root, memory.ledger)
    prefix = memory.ledger.read_bytes()
    seal = ledger.seal

    def fail_old_update(path, op, reason, *args, **kwargs):
        link = seal(path, op, reason, *args, **kwargs)
        if path == old.name and reason.startswith("Replaced by"):
            assert b"Replaced by" in old.read_bytes()
            assert memory.pending.read_bytes() == original
            raise OSError
        return link

    monkeypatch.setattr(ledger, "seal", fail_old_update)
    result = quarantine.admit(
        "note", memory.root, memory.ledger, owner_word=True,
        confirm=lambda summary: {"ok": True, "authority": "owner-session"},
    )
    assert_rolled_back(memory, original, "Admission rolled back: OSError", result)
    assert old.read_bytes() == old_bytes
    assert memory.index.read_bytes() == b"# Memory\r\n"
    assert memory.ledger.read_bytes().startswith(prefix)
    verdict = ledger.verify(memory.root, memory.ledger)
    assert verdict["chain_ok"]
    assert verdict["changed"] == verdict["missing"] == []


def test_a_failed_template_render_restores_existing_and_absent_indexes(memory, monkeypatch):
    original = memory.pending.read_bytes()
    memory.index.write_bytes(b"# Previous\r\n")
    topic = memory.root / "MEMORY-topic.md"
    index.save_template({"files": {
        memory.index.name: {"index": "hot", "header": ["# Memory"], "sections": [{"title": "## Feedback"}]},
        topic.name: {"index": "topic:topic", "header": ["# Topic"], "sections": []},
    }}, root=memory.root)
    ledger.genesis(memory.root, memory.ledger)
    prefix = memory.ledger.read_bytes()
    seal = ledger.seal

    def fail_topic_update(path, op, *args, **kwargs):
        link = seal(path, op, *args, **kwargs)
        if path == topic.name and op == "update":
            raise OSError
        return link

    monkeypatch.setattr(ledger, "seal", fail_topic_update)
    result = quarantine.admit("note", memory.root, memory.ledger, auto=True)
    assert_rolled_back(memory, original, "Admission rolled back: OSError", result)
    assert memory.index.read_bytes() == b"# Previous\r\n"
    assert not topic.exists()
    assert memory.ledger.read_bytes().startswith(prefix)
    verdict = ledger.verify(memory.root, memory.ledger)
    assert verdict["chain_ok"]
    assert verdict["changed"] == verdict["missing"] == []


def test_rollback_write_failure_keeps_the_pending_note(memory, monkeypatch):
    original = memory.pending.read_bytes()
    memory.index.write_bytes(b"# Memory\r\n")
    write = quarantine._write
    seal = ledger.seal

    def fail_restore(path, data):
        if path == memory.index and "[note](note.md)" in memory.index.read_text(encoding="utf-8"):
            raise PermissionError
        write(path, data)

    def fail_admit_seal(path, op, *args, **kwargs):
        if op == "admit":
            raise OSError
        return seal(path, op, *args, **kwargs)

    monkeypatch.setattr(quarantine, "_write", fail_restore)
    monkeypatch.setattr(ledger, "seal", fail_admit_seal)
    result = quarantine.auto_admit("note", memory.root, memory.ledger)
    assert result == {"admitted": False, "reason": "Admission rolled back: OSError (rollback failed: PermissionError)",
                      "authority": ""}
    assert memory.pending.read_bytes() == original
    assert not memory.dest.exists()
    assert "[note](note.md)" in memory.index.read_text(encoding="utf-8")


def test_unavailable_ledger_leaves_restored_index_visible_to_verify(memory, monkeypatch):
    original = memory.pending.read_bytes()
    memory.index.write_bytes(b"# Memory\r\n")
    ledger.genesis(memory.root, memory.ledger)
    prefix = memory.ledger.read_bytes()
    append = ledger._append

    last_sequence = ledger._read(memory.ledger)[-1]["seq"]

    def fail_after_index(entry, path):
        if entry["seq"] > last_sequence + 1:
            raise PermissionError
        append(entry, path)

    monkeypatch.setattr(ledger, "_append", fail_after_index)
    result = quarantine.admit("note", memory.root, memory.ledger, auto=True)
    assert_rolled_back(memory, original, "Admission rolled back: PermissionError (rollback failed: PermissionError)",
                       result)
    assert memory.index.read_bytes() == b"# Memory\r\n"
    assert memory.ledger.read_bytes().startswith(prefix)
    verdict = ledger.verify(memory.root, memory.ledger)
    assert verdict["chain_ok"]
    assert verdict["changed"] == ["MEMORY.md"]


@pytest.mark.parametrize("already_pending", [False, True])
def test_check_reports_the_note_in_quarantine_after_rollback(memory, monkeypatch, capsys, already_pending):
    memory.index.write_bytes(b"# Memory\r\n")
    ledger.genesis(memory.root, memory.ledger)
    path = memory.pending if already_pending else memory.pending.replace(memory.dest)

    def fail_append(entry, path):
        raise PermissionError

    monkeypatch.setattr(ledger, "_append", fail_append)
    hook = {"tool_input": {"file_path": str(path)}, "agent_type": "writer"}
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(hook)))
    assert cli.cmd_check(SimpleNamespace(root=memory.root, ledger=memory.ledger)) == 0
    message = json.loads(capsys.readouterr().out)["systemMessage"]
    assert "quarantine" in message
    assert "Admission rolled back: PermissionError" in message
    assert memory.pending.is_file()
    assert not memory.dest.exists()
    assert memory.index.read_bytes() == b"# Memory\r\n"


def test_a_failed_final_unlink_compensates_the_admit_link(memory, monkeypatch):
    original = memory.pending.read_bytes()
    remove = quarantine.os.remove

    def fail_after_unlink(path, *args, **kwargs):
        if path == memory.pending:
            assert memory.pending.read_bytes() == original
            assert ledger.sealed_sha(memory.dest.name, memory.ledger) is not None
            remove(path)
            raise PermissionError
        return remove(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(quarantine.os, "remove", fail_after_unlink)
        result = quarantine.admit("note", memory.root, memory.ledger, auto=True)
    assert_rolled_back(memory, original, "Admission rolled back: PermissionError", result)
    assert not memory.index.exists()
    entries = ledger._read(memory.ledger)
    assert [(e["path"], e["op"]) for e in entries] == [
        ("MEMORY.md", "update"), ("note.md", "admit"), ("MEMORY.md", "remove"), ("note.md", "remove"),
    ]
    assert quarantine.auto_admit("note", memory.root, memory.ledger)["admitted"]
    verdict = ledger.verify(memory.root, memory.ledger)
    assert verdict["chain_ok"]
    assert verdict["unsealed"] == verdict["changed"] == verdict["missing"] == []
