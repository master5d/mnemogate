"""Restore the exact bytes of a note from a copy that matches its ledger entry."""
import json
import shutil
import subprocess
from datetime import date
from pathlib import Path

import pytest

from mnemogate import ledger, revert

from .helpers import Copy, cli

NAME = "project_card_tray"
ADMITTED_DAY = date(2001, 2, 3).isoformat().encode()
EDITED_DAY = date(2001, 2, 4).isoformat().encode()
ADMITTED = (b"---\r\nname: project_card_tray\r\ndescription: \"d\"\r\nmodified: "
            + ADMITTED_DAY + b"T10:00:00Z\r\n"
            b"metadata:\r\n  type: project\r\n---\r\n\r\nCaf\xc3\xa9 cards.\r\n")


@pytest.fixture
def env(tmp_path):
    root = tmp_path / "memory"
    root.mkdir()
    (root / "_pending").mkdir()
    led = tmp_path / "ledger.jsonl"
    hist = tmp_path / "file-history"
    hist.mkdir()
    rec = root / f"{NAME}.md"
    rec.write_bytes(ADMITTED)
    ledger.seal(f"{NAME}.md", "admit", "Add the cards", "tester", root=root, ledger_path=led)
    copy = Copy(tmp_path / "package", "mnemogate", root=root, ledger=led)
    # This fixture has no index before the note is restored.
    (root / "MEMORY.md").unlink()
    return {"copy": copy, "root": root, "led": led, "hist": hist, "rec": rec, "tmp": tmp_path}


def _revert(env, target=NAME, **kw):
    kw.setdefault("file_history", env["hist"])
    return revert.revert(target, root=env["root"], ledger_path=env["led"], **kw)


def _changed(env):
    return ledger.verify(root=env["root"], ledger_path=env["led"])["changed"]


def _harness_backup(env, data=ADMITTED):
    d = env["hist"] / "sess-1"
    d.mkdir(exist_ok=True)
    (d / "0123456789abcdef@v1").write_bytes(data)


def test_modified_only_restamp_is_reverted_from_harness_backup(env):
    edited = ADMITTED.replace(ADMITTED_DAY + b"T10:00:00Z", EDITED_DAY + b"T11:12:00Z")
    env["rec"].write_bytes(edited)
    _harness_backup(env)
    assert _changed(env) == [f"{NAME}.md"]
    r = _revert(env)
    assert r["ok"] and r["rc"] == 0, r
    assert env["rec"].read_bytes() == ADMITTED
    assert _changed(env) == []
    assert "file-history" in r["source"]
    backup = Path(r["backup"])
    assert backup.parent == env["root"] / "_reverted" and backup.suffix == ".bak"
    assert backup.read_bytes() == edited
    last = ledger._read(env["led"])[-1]
    assert last["op"] == "revert" and last["sha256"] == ledger._sha_file(env["rec"])
    assert ledger._chain_ok(ledger._read(env["led"]), 0)
    v = ledger.verify(root=env["root"], ledger_path=env["led"])
    assert v["unsealed"] == []


def test_body_edit_reverted_from_memory_git(env):
    if shutil.which("git") is None:
        pytest.skip("Git is required to check that revert restores the note body from its commit history")
    root = env["root"]
    g = ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=player", "-c", "core.autocrlf=false"]
    subprocess.run(g[:3] + ["init", "-q"], check=True, env=env["copy"].env, timeout=10)
    subprocess.run(g[:3] + ["config", "core.autocrlf", "false"], check=True, env=env["copy"].env, timeout=10)
    subprocess.run(g + ["add", f"{NAME}.md"], check=True, env=env["copy"].env, timeout=10)
    subprocess.run(g + ["commit", "-qm", "v1"], check=True, env=env["copy"].env, timeout=10)
    env["rec"].write_bytes(ADMITTED.replace("Café cards".encode(), "Café game cards".encode()))
    subprocess.run(g + ["commit", "-qam", "v2"], check=True, env=env["copy"].env, timeout=10)
    r = _revert(env)
    assert r["ok"], r
    assert r["source"].startswith("git ")
    assert env["rec"].read_bytes() == ADMITTED
    assert _changed(env) == []


def test_refuses_without_ledger_link(env):
    other = env["root"] / "feedback_unsealed.md"
    other.write_bytes(b"x")
    r = _revert(env, "feedback_unsealed")
    assert not r["ok"] and r["rc"] == 2
    assert "No ledger link" in r["message"]
    assert other.read_bytes() == b"x"


def test_refuses_source_with_other_sha(env):
    edited = ADMITTED + b"Extra card\r\n"
    env["rec"].write_bytes(edited)
    fake = env["tmp"] / "fake.md"
    fake.write_bytes(ADMITTED.replace(b"\r\n", b"\n"))
    n = len(ledger._read(env["led"]))
    r = _revert(env, source=fake)
    assert not r["ok"] and r["rc"] == 2
    assert "does not match link" in r["message"]
    assert env["rec"].read_bytes() == edited
    assert not (env["root"] / "_reverted").exists()
    assert len(ledger._read(env["led"])) == n


def test_explicit_source_accepted_when_sha_matches(env):
    env["rec"].write_bytes(b"Wrong tray")
    good = env["tmp"] / "copy.md"
    good.write_bytes(ADMITTED)
    r = _revert(env, source=good)
    assert r["ok"] and env["rec"].read_bytes() == ADMITTED


def test_refuses_when_no_source_found_and_names_what_was_checked(env):
    env["rec"].write_bytes(b"Edited cards")
    _harness_backup(env, b"Another copy")
    r = _revert(env)
    assert not r["ok"] and r["rc"] == 2
    assert "No source found" in r["message"] and "file-history: checked 1 backups, none matched" in r["message"]
    assert "Memory Git" in r["message"]
    assert env["rec"].read_bytes() == b"Edited cards"


def test_missing_history_dir_is_named(env):
    env["rec"].write_bytes(b"Edited cards")
    r = _revert(env, file_history=env["tmp"] / "missing-history")
    assert r["rc"] == 2 and "directory is missing" in r["message"]


def test_refuses_retired_record(env):
    ledger.seal(f"{NAME}.md", "retire", "Retire the cards", "tester", root=env["root"], ledger_path=env["led"])
    r = _revert(env)
    assert r["rc"] == 2 and "Revert cannot restore a removed note" in r["message"]


def test_refuses_on_broken_chain(env):
    env["rec"].write_bytes(b"Edited cards")
    _harness_backup(env)
    lines = env["led"].read_text(encoding="utf-8").splitlines()
    e = json.loads(lines[0])
    e["sha256"] = "0" * 64
    env["led"].write_text(json.dumps(e) + "\n", encoding="utf-8")
    r = _revert(env)
    assert r["rc"] == 2 and "The ledger chain is broken" in r["message"]
    assert env["rec"].read_bytes() == b"Edited cards"


def test_noop_when_already_equal(env):
    n = len(ledger._read(env["led"]))
    r = _revert(env)
    assert r["ok"] and r.get("noop")
    assert len(ledger._read(env["led"])) == n


def test_pending_path_refused(env):
    r = _revert(env, f"_pending/{NAME}.md")
    assert r["rc"] == 2 and "in quarantine" in r["message"]


def test_cli_dry_run_writes_nothing_then_real_run(env):
    edited = ADMITTED.replace(ADMITTED_DAY, EDITED_DAY)
    env["rec"].write_bytes(edited)
    _harness_backup(env)
    led_before = env["led"].read_bytes()
    base = ("revert", str(env["rec"]), "--file-history", str(env["hist"]))
    r = cli(env["copy"], *base, "--dry-run")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "dry-run" in r.stdout and "Nothing written." in r.stdout
    assert env["rec"].read_bytes() == edited
    assert env["led"].read_bytes() == led_before
    assert not (env["root"] / "_reverted").exists()
    r = cli(env["copy"], *base)
    assert r.returncode == 0, r.stdout + r.stderr
    assert env["rec"].read_bytes() == ADMITTED
    v = cli(env["copy"], "verify", "--brief")
    assert "changed without a link 0" in v.stdout, v.stdout


def test_a_note_held_by_another_program_is_a_refusal_without_leftovers(env, monkeypatch):
    edited = ADMITTED + b"More.\r\n"
    env["rec"].write_bytes(edited)
    _harness_backup(env)
    links = len(ledger._read(env["led"]))

    def held(source, destination):
        raise PermissionError("the note is open elsewhere")

    monkeypatch.setattr(revert.os, "replace", held)
    r = _revert(env)
    assert (r["ok"], r["rc"]) == (False, 2)
    assert "the note is open elsewhere" in r["message"] and "unchanged" in r["message"]
    assert env["rec"].read_bytes() == edited
    assert not list(env["root"].glob("*.tmp"))
    assert len(ledger._read(env["led"])) == links


def test_cli_refusal_rc2(env):
    r = cli(env["copy"], "revert", "feedback_nope")
    assert r.returncode == 2 and r.stdout.startswith("revert: ")
