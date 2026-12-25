"""Sealing an edited note rechecks its flags and approval."""

import argparse
from datetime import date

import pytest

from mnemogate import cli as commands, ledger, names, quarantine, session_ok

from .helpers import Copy, cli


OWNER_MARK = "[" + "owner " + f"{date(2000, 2, 3)}" + "]"
OWNER_BODY = OWNER_MARK + " The owner decided to use the blue tray."
AGENT_BODY = "[" + "agent:tester] The divider may fit under the deck."


def note(name, origin, body):
    return (f"---\nname: {name}\ndescription: \"Example description {name}\"\nmetadata:\n  type: feedback\n  gate:\n"
            f"    origin: {origin}\n    status: verified\n    witness: \"{date(2000, 2, 3)} owner\"\n    lifetime: permanent\n"
            f"    flags: []\n---\n\n{body}\n")


class Mem:
    def __init__(self, tmp_path):
        self.root = tmp_path / "memory"
        (self.root / "_pending").mkdir(parents=True)
        (self.root / "MEMORY.md").write_text("# Memory Index\n", encoding="utf-8")
        self.led = tmp_path / "led.jsonl"
        self.store = tmp_path / "store"
        ledger.genesis(root=self.root, ledger_path=self.led)
        self.cli = commands

    def write(self, name, origin, body):
        p = self.root / f"{name}.md"
        p.write_bytes(note(name, origin, body).encode("utf-8"))
        return p

    def admitted(self, name, origin, body):
        p = self.write(name, origin, body)
        ledger.seal(p, "admit", "Admitted", "tester", root=self.root, ledger_path=self.led)
        return p

    def seal(self, rel, capsys, reason="Edited"):
        args = argparse.Namespace(path=rel, reason=reason, actor="tester", root=str(self.root), ledger=str(self.led))
        rc = self.cli.cmd_seal(args)
        return rc, capsys.readouterr().out

    def changed(self):
        return ledger.verify(root=self.root, ledger_path=self.led)["changed"]

    def last(self):
        return ledger._read(self.led)[-1]


@pytest.fixture
def mem(tmp_path, monkeypatch):
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "s1")
    m = Mem(tmp_path)
    monkeypatch.setattr(session_ok, "STORE", m.store)
    return m


@pytest.mark.parametrize("ok, reason, shown", [
    (False, None, " (Owner confirmation: owner denied code ab12; opened new request "),
    (False, "declined", " (declined)."),
    (None, None, "."),
    (None, "No reply was recorded", "."),
])
def test_seal_shows_refusal_from_state_not_text(mem, monkeypatch, capsys, ok, reason, shown):
    mem.admitted("feedback_t", "owner", OWNER_BODY)
    mem.write("feedback_t", "owner", OWNER_BODY + "\nThe owner wants the red cards on top.")
    monkeypatch.setattr(session_ok, "check", lambda name, bind=None: {"ok": ok, "code": "ab12", "prompt_sha256": None})
    if reason is not None:
        real = quarantine.seal_edit
        monkeypatch.setattr(quarantine, "seal_edit", lambda *a, **kw: {**real(*a, **kw), "reason": reason})
    rc, out = mem.seal("feedback_t.md", capsys)
    assert rc == 3, out
    assert out.startswith("seal: feedback_t.md NOT sealed — blocking flags owner-claim-unmarked" + shown), out
    assert "feedback_t.md" in mem.changed()


def test_the_owner_is_asked_about_this_exact_text(mem, monkeypatch, capsys):
    p = mem.admitted("feedback_b", "owner", OWNER_BODY)
    asked = []
    monkeypatch.setattr(session_ok, "check", lambda name, bind=None: asked.append(bind) or {
        "ok": None, "code": "ab12", "prompt_sha256": None})
    texts = []
    for ending in ("on top", "in the lid"):
        mem.write("feedback_b", "owner", f"{OWNER_BODY}\nThe owner wants the red cards {ending}.")
        assert mem.seal("feedback_b.md", capsys)[0] == 3
        texts.append(ledger._sha_file(p))
    assert asked == texts and len(set(texts)) == 2


def test_mixed_origin_edit_names_the_merge_rule(mem, capsys):
    mem.admitted("feedback_m", "owner", OWNER_BODY)
    mem.write("feedback_m", "owner", OWNER_BODY + "\n" + AGENT_BODY)
    rc, out = mem.seal("feedback_m.md", capsys)
    assert rc == 3
    assert "mixed-origin" in out and "origin agent:<name>" in out


def test_advisory_flag_is_printed_and_sealed(mem, capsys):
    mem.admitted("feedback_a", "agent:tester", AGENT_BODY)
    mem.write("feedback_a", "agent:tester", AGENT_BODY + "\nThe owner wants the red cards on top.")
    rc, out = mem.seal("feedback_a.md", capsys)
    assert rc == 0, out
    assert "advisory flags: owner-claim-unmarked" in out
    assert ledger.authority(mem.last()) == "legacy"
    assert session_ok.pending(store=mem.store) == []
    assert mem.changed() == []


def test_clean_edit_seals_as_before(mem, capsys):
    mem.admitted("feedback_c", "owner", OWNER_BODY)
    mem.write("feedback_c", "owner", OWNER_BODY + "\n" + OWNER_MARK + " The owner decided to move the divider.")
    rc, out = mem.seal("feedback_c.md", capsys)
    assert rc == 0, out
    assert out.startswith("link ")
    assert session_ok.pending(store=mem.store) == []


def test_unchanged_record_is_not_checked(mem, capsys):
    mem.admitted("feedback_old", "owner", "The owner decided to store the dice in the lid.\n" + AGENT_BODY)
    rc, out = mem.seal("feedback_old.md", capsys)
    assert rc == 0, out
    assert session_ok.pending(store=mem.store) == []


def test_secret_is_redacted_before_the_seal(mem, capsys):
    p = mem.admitted("feedback_k", "agent:tester", AGENT_BODY)
    mem.write("feedback_k", "agent:tester", AGENT_BODY + "\nkey " + "gh" + "p_" + "E" * 36)
    rc, out = mem.seal("feedback_k.md", capsys)
    assert rc == 0, out
    assert "<redacted:github>" in p.read_text(encoding="utf-8")
    assert mem.last()["sha256"] == ledger._sha_file(p)


def test_index_file_is_sealed_without_detectors(mem, capsys):
    idx = mem.root / "MEMORY.md"
    idx.write_text("# Memory Index\n\nThe owner decided to empty the tray.\n", encoding="utf-8")
    rc, out = mem.seal("MEMORY.md", capsys)
    assert rc == 0, out
    assert session_ok.pending(store=mem.store) == []


def test_without_channel_seal_refuses(mem):
    mem.admitted("feedback_n", "owner", OWNER_BODY)
    mem.write("feedback_n", "owner", OWNER_BODY + "\nThe owner wants the red cards on top.")
    r = quarantine.seal_edit("feedback_n.md", "Edited", root=mem.root, ledger_path=mem.led, confirm=None)
    assert not r["sealed"]
    assert r["blocking"] == ["owner-claim-unmarked"]
    assert "owner approval" in r["reason"]


def test_outside_root_is_still_one_line_rc2(mem, tmp_path, capsys):
    outside = tmp_path / "outside.md"
    outside.write_text("x\n", encoding="utf-8")
    rc, out = mem.seal(str(outside), capsys)
    assert rc == 2
    assert out.strip().startswith("seal:") and len(out.strip().splitlines()) == 1


def test_edit_hook_holds_what_seal_would_block(mem):
    p = mem.admitted("feedback_h", "owner", OWNER_BODY)
    before = p.read_bytes()
    mem.write("feedback_h", "owner", OWNER_BODY + "\nThe owner wants the red cards on top.")
    change = {"old": "", "new": "\nThe owner wants the red cards on top."}
    r = quarantine.intake(p, root=mem.root, ledger_path=mem.led, change=change)
    assert r["action"] == "held"
    assert r["blocking"] == ["owner-claim-unmarked"]
    assert p.read_bytes() == before and mem.changed() == []
    assert "flags: []" in (mem.root / "_pending" / "edits" / p.name).read_text(encoding="utf-8")


def test_edit_hook_is_quiet_on_unchanged_record(mem):
    p = mem.admitted("feedback_q", "owner", "The owner decided to store the dice in the lid.")
    r = quarantine.intake(p, root=mem.root, ledger_path=mem.led)
    assert r["action"] == "edited"
    assert r["blocking"] == [] and r["flags"] == []


def test_scan_is_read_only(mem, capsys):
    mem.admitted("feedback_x1", "owner", "The owner decided to store the dice in the lid.")
    mem.admitted("feedback_x2", "agent:tester", "The owner wants the red cards on top.")
    mem.admitted("feedback_x3", "owner", OWNER_BODY)
    def snapshot():
        return {path.relative_to(mem.root.parent): path.read_bytes()
                for path in mem.root.parent.rglob("*") if path.is_file()}

    before = snapshot()
    rc = mem.cli.cmd_scan(argparse.Namespace(names=[], root=str(mem.root), ledger=str(mem.led), limit=None))
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "feedback_x1" in out and "owner-claim-unmarked" in out
    assert "feedback_x2" not in out.split(f"{names.NAME} scan:")[0]
    assert "would get blocking flags after an edit 1" in out
    assert snapshot() == before
    assert session_ok.pending(store=mem.store) == []


def test_scan_runs_as_a_process(mem, tmp_path):
    mem.admitted("feedback_x1", "owner", "The owner decided to store the dice in the lid.")
    copy = Copy(tmp_path / "process", "mnemogate", root=mem.root, ledger=mem.led)
    result = cli(copy, "scan", "feedback_x1", code=0)
    assert "feedback_x1 · origin owner · blocking: owner-claim-unmarked" in result.stdout
    assert cli(copy, "scan", "feedback_nope").returncode == 2
