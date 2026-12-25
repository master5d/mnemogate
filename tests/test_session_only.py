"""Check that level B uses the owner's reply in the session.

An owner-session reply must support supersedes and review. Admission without an explicit flag
must also open a request in the session.
"""
import argparse

import pytest

from mnemogate import cli, ledger, quarantine, session_ok

_REC = ("---\nname: {name}\ndescription: d\nmetadata:\n  type: feedback\n  gate:\n"
        "    origin: {origin}\n    status: unverified\n    lifetime: permanent\n    flags: []\n{extra}---\n\nThe tray holds cards.\n")


@pytest.fixture(autouse=True)
def _one_session(monkeypatch, tmp_path):
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "s1")
    monkeypatch.setattr(session_ok, "STORE", tmp_path / "store")


def _memory(tmp_path):
    root = tmp_path / "memory"
    (root / "_pending").mkdir(parents=True)
    (root / "MEMORY.md").write_text("# Memory Index\n", encoding="utf-8")
    return root


def _approve_in_session(summary):
    return {"ok": True, "authority": "owner-session", "confirm_msg": "abc", "confirm_req": "K7Q2"}


def test_supersedes_applies_with_owner_session(tmp_path):
    root = _memory(tmp_path)
    led = tmp_path / "led.jsonl"
    (root / "feedback_old.md").write_text(_REC.format(name="feedback_old", origin="owner", extra=""),
                                          encoding="utf-8")
    (root / "_pending" / "feedback_new.md").write_text(
        _REC.format(name="feedback_new", origin="owner", extra="    supersedes: feedback_old\n"), encoding="utf-8")
    r = quarantine.admit("feedback_new", root=root, ledger_path=led, owner_word=True, confirm=_approve_in_session)
    assert r["admitted"], r
    body = (root / "feedback_new.md").read_text(encoding="utf-8")
    assert "Skipped supersedes" not in body


def test_owner_session_review_resets_counter():
    entries = [{"op": "admit", "path": "a.md", "authority": "agent-asserted", "ts": "t1"},
               {"op": "review", "ts": "t2", "authority": "owner-session"}]
    assert ledger.asserted_since_review(entries)["count"] == 0
    assert ledger.asserted_since_review(entries[:1] + [{"op": "review", "ts": "t2",
                                                        "authority": "owner-confirmed"}])["count"] == 0
    assert ledger.asserted_since_review(entries[:1] + [{"op": "review", "ts": "t2",
                                                        "authority": "mnemogate"}])["count"] == 1


def test_admit_without_flag_goes_to_session_channel(tmp_path, capsys):
    root = _memory(tmp_path)
    (root / "_pending" / "feedback_z.md").write_text(
        _REC.format(name="feedback_z", origin="agent:claude-code", extra=""), encoding="utf-8")
    args = argparse.Namespace(batch=False, all_owner=False, name="feedback_z", witness="", session=False,
                              root=str(root), ledger=str(tmp_path / "led.jsonl"))
    assert cli.cmd_admit(args) == 3
    assert f"{session_ok.approval_word()} feedback_z" in capsys.readouterr().out


def test_review_goes_through_session(tmp_path, capsys, monkeypatch):
    led = tmp_path / "led.jsonl"
    ledger.mark("admit", "Admit a card", "mnemogate", ledger_path=led, extra={"authority": "agent-asserted"})
    args = argparse.Namespace(ledger=str(led))
    assert cli.cmd_review(args) == 3
    out = capsys.readouterr().out
    assert f"{session_ok.approval_word()} review" in out
    open_rows = session_ok.pending()
    session_ok.record_prompt(f"{session_ok.approval_word()} review", session_id="s1")
    assert [r["name"] for r in open_rows] == ["review"]
    marked = []
    monkeypatch.setattr(cli.ledger, "mark", lambda op, reason, actor, ledger_path=None, extra=None: (
        marked.append(extra) or {"seq": 2}))
    assert cli.cmd_review(args) == 0
    assert marked and marked[0]["authority"] == "owner-session"
    assert cli.cmd_review(args) == 3
