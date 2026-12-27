"""Sample pending reviews reproducibly and record the sample in the ledger."""
import argparse
import json
from datetime import datetime, timedelta

import pytest

from mnemogate import cli, ledger, session_ok


@pytest.fixture(autouse=True)
def _one_session(monkeypatch, tmp_path):
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "s1")
    monkeypatch.setattr(session_ok, "STORE", tmp_path / "store")


def _link(led, op, path, authority, reason="r"):
    """Write an example ledger link with a note path."""
    prior = ledger._read(led)
    timestamp = datetime(2001, 2, 3) + timedelta(seconds=len(prior))
    e = {"seq": len(prior) + 1, "ts": timestamp.isoformat() + "Z", "path": path, "sha256": "",
         "prev": prior[-1]["link_hash"] if prior else "", "op": op, "reason": reason, "actor": "tester",
         "authority": authority}
    e["link_hash"] = ledger.link_hash(e)
    with open(led, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(e, ensure_ascii=False) + "\n")


def _ledger_with(tmp_path, names):
    led = tmp_path / "led.jsonl"
    for n in names:
        _link(led, "admit", f"{n}.md", "auto")
    return led


NAMES = [f"feedback_n{i:02d}" for i in range(20)]


def test_sample_is_reproducible_by_seed():
    a = ledger.sample_names(NAMES, 5, seed=42)
    assert a == ledger.sample_names(list(reversed(NAMES)), 5, seed=42)
    assert len(a) == 5 and set(a) <= set(NAMES)
    assert a != ledger.sample_names(NAMES, 5, seed=43)


def test_sample_larger_than_queue_returns_all():
    assert sorted(ledger.sample_names(NAMES[:3], 10, seed=1)) == sorted(NAMES[:3])


def test_digest_sample_prints_seed_rubric_and_n_names(tmp_path, capsys):
    led = _ledger_with(tmp_path, NAMES)
    args = argparse.Namespace(ledger=str(led), root=str(tmp_path / "memory"), sample=4, seed=7)
    assert cli.cmd_digest(args) == 0
    out = capsys.readouterr().out
    picked = ledger.sample_names(NAMES, 4, seed=7)
    assert "sample 4 of 20" in out and "seed 7" in out
    assert all(n in out for n in picked)
    assert sum(n in out for n in NAMES) == 4
    assert "Is the content correct?" in out and "Is the origin correct?" in out
    assert "review --sample 4 --seed 7" in out


def test_digest_json(tmp_path, capsys):
    led = _ledger_with(tmp_path, ["active", "retired"])
    (tmp_path / "active.md").write_text(
        "---\ndescription: Sort the cards\nmetadata:\n  type: feedback\n---\nUse the tray.\n", encoding="utf-8"
    )
    assert cli.main([
        "digest", "--json", "--ledger", str(led), "--root", str(tmp_path), "--sample", "5", "--seed", "7",
    ]) == 0
    out = capsys.readouterr()
    payload = json.loads(out.out)
    assert out.err == ""
    assert set(payload) == {"total", "sample", "seed", "rubric", "rows"}
    assert (payload["total"], payload["sample"], payload["seed"]) == (2, 2, 7)
    assert len(payload["rubric"]) == 3
    assert {row["name"]: row for row in payload["rows"]} == {
        "active": {"name": "active", "summary": "feedback — Sort the cards", "retired": False, "flags": []},
        "retired": {"name": "retired", "summary": "", "retired": True, "flags": []},
    }


def test_digest_without_sample_lists_everything(tmp_path, capsys):
    led = _ledger_with(tmp_path, NAMES[:3])
    args = argparse.Namespace(ledger=str(led), root=str(tmp_path / "memory"), sample=None, seed=None)
    assert cli.cmd_digest(args) == 0
    out = capsys.readouterr().out
    assert all(n in out for n in NAMES[:3]) and "sample" not in out


def test_review_refuses_unretired_error_before_asking_owner(tmp_path, capsys):
    led = _ledger_with(tmp_path, NAMES)
    args = argparse.Namespace(ledger=str(led), sample=4, seed=7, errors=NAMES[0])
    assert cli.cmd_review(args) == 2
    assert "retire" in capsys.readouterr().out
    assert session_ok.pending() == []


def test_review_sample_needs_seed(tmp_path, capsys):
    led = _ledger_with(tmp_path, NAMES)
    assert cli.cmd_review(argparse.Namespace(ledger=str(led), sample=4, seed=None, errors="")) == 2
    assert cli.cmd_review(argparse.Namespace(ledger=str(led), sample=None, seed=None,
                                                errors=NAMES[0])) == 2


def test_review_with_retired_error_records_sample_in_link(tmp_path, capsys, monkeypatch):
    led = _ledger_with(tmp_path, NAMES)
    _link(led, "retire", f"{NAMES[0]}.md", "owner-session", reason="Wrong tray label")
    args = argparse.Namespace(ledger=str(led), sample=4, seed=7, errors=NAMES[0])
    assert cli.cmd_review(args) == 3
    session_ok.record_prompt("approve review", session_id="s1")
    marked = []
    monkeypatch.setattr(cli.ledger, "mark", lambda op, reason, actor, ledger_path=None, extra=None: (
        marked.append((reason, extra)) or {"seq": 99}))
    assert cli.cmd_review(args) == 0
    reason, extra = marked[0]
    assert extra["authority"] == "owner-session"
    assert "sample" not in extra
    assert "sample 4" in reason and "seed 7" in reason and f"errors 1 ({NAMES[0]})" in reason
