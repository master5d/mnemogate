"""Keep owner-approved expiration exceptions for a bounded time."""
import argparse
import io
import json
import time
from datetime import date

import pytest

from mnemogate import cli, index as ix, ledger, session_ok

NAME = "feedback_hot_rule"
REASON = "Keep the card sorting rule"
NOW = time.mktime(date(2001, 11, 30).timetuple())


RECORD = """---
name: {n}
description: Sort the cards
metadata:
  index: "hot"
  section: "{section}"
  pos: "1"
  label: "{n}"
  type: feedback
  modified: {modified}T00:00:00.000Z
---

Use the tray.
"""


class Env:
    def __init__(self, tmp_path):
        self.root = tmp_path / "memory"
        (self.root / "_pending").mkdir(parents=True)
        (self.root / "MEMORY.md").write_text("# Memory Index\n", encoding="utf-8")
        (self.root / f"{NAME}.md").write_text(RECORD.format(n=NAME, section=ix.DEFAULT_SECTION["feedback"],
                                                           modified=date(2001, 8, 1)), encoding="utf-8")
        self.led = tmp_path / "led.jsonl"
        ledger.genesis(root=self.root, ledger_path=self.led)
        self.gold = tmp_path / "gold.jsonl"
        self.gold.write_text(json.dumps({"query": "q", "expected": ["other.md"]}) + "\n", encoding="utf-8")
        self.keeps = tmp_path / "baselines" / "memory-expire-keep.jsonl"
        self.store = tmp_path / "store"

    def expire(self, now=NOW):
        return [r["file"] for r in ix.expire(root=self.root, ledger_path=self.led, gold=str(self.gold), now=now,
                                             keep_path=self.keeps)]

    def keep(self, capsys, names=(NAME,), reason=REASON):
        ns = argparse.Namespace(action="keep", names=list(names), reason=reason, actor="tester", root=str(self.root),
                                ledger=str(self.led), template=None, gold=str(self.gold), days=None,
                                keeps=str(self.keeps))
        rc = cli.cmd_index(ns)
        return rc, capsys.readouterr().out

    def write_row(self, ts, authority):
        self.keeps.parent.mkdir(parents=True, exist_ok=True)
        row = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts)), "op": "keep", "name": NAME,
               "reason": REASON, "actor": "tester", "authority": authority}
        with open(self.keeps, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "s1")
    e = Env(tmp_path)
    monkeypatch.setattr(session_ok, "STORE", e.store)
    return e


def test_old_hot_feedback_without_opens_is_listed(env):
    assert env.expire() == [f"{NAME}.md"]


def test_owner_keep_hides_the_line_for_keep_days_then_it_returns(env):
    env.write_row(NOW - 86400, "owner-session")
    assert env.expire() == []
    assert env.expire(now=NOW + (ix.KEEP_DAYS + 1) * 86400) == [f"{NAME}.md"]


def test_keep_row_without_owner_word_does_not_count(env):
    env.write_row(NOW - 86400, "agent-asserted")
    assert env.expire() == [f"{NAME}.md"]


def test_cli_keep_refuses_a_missing_record(env, capsys):
    rc, out = env.keep(capsys, names=("feedback_nope",))
    assert rc == 2, out
    assert not env.keeps.exists()
