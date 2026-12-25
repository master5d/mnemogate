"""Check the origin vocabulary in both verify formats."""
import json
from datetime import date

import pytest

from mnemogate import cli, paths
from mnemogate.names import NAME
from .helpers import record as rec


@pytest.fixture
def memory(tmp_path, monkeypatch):
    root = tmp_path / "memory"
    root.mkdir()
    monkeypatch.setattr(paths, "OPENS_GOLD", tmp_path / "opens.jsonl")
    monkeypatch.setattr(paths, "EXPIRE_KEEP", tmp_path / "keeps.jsonl")
    monkeypatch.setattr(paths, "OPENS_TASK", None)
    return root


def verify(memory, capsys, *options):
    rc = cli.main(["verify", "--root", str(memory), "--ledger", str(memory.parent / "ledger.jsonl"), *options])
    assert rc == 0
    return capsys.readouterr().out


def test_zero_outside_vocabulary(memory, capsys):
    for i, origin in enumerate(("owner", "web", "neighbor-lab", "agent:café", "agent:unknown")):
        (memory / f"valid_{i}.md").write_text(rec(f"valid_{i}", origin), encoding="utf-8")
    for rel in ("MEMORY.md", "MEMORY-topic.md", "_pending/wait.md", "_retired/old.md"):
        file = memory / rel
        file.parent.mkdir(exist_ok=True)
        file.write_text(rec(file.stem, "free text"), encoding="utf-8")
    brief = verify(memory, capsys, "--brief")
    assert "chain ok" in brief
    assert "unknown origins" not in brief
    assert json.loads(verify(memory, capsys))["origin_outside_vocabulary"] == {}


def test_two_origins_report_names_and_truncate_values(memory, capsys):
    long_origin = "é" * 60 + "suffix"
    (memory / "first.md").write_text(rec("first", long_origin), encoding="utf-8")
    (memory / "second.md").write_text(
        "---\nmetadata:\n  gate:\n    origin: agent:two names\n---\n", encoding="utf-8"
    )
    assert "unknown origins 2" in verify(memory, capsys, "--brief")
    details = json.loads(verify(memory, capsys))
    assert details["origin_outside_vocabulary"] == {"first.md": "é" * 60, "second.md": "agent:two names"}


@pytest.mark.parametrize("mode", ["json", "brief_missing_gold", "brief_with_gold"])
def test_invalid_scalar_preserves_other_findings(memory, capsys, mode):
    (memory / "broken.md").write_text(rec("broken", r'"\U00110000"'), encoding="utf-8")
    stamp = date(2001, 1, 1).isoformat()
    other = rec("other", "from the scorecard", extra_gate=f'confirmed: "{stamp} owner"\n  witness: "{stamp} owner"')
    (memory / "other.md").write_text(other.replace("lifetime: permanent", "lifetime: quarter"), encoding="utf-8")

    if mode != "json":
        if mode == "brief_with_gold":
            paths.OPENS_GOLD.write_text("", encoding="utf-8")
        output = verify(memory, capsys, "--brief")
        assert "unsealed 2" in output
        assert "unknown origins 1" in output
        assert "confirmations older than 180 days 1" in output
        assert "unparsed records 1 (broken.md)" in output
        if mode == "brief_with_gold":
            assert f"expiration candidates 1 ({NAME} index expire)" in output
        else:
            assert "expiration candidates: not counted (record-open gold data missing" in output
    else:
        details = json.loads(verify(memory, capsys))
        assert details["unsealed"] == ["broken.md", "other.md"]
        assert details["origin_outside_vocabulary"] == {"other.md": "from the scorecard"}


def test_missing_and_unreadable_headers_keep_existing_signal(memory, capsys):
    records = {
        "bare.md": "Body without a header\n  origin: unknown\n".encode(),
        "unclosed.md": b"---\ngate:\n  origin: invalid\n",
        "tabbed.md": b"---\ngate:\n\torigin: invalid\n---\n",
        "undecodable.md": b"---\ngate:\n  origin: invalid\xff\n---\n",
    }
    for filename, data in records.items():
        (memory / filename).write_bytes(data)
    brief = verify(memory, capsys, "--brief")
    assert "unsealed 4" in brief
    assert "unknown origins" not in brief
    details = json.loads(verify(memory, capsys))
    assert details["unsealed"] == sorted(records)
    assert details["origin_outside_vocabulary"] == {}
