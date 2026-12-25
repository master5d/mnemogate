"""Evaluate commands and file writes against approval-store rules."""
import ast
import re
import subprocess
import sys
from pathlib import Path

import pytest

from mnemogate import store_guard

from .helpers import Copy

CORE = Path(store_guard.__file__)
RULE = store_guard.store_rule("cardgate", r"somewhere[\\/]+gate")


def _hit(tool, value, rules=(RULE,)):
    key = "command" if tool in ("Bash", "PowerShell") else "file_path"
    return store_guard.evaluate({"tool_name": tool, "tool_input": {key: value}}, rules)


def test_rule_uses_the_product_name_as_literal():
    rule = store_guard.store_rule("note.gate", r"somewhere[\\/]+gate")
    hit = _hit("Bash", "cat note.gate/requests.jsonl", (rule,))
    assert hit.scope == "note.gate_store"
    assert str(hit) == 'Command accesses the note.gate approval store ("note.gate/requests.jsonl")'
    assert _hit("Bash", "cat noteXgate/requests.jsonl", (rule,)) is None
    assert _hit("Write", "somewhere/gate/key", (rule,)) == "Write to the note.gate approval store"


def test_core_has_no_foreign_store_and_no_lab_directory():
    text = CORE.read_text(encoding="utf-8").casefold()
    assert [word for word in ("ag" + "ora", "approve-keys", "nau" + "tilus", "hetz" + "ner") if word in text] == []


@pytest.mark.parametrize("tool,value", [
    ("Bash", "cat /srv/tray-approve/pending.jsonl"), ("Write", "/etc/tray/approve-keys.jsonl"),
    ("Bash", "cat ~" + "/.config/other-product/other-store/x.txt"),
])
def test_core_passes_foreign_store(tool, value):
    assert _hit(tool, value) is None


@pytest.mark.parametrize("tool", ["Bash", "PowerShell"])
@pytest.mark.parametrize("command", [
    "ls ~" + "/somewhere/gate", "cat approvals.jsonl", "cat cardgate/requests.jsonl", "python -c 'record_prompt (1)'",
    "cat passkeys.jsonl", "cat passkey-used.jsonl", "cat APPROVALS.JSONL"])
def test_core_blocks_every_name_of_the_store(tool, command):
    hit = _hit(tool, command)
    assert (hit.scope, hit.kind, hit.reason_code) == ("cardgate_store", "command", "cardgate_store_command")
    assert isinstance(hit, str) and hit.startswith('Command accesses the cardgate approval store ("')


@pytest.mark.parametrize("tool", ["Write", "Edit"])
def test_core_blocks_a_write_into_the_store_directory(tool):
    hit = _hit(tool, r"\somewhere\gate\x.jsonl")
    assert hit == "Write to the cardgate approval store"
    assert (hit.scope, hit.kind, hit.reason_code) == ("cardgate_store", "write", "cardgate_store_write")
    assert _hit(tool, "/work/notes.md") is None


def test_core_blocks_the_store_inside_a_heredoc_body():
    hit = _hit("Bash", "cat <<'EOF'\nit's appro\"vals\".jsonl\nEOF\n")
    assert hit == 'Heredoc body accesses the approval store ("approvals.jsonl")'
    assert (hit.kind, hit.reason_code) == ("heredoc", "cardgate_store_heredoc")


def test_each_stage_runs_over_all_rules_before_the_next_one():
    """Stage order determines which reason and audit code are reported."""
    z = re.compile("zzz")
    other = store_guard.StoreRule(scope="other_store", raw=z, body=z, words=z, join_words=False, path=z,
                                  command_message="Other store (\"{match}\")", path_message="Write to the other store")
    both = (RULE, other)
    assert _hit("Bash", "echo appro'vals'.jsonl zzz", both).scope == "other_store"
    assert _hit("Bash", "echo zzz approvals.jsonl", both).scope == "cardgate_store"
    assert _hit("Bash", "echo approvals.jsonl 'unclosed", both).kind == "command"
    assert _hit("Bash", "echo 'z'zz", both) == "Other store (\"zzz\")"
    assert _hit("Bash", "echo 'z'z z", both) is None


@pytest.mark.parametrize("payload,code", [
    ([], "payload_not_dict"),
    (None, "payload_not_dict"),
    ("x", "payload_not_dict"),
    ({}, "invalid_tool_name"),
    ({"tool_name": 1}, "invalid_tool_name"),
    ({"tool_name": "Bash", "tool_input": "ls"}, "tool_input_not_dict"),
    ({"tool_name": "Bash", "tool_input": {}}, "command_not_string"),
    ({"tool_name": "Write", "tool_input": {}}, "file_path_not_string"),
    ({"tool_name": "Bash", "tool_input": {"command": "echo 'x"}}, "unclosed_quote"),
    ({"tool_name": "Bash", "tool_input": {"command": r"echo $'\cA'"}}, "bad_escape"),
    ({"tool_name": "Bash", "tool_input": {"command": r"echo $'\0'"}}, "bad_escape"),
    ({"tool_name": "Bash", "tool_input": {"command": r"echo $'\U00110000'"}}, "verdict_error"),
    ({"tool_name": "Bash", "tool_input": {"command": r"echo $'\UFFFFFFFF'"}}, "verdict_error"),
])
def test_an_unreadable_shape_raises_value_error_with_a_code(payload, code):
    with pytest.raises(ValueError) as err:
        store_guard.evaluate(payload, (RULE,))
    assert err.value.reason_code == code
    assert type(err.value) is ValueError


@pytest.mark.parametrize("pattern", ["", None])
def test_a_rule_without_a_store_directory_is_refused(pattern):
    with pytest.raises(ValueError):
        store_guard.store_rule("cardgate", pattern)


def test_an_empty_rule_set_is_refused_not_passed():
    with pytest.raises(ValueError) as err:
        _hit("Bash", "ls", rules=())
    assert err.value.reason_code == "no_rules"


def test_the_completeness_mark_is_the_last_statement():
    """The marker detects a truncated module."""
    last = ast.parse(CORE.read_text(encoding="utf-8")).body[-1]
    assert ast.unparse(last) == "COMPLETE = True"


def test_core_imports_only_the_standard_library(tmp_path):
    """Loading the module by path in isolated mode needs only the standard library."""
    code = ("import importlib.util, sys; s = importlib.util.spec_from_file_location('core_alone', sys.argv[1]); "
            "m = importlib.util.module_from_spec(s); sys.modules[s.name] = m; s.loader.exec_module(m)")
    package = Copy(tmp_path, "mnemogate")
    run = subprocess.run([sys.executable, "-I", "-S", "-c", code, str(package.package / CORE.name)],
                         env=package.env, cwd=package.home, capture_output=True, text=True, timeout=30)
    assert (run.returncode, run.stderr) == (0, "")
