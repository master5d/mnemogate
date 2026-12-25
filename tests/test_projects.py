"""Exercise project routing in a disposable copy of the package."""

import json
import os
import subprocess

import pytest

from .helpers import Copy, cli, note, root, run


@pytest.fixture
def package(tmp_path):
    pkg = Copy(tmp_path, "mnemogate")
    pkg.settings.write_text('{"private_prefixes": []}', encoding="utf-8")
    pkg.client = pkg.home / "client"
    pkg.client.mkdir()
    pkg.env.update(CLAUDE_CONFIG_DIR=str(pkg.client), MNEMOGATE_LEDGER=str(pkg.ledger))
    return pkg


@pytest.mark.integration
def test_two_projects_have_separate_ledgers(package):
    keys = ("work tree é", "other")
    for key in keys:
        memory = root(package, key)
        memory.mkdir(parents=True)
        (memory / "MEMORY.md").write_text("# Memory Index\n", encoding="utf-8")
        path = note(memory, "feedback_same")
        result = cli(package, "check", code=0, event={
            "cwd": str(package.home / "worktree" / "subfolder"),
            "tool_input": {"file_path": str(path)},
        })
        assert result.stderr == ""
        assert "admitted automatically" in json.loads(result.stdout)["systemMessage"]
        ledger = package.settings.parent / "projects" / key / "ledger.jsonl"
        assert any(json.loads(line)["op"] == "admit" for line in ledger.read_text(encoding="utf-8").splitlines())
    assert not package.ledger.exists()
    combined = json.loads(cli(package, "verify", code=0).stdout)["projects"]
    assert set(combined) == set(keys)
    for key in keys:
        assert combined[key] == json.loads(cli(package, "report", "--project", key, code=0).stdout)
    lines = cli(package, "verify", "--brief", code=0).stdout.splitlines()
    assert len(lines) == 2
    assert all(any(line.startswith(f"{key}:") for line in lines) for key in keys)


@pytest.mark.integration
def test_selects_unique_note_and_refuses_ambiguity(package):
    for key in ("one", "two"):
        memory = root(package, key)
        memory.mkdir(parents=True)
        (memory / "MEMORY.md").write_text("# Memory Index\n", encoding="utf-8")
        cli(package, "genesis", "--project", key, code=0)
        note(memory / "_pending", "feedback_same", origin="owner")
    result = cli(package, "admit", "feedback_same", code=2)
    assert "one" in result.stderr and "two" in result.stderr
    for key in ("one", "two"):
        assert (root(package, key) / "_pending" / "feedback_same.md").is_file()
    cli(package, "reject", "feedback_same", "--reason", "Duplicate", "--project", "two", code=0)
    cli(package, "admit", "feedback_same", code=0)
    assert (root(package, "one") / "feedback_same.md").is_file()
    result = cli(package, "admit", "feedback_missing", code=2)
    assert "feedback_missing" in result.stderr
    for command in ("genesis", "review", "digest", "scan"):
        result = cli(package, command, code=2)
        assert "one" in result.stderr and "two" in result.stderr


@pytest.mark.integration
def test_seal_selects_the_root_record(package):
    first = root(package, "one")
    second = root(package, "two")
    record = note(first, "feedback_same")
    nested = note(second / "nested", "feedback_same")
    for key in ("one", "two"):
        cli(package, "genesis", "--project", key, code=0)
    for path in (record, nested):
        path.write_text(path.read_text(encoding="utf-8") + "Another sentence.\n", encoding="utf-8")
    cli(package, "seal", "feedback_same", "--reason", "Updated example", code=0)
    reports = json.loads(cli(package, "verify", code=0).stdout)["projects"]
    assert reports["one"]["changed"] == []
    assert reports["two"]["changed"] == ["nested/feedback_same.md"]
    note(second, "feedback_same")
    for command in ("retire", "seal"):
        result = cli(package, command, "feedback_same", "--reason", "Duplicate", code=2)
        assert "one" in result.stderr and "two" in result.stderr


def test_verify_keeps_missing_roots_and_matches_single_exit_code(package):
    memory = root(package, "gone")
    path = note(memory, "feedback_gone")
    cli(package, "genesis", "--project", "gone", code=0)
    path.unlink()
    memory.rmdir()
    report = json.loads(cli(package, "verify", code=0).stdout)["projects"]["gone"]
    assert report["missing"] == ["feedback_gone.md"]
    assert report["root_missing"] is True
    ledger = package.settings.parent / "projects" / "gone" / "ledger.jsonl"
    ledger.write_text("broken\n", encoding="utf-8")
    single = cli(package, "verify", "--project", "gone")
    combined = cli(package, "verify", code=single.returncode)
    assert json.loads(combined.stdout)["projects"]["gone"] == json.loads(single.stdout)
    assert not json.loads(single.stdout)["chain_ok"]


@pytest.mark.parametrize("contents", ["", "{bad", '{// comment\n"autoMemoryDirectory": "/tmp"}', "[]"])
def test_bad_client_settings_are_reported(package, contents):
    config = package.client / "settings.json"
    config.write_text(contents, encoding="utf-8")
    result = cli(package, "verify", code=2)
    assert str(config) in result.stderr
    assert not result.stdout


def test_explicit_root_bypasses_project_settings(package):
    (package.client / "settings.json").write_text("// comment", encoding="utf-8")
    note(package.root, "feedback_explicit")
    cli(package, "genesis", "--root", str(package.root), code=0)
    report = json.loads(cli(package, "verify", "--root", str(package.root), code=0).stdout)
    assert report["chain_ok"]
    assert "projects" not in report
    assert package.ledger.is_file()


def test_resolves_paths_and_reads_only_user_client_settings(package):
    memory = root(package, "work tree é")
    path = note(memory, "feedback_one")
    (memory / "nested").mkdir()
    outside = note(package.home, "feedback_outside")
    project_settings = package.package.parent / ".claude" / "settings.json"
    project_settings.parent.mkdir()
    project_settings.write_text(json.dumps({"autoMemoryDirectory": str(outside.parent)}), encoding="utf-8")
    run(package, "-c", """
import os
import sys
from pathlib import Path
from mnemogate import projects

path, outside = map(Path, sys.argv[1:])
root = path.parent
assert projects.root_of(str(root / 'nested' / '..' / path.name)) == root
assert projects.root_of(str(outside)) is None
assert projects.root_of(str(root / '..' / path.name)) is None
if os.name == 'nt':
    assert projects.root_of(str(path).swapcase()) == root
assert projects.key_of(root) == 'work tree é'
""", str(path), str(outside), code=0)


def test_custom_root_key_and_ledger(package):
    memory = package.home / "custom é"
    path = note(memory, "feedback_custom")
    (package.client / "settings.json").write_text(
        json.dumps({"autoMemoryDirectory": str(memory / ".." / memory.name)}), encoding="utf-8",
    )
    key = run(package, "-c", """
import hashlib
import os
import sys
from pathlib import Path
from mnemogate import projects

path = Path(sys.argv[1])
root = projects.root_of(str(path))
assert root == path.parent
key = 'custom-' + hashlib.sha256(os.path.normcase(str(root)).encode()).hexdigest()[:8]
assert projects.key_of(root) == key
assert projects.ledger_of(root) == Path.home() / '.config' / 'mnemogate' / 'projects' / key / 'ledger.jsonl'
print(key)
""", str(path), code=0).stdout.strip()
    cli(package, "genesis", "--project", key, code=0)
    assert key in json.loads(cli(package, "verify", code=0).stdout)["projects"]


def test_uses_the_most_specific_root_when_directories_overlap(package):
    memory = root(package, "stock")
    path = note(memory, "feedback_stock")
    config = package.client / "settings.json"
    for custom, expected in ((package.home, memory), (memory / "custom", memory / "custom")):
        config.write_text(json.dumps({"autoMemoryDirectory": str(custom)}), encoding="utf-8")
        target = path if expected == memory else note(expected, "feedback_custom")
        run(package, "-c", """
import sys
from pathlib import Path
from mnemogate import projects

assert projects.root_of(sys.argv[1]) == Path(sys.argv[2])
""", str(target), str(expected), code=0)


def test_directory_links_cannot_route_a_foreign_note_into_a_project(package):
    memory = root(package, "one")
    path = note(memory, "feedback_one")
    other = note(root(package, "two"), "feedback_other")
    external = note(package.home / "elsewhere", "feedback_external")
    links = [(memory / "other", other.parent), (memory / "external", external.parent),
             (package.home / "alias", memory)]
    for link, target in links:
        if os.name == "nt":
            import _winapi

            _winapi.CreateJunction(str(target), str(link))
        else:
            link.symlink_to(target, target_is_directory=True)
    run(package, "-c", """
import sys
from pathlib import Path
from mnemogate import projects

path, other, external, alias = sys.argv[1:]
assert projects.root_of(other) is None
assert projects.root_of(external) is None
assert projects.root_of(alias) == Path(path).parent
""", str(path), str(links[0][0] / other.name), str(links[1][0] / external.name),
        str(links[2][0] / path.name), code=0)


def test_first_quarantined_note_is_found_without_a_ledger(package):
    path = note(root(package, "fresh"), "feedback_web", origin="web")
    cli(package, "check", code=0, event={"tool_input": {"file_path": str(path)}})
    assert (path.parent / "_pending" / path.name).is_file()
    assert not (package.settings.parent / "projects" / "fresh" / "ledger.jsonl").exists()
    assert "--project" not in cli(package, "admit", "feedback_web").stderr
    result = cli(package, "reject", "feedback_web", "--reason", "Not needed")
    assert "No known project" not in result.stderr
    assert "quarantine 1" in cli(package, "verify", "--brief", code=0).stdout or result.returncode == 0


def test_verify_shows_quarantine_of_a_project_without_a_ledger(package):
    note(root(package, "fresh") / "_pending", "feedback_web", origin="web")
    note(root(package, "untouched"), "feedback_old")
    lines = cli(package, "verify", "--brief", code=0).stdout.splitlines()
    assert len(lines) == 1
    assert lines[0].startswith("fresh:") and "quarantine 1" in lines[0]


def test_a_ledger_without_a_root_is_refused(package):
    note(root(package, "one"), "feedback_one")
    result = cli(package, "genesis", "--project", "one", "--ledger", str(package.ledger), code=2)
    assert "--ledger" in result.stderr
    assert not package.ledger.exists()


@pytest.mark.integration
@pytest.mark.parametrize("command", [("admit",), ("retire", "--reason", "Old")])
def test_an_approval_counts_for_one_project_only(package, command):
    package.settings.write_text(json.dumps({"private_prefixes": [], "store": str(package.home / "approvals")}),
                                encoding="utf-8")
    verb, *options = command
    for key in ("one", "two"):
        memory = root(package, key)
        memory.mkdir(parents=True)
        (memory / "MEMORY.md").write_text("# Memory\n", encoding="utf-8")
        note(memory / "_pending" if verb == "admit" else memory, "feedback_same", origin="web")
        cli(package, "genesis", "--project", key, code=0)
    asked = cli(package, verb, "feedback_same", *options, "--project", "one", code=3)
    assert "one" in asked.stdout
    run(package, "-c", "from mnemogate import session_ok; "
        "assert session_ok.record_prompt('approve feedback_same') == [('feedback_same', 'yes')]", code=0)
    cli(package, verb, "feedback_same", *options, "--project", "two", code=3)
    cli(package, verb, "feedback_same", *options, "--project", "one", code=0)
