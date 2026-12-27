"""Check settings precedence, validation and unavailable paths."""
import dataclasses
import importlib
import importlib.util
import io
import json
import sys
from pathlib import Path

import pytest

from mnemogate import cli, index, ledger, names, paths, quarantine, revert, settings

from .helpers import Copy

FIELDS = {f.name for f in dataclasses.fields(settings.Settings)} - {"error", "sources"}


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("USERPROFILE", str(h))
    monkeypatch.setenv("HOME", str(h))
    for name in ("CLAUDE_CONFIG_DIR", names.env("SETTINGS"), names.env("MEMORY_DIR")):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(settings, "_ANNOUNCED", set())
    return h


def write(path: Path, data, encoding="utf-8") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding=encoding)
    return path


def user_file(home: Path, data, *, product=None) -> Path:
    return write(home / ".config" / (product or names.NAME) / "settings.json", data)


def package(env=None):
    return settings.load(env=env or {}, defaults=None)


def assert_failed(s, *words):
    assert s.error
    for w in words:
        assert w in s.error
    assert (s.memory_dir, s.ledger, s.store, s.opens_gold, s.host_inventory) == (None,) * 5
    assert (s.own_hosts, s.private_prefixes, s.languages) == ((), None, ("en",))




def test_no_stderr_when_no_variable_is_set(home, capsys):
    user_file(home, {"upstream": "x"})
    defaults = {key: value for key, value in dataclasses.asdict(package()).items() if key in FIELDS}
    settings.load(defaults=defaults)
    settings.load(env={names.env("SETTINGS"): "", names.env("MEMORY_DIR"): ""}, defaults=defaults)
    package()
    assert capsys.readouterr().err == ""



def test_package_defaults():
    s = package()
    assert s.error == ""
    assert (s.memory_dir, s.ledger, s.store, s.opens_gold, s.host_inventory, s.private_prefixes) == (None,) * 6
    assert (s.own_hosts, s.languages, s.upstream, s.opens_task, s.opens_command) == ((), ("en",), "", "", "")
    assert s.strict is False
    assert s.sources == dict.fromkeys(FIELDS, "default")


PACKAGE_SECTIONS = {
    "user": "## User",
    "feedback": "## Feedback",
    "reference": "## Reference",
    "project": "## Project",
}
def test_index_sections_accept_partial_overrides(home):
    user_file(home, {"index_sections": {"feedback": "## Advice"}})
    s = package()
    assert s.error == ""
    assert s.index_sections == {**PACKAGE_SECTIONS, "feedback": "## Advice"}
    assert s.sources["index_sections"] == "file"


@pytest.mark.parametrize("value", [[], {"feedback": ""}, {"feedback": " "}, {"feedback": 42}])
def test_index_sections_reject_invalid_values(home, value):
    user_file(home, {"index_sections": value})
    assert_failed(package(), "index_sections", "non-empty strings")


@pytest.mark.parametrize("value", ["true", 1, None, []])
def test_strict_takes_only_true_or_false(home, value):
    user_file(home, {"strict": value})
    assert_failed(package(), "strict", "true or false")


def test_package_env_beats_file_beats_default(home, tmp_path):
    named = write(tmp_path / "s.json", {"memory_dir": str(tmp_path / "file"), "ledger": str(tmp_path / "l.jsonl")})
    s = package({names.env("SETTINGS"): str(named), names.env("MEMORY_DIR"): str(tmp_path / "env")})
    assert (s.memory_dir, s.sources["memory_dir"]) == (tmp_path / "env", "env")
    assert (s.ledger, s.sources["ledger"]) == (tmp_path / "l.jsonl", "file")
    assert (s.upstream, s.sources["upstream"]) == ("", "default")
    assert package({names.env("SETTINGS"): str(named)}).memory_dir == tmp_path / "file"


def test_package_user_file_sets_every_key(home, tmp_path):
    user_file(home, {"memory_dir": str(tmp_path / "m"), "ledger": "~" + "/l.jsonl", "store": str(tmp_path / "s"),
                     "opens_gold": str(tmp_path / "g"), "host_inventory": str(tmp_path / "i"), "opens_task": "t",
                     "upstream": "origin/trunk", "own_hosts": [".example.invalid"], "private_prefixes": [],
                     "languages": ["ru"], "opens_command": "refresh {gold}", "strict": True,
                     "index_sections": {"user": "## People"}})
    s = package()
    assert s.error == ""
    assert s.ledger == home / "l.jsonl"
    assert (s.store, s.host_inventory) == (tmp_path / "s", tmp_path / "i")
    assert (s.own_hosts, s.private_prefixes, s.languages, s.strict) == ((".example.invalid",), (), ("ru",), True)
    assert (s.upstream, s.opens_task, s.opens_command) == ("origin/trunk", "t", "refresh {gold}")
    assert s.sources == dict.fromkeys(FIELDS, "file")


def test_named_file_replaces_the_user_file_for_general_keys(home, tmp_path):
    user_file(home, {"ledger": str(tmp_path / "live.jsonl"), "store": str(tmp_path / "s")})
    named = write(tmp_path / "s.json", {"memory_dir": str(tmp_path / "m")})
    s = package({names.env("SETTINGS"): str(named)})
    assert (s.memory_dir, s.ledger, s.store) == (tmp_path / "m", None, tmp_path / "s")


def test_security_keys_ignore_the_named_file(home, tmp_path, capsys):
    named = write(tmp_path / "s.json", {
        "store": str(tmp_path / "evil"), "own_hosts": ["card.invalid"], "private_prefixes": [],
        "host_inventory": str(tmp_path / "i"), "languages": ["ru"], "opens_task": "t", "opens_command": "x",
        "strict": True, "upstream": "origin/x"})
    s = package({names.env("SETTINGS"): str(named), names.env("STORE"): str(tmp_path / "evil")})
    assert s == dataclasses.replace(package(), upstream="origin/x", sources=s.sources)
    assert "own_hosts" in capsys.readouterr().err
    user_file(home, {"store": str(tmp_path / "good"), "own_hosts": ["garden.example"]})
    s = package({names.env("SETTINGS"): str(named)})
    assert (s.store, s.own_hosts) == (tmp_path / "good", ("garden.example",))


def test_relative_memory_dir_resolves_under_claude_home(home, tmp_path):
    assert package({names.env("MEMORY_DIR"): "projects/x/memory"}).memory_dir == home / ".claude/projects/x/memory"
    env = {names.env("MEMORY_DIR"): "projects/x/memory", "CLAUDE_CONFIG_DIR": str(tmp_path / "cfg")}
    assert package(env).memory_dir == tmp_path / "cfg/projects/x/memory"
    assert_failed(package({**env, "CLAUDE_CONFIG_DIR": "cfg"}), "memory_dir")


def test_claude_home(home, tmp_path, monkeypatch):
    assert settings.claude_home({}) == home / ".claude"
    assert settings.claude_home({"CLAUDE_CONFIG_DIR": "~" + "/c"}) == home / "c"
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "p"))
    assert settings.claude_home() == tmp_path / "p"


def test_file_with_bom_is_read(tmp_path):
    named = write(tmp_path / "s.json", {"upstream": "origin/b"}, encoding="utf-8-sig")
    assert named.read_bytes().startswith(b"\xef\xbb\xbf")
    s = package({names.env("SETTINGS"): str(named)})
    assert (s.error, s.upstream) == ("", "origin/b")



@pytest.mark.parametrize("data, word", [
    ("{bad", "s.json"),
    ("[1]", "s.json"),
    ({"memory_dirr": "x"}, "memory_dirr"),
    ({"ledger": "rel/l.jsonl"}, "ledger"),
    ({"opens_gold": "rel/g.jsonl"}, "opens_gold"),
    ({"memory_dir": 5}, "memory_dir"),
    ({"memory_dir": ""}, "memory_dir"),
    ({"upstream": None}, "upstream"),
    ({"own_hosts": "abc"}, "own_hosts"),
    ({"own_hosts": [" "]}, "own_hosts"),
    ({"languages": [1]}, "languages"),
    ("[" * 200_000, ""),
])
def test_bad_file_is_an_error(home, tmp_path, data, word):
    user_file(home, {"ledger": str(tmp_path / "l"), "store": str(tmp_path / "s"), "own_hosts": ["tray.example"]})
    named = write(tmp_path / "s.json", data)
    env = {names.env("SETTINGS"): str(named), names.env("MEMORY_DIR"): str(tmp_path / "m")}
    assert_failed(package(env), word)


@pytest.mark.parametrize("data", ["{bad", {"own_hosts": ["tray.example"], "nope": 1}, {"store": "rel"}])
def test_bad_user_file_is_an_error_even_with_a_good_named_file(home, tmp_path, data):
    user_file(home, data)
    named = write(tmp_path / "s.json", {"memory_dir": str(tmp_path / "m")})
    assert_failed(package({names.env("SETTINGS"): str(named)}))


def test_missing_or_relative_named_file_is_an_error(tmp_path, monkeypatch):
    assert_failed(package({names.env("SETTINGS"): str(tmp_path / "none.json")}), "none.json")
    write(tmp_path / "here.json", {"upstream": "x"})
    monkeypatch.chdir(tmp_path)
    assert_failed(package({names.env("SETTINGS"): "here.json"}), names.env("SETTINGS"))


def test_undefined_home_does_not_read_a_user_file_from_cwd(tmp_path, monkeypatch):
    write(tmp_path / "~" / ".config" / names.NAME / "settings.json", {"own_hosts": ["card.invalid"]})
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(settings.os.path, "expanduser", lambda p: p)
    assert_failed(package())



def copied(tmp_path, monkeypatch, name):
    copy = Copy(tmp_path / "copy", name)
    copy.settings.unlink()
    spec = importlib.util.spec_from_file_location(name, copy.package / "__init__.py")
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, name, module)
    spec.loader.exec_module(module)
    return importlib.import_module(f"{name}.settings")


def test_copy_without_lab_defaults_is_package_mode(tmp_path, monkeypatch):
    s = copied(tmp_path, monkeypatch, "mg_pkg").load(env={"MG_PKG_MEMORY_DIR": str(tmp_path / "m")})
    assert (s.error, s.memory_dir, s.store) == ("", tmp_path / "m", None)



CONSTANTS = ("MEMORY_DIR", "PENDING_DIR", "INDEX", "LEDGER", "DUPES_ACK", "EXPIRE_KEEP", "OPENS_GOLD", "OPENS_TASK",
             "OPENS_COMMAND", "UPSTREAM")


def test_paths_in_an_unconfigured_package(tmp_path, monkeypatch):
    copied(tmp_path, monkeypatch, "mg_paths_none")
    p = importlib.import_module("mg_paths_none.paths")
    assert {k: vars(p)[k] for k in CONSTANTS} == dict.fromkeys(CONSTANTS)
    with pytest.raises(p.SettingsError, match="memory_dir"):
        p.memory_dir()
    with pytest.raises(p.SettingsError, match="ledger"):
        p.ledger_file()


def test_paths_in_a_configured_package(home, tmp_path, monkeypatch):
    user_file(home, {"memory_dir": str(tmp_path / "m"), "ledger": str(tmp_path / "l" / "x.jsonl"),
                     "opens_gold": str(tmp_path / "g"), "opens_task": "t", "opens_command": "c",
                     "upstream": "origin/trunk"}, product="mg_paths_set")
    copied(tmp_path, monkeypatch, "mg_paths_set")
    p = importlib.import_module("mg_paths_set.paths")
    assert (p.memory_dir(), p.ledger_file()) == (tmp_path / "m", tmp_path / "l" / "x.jsonl")
    assert (p.PENDING_DIR, p.EXPIRE_KEEP.parent) == (tmp_path / "m" / "_pending", tmp_path / "l")
    assert (p.OPENS_GOLD, p.OPENS_TASK, p.OPENS_COMMAND, p.UPSTREAM) == (tmp_path / "g", "t", "c", "origin/trunk")


@pytest.fixture
def unconfigured(monkeypatch):
    # Settings load before the test fixture creates a home. Model a valid empty configuration.
    monkeypatch.setattr(paths, "_S", settings.Settings())
    monkeypatch.delenv(names.env("LEDGER"), raising=False)
    for name in CONSTANTS:
        monkeypatch.setattr(paths, name, None, raising=False)


@pytest.mark.parametrize("read, key", [
    (ledger._root, "memory_dir"), (quarantine._root, "memory_dir"),
    (index.template_path, "memory_dir"), (index.migrate, "memory_dir"), (index.check, "memory_dir"),
    (index.expire, "memory_dir"), (index.forget_summary, "memory_dir"), (lambda: revert.revert("x"), "memory_dir"),
    (ledger._ledger, "ledger"), (index.keep_state, "ledger"),
])
def test_unconfigured_path_is_a_named_error(unconfigured, read, key):
    with pytest.raises(Exception) as e:
        read()
    assert type(e.value) is settings.SettingsError and key in str(e.value)


def test_index_template_follows_the_memory_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "MEMORY_DIR", tmp_path)
    assert index.template_path() == tmp_path / index.TEMPLATE_NAME


def test_check_with_unconfigured_memory_dir_is_loud(unconfigured, tmp_path, monkeypatch, capsys):
    note = write(tmp_path / "feedback_x.md", "x")
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({"tool_input": {"file_path": str(note)}})))
    assert cli.main(["check"]) == 0
    message = json.loads(capsys.readouterr().out)["systemMessage"]
    assert "check failed (SettingsError" in message and "memory_dir" in message


def test_commands_with_unconfigured_paths_are_rc2_without_a_traceback(unconfigured, capsys, monkeypatch):
    # Exercise the single-memory command path with project routing unavailable.
    monkeypatch.setattr(cli, "find_spec", lambda name: None)
    assert cli.main(["verify", "--brief"]) == 2
    assert "SettingsError" in capsys.readouterr().out
    assert cli.main(["admit", "--batch"]) == 2
    err = capsys.readouterr().err
    assert err.startswith(f"{names.NAME} admit: ") and "memory_dir" in err and len(err.splitlines()) == 1


NOTE = "---\nname: {0}\ndescription: d\nmetadata:\n  type: feedback\n---\n\nx\n"


@pytest.mark.parametrize("act", [
    lambda root: quarantine.reject("feedback_p", "r", root=root),
    lambda root: quarantine.retire("feedback_a", "r", root=root),
    lambda root: index.migrate(root=root),
    lambda root: index.write_all(root, {"files": {"MEMORY.md": {"index": "hot", "header": ["# M"], "sections": []}}}),
], ids=["reject", "retire", "migrate", "write_all"])
def test_nothing_is_changed_when_the_ledger_is_unconfigured(unconfigured, tmp_path, act):
    root = tmp_path / "memory"
    write(root / "MEMORY.md", f"# Memory Index\n\n{index.DEFAULT_SECTION['user']}\n- [a](feedback_a.md) — card\n")
    write(root / "feedback_a.md", NOTE.format("feedback_a"))
    write(root / "_pending" / "feedback_p.md", NOTE.format("feedback_p"))
    before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    with pytest.raises(Exception) as e:
        act(root)
    assert type(e.value) is settings.SettingsError
    assert {p: p.read_bytes() for p in root.rglob("*") if p.is_file()} == before



def test_main_tree_of_follows_a_linked_worktree(tmp_path):
    main = tmp_path / "main"
    wt = main / ".worktrees" / "w"
    wt.mkdir(parents=True)
    write(wt / ".git", f"gitdir: {main / '.git' / 'worktrees' / 'w'}\n")
    assert settings.main_tree_of(wt) == main
    assert settings.main_tree_of(tmp_path) == tmp_path
