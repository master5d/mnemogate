"""Exercise hook registration using disposable client and package settings."""

import codecs
import copy
import json
import os
import stat
import sys
from pathlib import Path

import pytest

from mnemogate import names
from mnemogate.settings import SettingsError
from .helpers import Copy


@pytest.fixture
def client_settings():
    from mnemogate import client_settings

    return client_settings


@pytest.fixture
def cli(sandbox, monkeypatch):
    from mnemogate import cli, paths, settings

    # The command keeps its startup settings for the lifetime of the process.
    monkeypatch.setattr(paths, "_S", settings.load())
    return cli


@pytest.fixture(autouse=True)
def sandbox(tmp_path, monkeypatch):
    home = tmp_path / "home é"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(home / "client"))


def test_handlers(client_settings):
    python = "my Python é/python"
    specs = [
        ("PostToolUse", "Write|Edit|Bash|PowerShell", "post-tool-use"),
        ("PostToolUseFailure", "Bash|PowerShell", "post-tool-use"),
        ("SessionStart", None, "session-start"),
        ("UserPromptSubmit", None, "user-prompt-submit"),
        ("PreToolUse", "Bash|PowerShell|Write|Edit", "pre-tool-use"),
    ]
    expected = {}
    for event, matcher, verb in specs:
        handler = {"type": "command", "command": python, "timeout": 30,
                   "args": ["-P", "-m", names.NAME, "hook", verb]}
        if event == "PreToolUse":
            handler["onFailure"] = "block"
        group = {"matcher": matcher} if matcher is not None else {}
        expected[event] = [{**group, "hooks": [handler]}]
    assert client_settings.handlers(python) == expected


def test_launch_from_project_with_shadow_modules(client_settings, tmp_path):
    package = Copy(tmp_path / "release é", "mnemogate")
    project = tmp_path / "foreign project é"
    (project / "mnemogate").mkdir(parents=True)
    marker_code = "from pathlib import Path\nPath('shadow-ran').touch()\n"
    for shadow in (project / "mnemogate" / "__init__.py", project / "json.py"):
        shadow.write_text(marker_code, encoding="utf-8")
    # Put the copied distribution on the import path without exposing the project.
    package.env.update(PYTHONPATH=str(package.package.parent),
                       CLAUDE_CONFIG_DIR=str(package.home / "client"))
    handler = json.loads(package.run(
        sys.executable, "-c", "import json, sys; from mnemogate.client_settings import handlers; "
        "print(json.dumps(handlers(sys.executable)['SessionStart'][0]['hooks'][0]))",
    ))
    args = handler["args"]
    assert args == ["-P", "-m", "mnemogate", "hook", "session-start"]
    assert "usage: mnemogate" in package.run(handler["command"], *args[:3], "--help", cwd=project)
    assert not (project / "shadow-ran").exists()


def test_merge_and_remove_keep_foreign_structure(client_settings):
    older = {"type": "command", "command": "old python",
             "args": ["-m", names.NAME, "hook", "session-start"]}
    foreign = {"type": "command", "command": "foreign", "args": ["-m", names.NAME, "rpc", "hook"]}
    prompt = {"type": "prompt", "prompt": "é"}
    data = {
        "before": {"nested": ["é"]},
        "hooks": {
            "FutureEvent": [{"hooks": [older]}, {"hooks": [foreign, older, prompt]}],
            "SessionStart": [{"hooks": []}, {"matcher": "", "hooks": [older, prompt]}],
            "PreToolUse": [{"hooks": [older, older]}],
        },
        "after": True,
    }
    original = copy.deepcopy(data)
    ours = client_settings.handlers(sys.executable)
    merged = client_settings.merge(data, ours)
    assert data == original
    assert list(merged) == list(data)
    assert list(merged["hooks"])[:3] == list(data["hooks"])
    assert merged["hooks"]["FutureEvent"] == [{"hooks": [foreign, prompt]}]
    assert merged["hooks"]["SessionStart"] == [
        {"hooks": []}, {"matcher": "", "hooks": [prompt]}, *ours["SessionStart"],
    ]
    assert merged["hooks"]["PreToolUse"] == ours["PreToolUse"]
    assert client_settings.merge(merged, ours) == merged
    removed = client_settings.remove(data)
    assert client_settings.remove(merged) == removed
    assert client_settings.remove(data)["hooks"] == {
        "FutureEvent": [{"hooks": [foreign, prompt]}],
        "SessionStart": [{"hooks": []}, {"matcher": "", "hooks": [prompt]}],
    }


@pytest.mark.parametrize(("raw", "location"), [
    (b"{bad", "line 1"),
    (b'{"x": 1 // comment\n}', "line 1"),
    (b"[]", "object"),
    (b'{"x": NaN}', "NaN"),
    (b'{"x": 1, "x": 2}', "Duplicate JSON key"),
    (b'{"hooks": null}', "hooks"),
    (b'{"hooks": {"Other": {}}}', "Other"),
    (b'{"hooks": {"Other": [null]}}', "[0]"),
    (b'{"hooks": {"Other": [{}]}}', "[0].hooks"),
    (b'{"hooks": {"Other": [{"hooks": false}]}}', "[0].hooks"),
    (b'{"hooks": {"Other": [{"hooks": [true]}]}}', "[0].hooks[0]"),
    (b'{"x": "\xff"}', "UTF-8"),
])
def test_bad_client_settings_fail_closed(cli, client_settings, tmp_path, capsys, raw, location):
    path = tmp_path / "client é" / "settings.json"
    path.parent.mkdir()
    path.write_bytes(raw)
    with pytest.raises(SettingsError) as error:
        client_settings.load(path)
    assert str(path) in str(error.value)
    assert location in str(error.value)
    for verb in ("install-hooks", "uninstall-hooks"):
        assert cli.main([verb, "--client", "claude-code", "--settings", str(path)]) == 1
        err = capsys.readouterr().err
        assert str(path) in err and location in err
        assert path.read_bytes() == raw
        assert list(path.parent.iterdir()) == [path]
    assert not Path.home().exists()


def test_settings_bytes_permissions_and_symlink(client_settings, tmp_path, monkeypatch):
    target = tmp_path / "other folder" / "actual é.json"
    target.parent.mkdir()
    link = tmp_path / "settings.json"
    try:
        link.symlink_to(target.relative_to(tmp_path))
    except OSError as exc:
        if getattr(exc, "winerror", None) != 1314:
            raise
        # Exercise the resolved-target write on Windows without symlink privilege.
        link.write_bytes(b"link stand-in")
        resolve = type(link).resolve
        monkeypatch.setattr(type(link), "resolve", lambda p, **kw: target if p == link else resolve(p, **kw))
        read_path = target
    else:
        read_path = link
    original = codecs.BOM_UTF8 + '{"message": "caf\u00e9"}\r\n'.encode("utf-8")
    target.write_bytes(original)
    if os.name == "posix":
        target.chmod(0o640)
    assert client_settings.load(read_path) == {"message": "café"}
    assert client_settings.write(link, {"message": "café"}) is None
    assert target.read_bytes() == original
    first = client_settings.write(link, {"message": "thé"})
    intermediate = '{\n  "message": "thé"\n}\n'.encode("utf-8")
    assert target.read_bytes() == intermediate
    second = client_settings.write(link, {"message": "café"})
    assert link.is_symlink() if read_path == link else link.read_bytes() == b"link stand-in"
    assert first != second
    assert first.parent == second.parent == link.parent
    assert first.read_bytes() == original
    assert second.read_bytes() == intermediate
    assert target.read_bytes() == '{\n  "message": "café"\n}\n'.encode("utf-8")
    if os.name == "posix":
        assert stat.S_IMODE(target.stat().st_mode) == 0o640


def test_install_and_uninstall_cli(tmp_path):
    package = Copy(tmp_path / "release é", "mnemogate")
    package.env.update(CLAUDE_CONFIG_DIR=str(package.home / "client é"), PYTHONUTF8="1")
    package.settings.unlink()
    client = Path(package.env["CLAUDE_CONFIG_DIR"]) / "settings.json"
    install = ("install-hooks", "--client", "claude-code")
    uninstall = ("uninstall-hooks", "--client", "claude-code")
    assert "Would" in package.cli(*install, "--dry-run")
    assert not client.parent.exists()
    assert not package.settings.exists()
    assert "mnemogate doctor" in package.cli(*install)
    assert json.loads(package.settings.read_bytes()) == {
        "store": str(package.settings.parent / "approvals"), "private_prefixes": [],
    }
    assert not (package.settings.parent / "approvals").exists()
    installed = client.read_bytes()
    hooks = json.loads(installed)["hooks"]
    assert len(hooks) == 5
    assert hooks["PreToolUse"][0]["hooks"][0]["command"] == sys.executable
    assert "unchanged" in package.cli(*install)
    assert list(client.parent.iterdir()) == [client]
    assert client.read_bytes() == installed
    custom = b'{ "private_prefixes": ["custom"] }\n'
    package.settings.write_bytes(custom)
    assert "Would" in package.cli(*uninstall, "--dry-run")
    assert list(client.parent.iterdir()) == [client]
    assert client.read_bytes() == installed
    retired = package.cli(*uninstall)
    (backup,) = (p for p in client.parent.iterdir() if p != client)
    assert str(backup) in retired
    assert backup.read_bytes() == installed
    assert json.loads(client.read_bytes()) == {}
    package.cli(*install)
    assert package.settings.read_bytes() == custom


@pytest.mark.parametrize("data", [{}, {"theme": "dark"}, {"hooks": {"Stop": []}},
                                  {"hooks": {"PostToolUse": [{"hooks": [{"type": "command", "command": "x"}]}]}}])
def test_removal_leaves_what_was_there_before(client_settings, data):
    installed = client_settings.merge(data, client_settings.handlers(sys.executable))
    assert client_settings.remove(installed) == data


def test_merge_drops_an_event_that_only_an_older_version_used(client_settings):
    older = {"type": "command", "command": "old python", "args": ["-m", names.NAME, "hook", "session-start"]}
    ours = client_settings.handlers(sys.executable)
    assert client_settings.merge({"hooks": {"FutureEvent": [{"hooks": [older]}]}}, ours) == {"hooks": ours}


def test_client_replace_failure_preserves_bytes(cli, client_settings, tmp_path, monkeypatch, capsys):
    path = tmp_path / "different folder é" / "settings.json"
    path.parent.mkdir()
    original = b'{ "foreign": true }\n'
    path.write_bytes(original)

    def deny_replace(source, destination):
        assert destination == path
        bootstrap = Path.home() / ".config" / names.NAME / "settings.json"
        assert json.loads(bootstrap.read_bytes())["private_prefixes"] == []
        raise PermissionError("client file is locked")

    monkeypatch.setattr(client_settings.os, "replace", deny_replace)
    assert cli.main(["install-hooks", "--client", "claude-code", "--settings", str(path)]) == 1
    assert "client file is locked" in capsys.readouterr().err
    assert path.read_bytes() == original
    assert list(path.parent.iterdir()) == [path]


def test_reinstall_from_another_python(cli, client_settings, tmp_path, monkeypatch, capsys):
    path = tmp_path / "client é" / "settings.json"
    args = ["install-hooks", "--client", "claude-code", "--settings", str(path)]
    assert client_settings.load(path) == {}
    assert cli.main(args) == 0
    original = path.read_bytes()
    python = str(tmp_path / "another Python é" / "python")
    monkeypatch.setattr(sys, "executable", python)
    assert cli.main(args) == 0
    assert client_settings.load(path)["hooks"] == client_settings.handlers(python)
    (backup,) = (p for p in path.parent.iterdir() if p != path)
    assert backup.read_bytes() == original
    assert str(backup) in capsys.readouterr().out


def test_missing_uninstall_and_misspelled_flag(cli, tmp_path, capsys):
    path = tmp_path / "client é" / "settings.json"
    options = ["--client", "claude-code", "--settings", str(path)]
    assert cli.main(["uninstall-hooks", *options]) == 0
    assert "unchanged" in capsys.readouterr().out
    with pytest.raises(SystemExit) as error:
        cli.main(["install-hooks", *options, "--dry-ru"])
    assert error.value.code == 2
    assert not path.parent.exists()
    assert not Path.home().exists()


def test_concurrent_edit_is_kept(client_settings, tmp_path, monkeypatch):
    path = tmp_path / "settings.json"
    path.write_bytes(b'{"foreign": 1}')
    stage = client_settings._stage
    updated = b'{"foreign": 2}'

    def edit_during_backup(*args):
        staged = stage(*args)
        if staged.suffix == ".bak":
            path.write_bytes(updated)
        return staged

    monkeypatch.setattr(client_settings, "_stage", edit_during_backup)
    with pytest.raises(SettingsError, match="client settings changed"):
        client_settings.write(path, {"foreign": 1, "hooks": {}})
    assert path.read_bytes() == updated
    assert list(tmp_path.iterdir()) == [path]


def test_foreign_args_survive_install_and_uninstall(tmp_path):
    pkg = Copy(tmp_path, "mnemogate")
    pkg.env["CLAUDE_CONFIG_DIR"] = str(pkg.home / "client")
    client = pkg.home / "client" / "settings.json"
    client.parent.mkdir()
    signature = ["-m", "mnemogate", "hook"]
    foreign = [
        {"type": "command", "command": "garden", "args": ["--", *signature, "post-tool-use"]},
        {"type": "command", "command": "garden", "args": [*signature, "water"]},
        {"type": "command", "command": "garden", "args": [*signature, "post-tool-use", "cards"]},
    ]
    client.write_text(json.dumps({"hooks": {"PostToolUse": [{"hooks": foreign}]}}), encoding="utf-8")
    for action in ("install-hooks", "uninstall-hooks"):
        pkg.cli(action, "--client", "claude-code")
        assert json.loads(client.read_bytes())["hooks"]["PostToolUse"][0]["hooks"] == foreign
