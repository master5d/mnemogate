"""Settings diagnostics and first-use commands use disposable profiles."""

import hashlib
import json
import os
import subprocess
import sys
from dataclasses import FrozenInstanceError
from pathlib import PurePosixPath, PureWindowsPath

import pytest

from mnemogate import detectors, settings
from .helpers import Copy, cli, note, run


def _client_stub(folder, version):
    if os.name == "nt":
        (folder / "claude.cmd").write_text(f"@echo {version}\n", encoding="ascii")
    else:
        command = folder / "claude"
        command.write_text(f"#!/bin/sh\nprintf '%s\\n' '{version}'\n", encoding="ascii")
        command.chmod(0o755)


@pytest.fixture
def installed(tmp_path):
    pkg = Copy(tmp_path, "mnemogate")
    pkg.client = pkg.home / "client"
    spool = tmp_path / "spool"
    spool.mkdir()
    _client_stub(tmp_path, "2.1.295 (Claude Code)")
    pkg.env.update(CLAUDE_CONFIG_DIR=str(pkg.client), PYTHONPATH=str(tmp_path),
                   PATH=str(tmp_path), TEMP=str(spool), TMP=str(spool), TMPDIR=str(spool),
                   PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="ascii")
    pkg.settings.unlink()
    cli(pkg, "install-hooks", "--client", "claude-code", code=0)
    return pkg, pkg.client / "settings.json", spool


def _doctor(pkg, path, *flags):
    return subprocess.run(
        [sys.executable, "-P", "-m", "mnemogate", "doctor", "--client", "claude-code",
         "--settings", str(path), *flags],
        cwd=pkg.home, env=pkg.env, capture_output=True, timeout=45,
    )


def _snapshot(folder):
    return {
        path.relative_to(folder).as_posix():
        (path.stat().st_size, hashlib.sha256(path.read_bytes()).hexdigest()) if path.is_file() else None
        for path in folder.rglob("*")
    }


def test_doctor_healthy_install_leaves_user_files_untouched(installed):
    pkg, path, spool = installed
    memory = pkg.client / "projects" / "café" / "memory"
    note(memory, "feedback_decoy")
    ledger = pkg.settings.parent / "projects" / "café" / "ledger.jsonl"
    ledger.parent.mkdir(parents=True)
    ledger.touch()
    note(pkg.client / "projects" / "other" / "memory", "feedback_other")
    store = pkg.settings.parent / "approvals"
    store.mkdir()
    (store / "decoy.json").write_bytes(b"{}")
    before = _snapshot(pkg.home)
    result = _doctor(pkg, path)
    assert result.returncode == 0, (result.stdout, result.stderr)
    lines = result.stdout.decode("utf-8").splitlines()
    assert lines[-1] == "ok verdict"
    assert any("café" in line and "unrecorded" in line and "note:" in line for line in lines)
    assert any("git init" in line and "note:" in line for line in lines)
    assert any("other" in line and "ledger" in line and "note:" in line for line in lines)
    assert _snapshot(pkg.home) == before
    assert list(spool.iterdir()) == []


@pytest.mark.integration
@pytest.mark.parametrize("problem", ["missing", "broken"])
def test_doctor_runs_other_events_after_bad_handler(installed, problem):
    pkg, path, spool = installed
    data = json.loads(path.read_bytes())
    if problem == "missing":
        del data["hooks"]["UserPromptSubmit"]
    else:
        data["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"] = str(spool / "missing-python")
    path.write_text(json.dumps(data), encoding="utf-8")
    result = _doctor(pkg, path, "--json")
    assert result.returncode == 1, (result.stdout, result.stderr)
    report = json.loads(result.stdout)
    assert report["verdict"] == "failed"
    checks = report["checks"]
    assert any(c["name"] == "UserPromptSubmit" and c["status"] == "failed"
               and (problem == "missing" or "missing-python" in c["detail"]) for c in checks)
    assert any(c["name"] == "PostToolUse" and c["status"] == "ok" and "quarantine" in c["detail"]
               for c in checks)
    assert list(spool.iterdir()) == []


@pytest.mark.integration
@pytest.mark.parametrize("contents", [None, b"{bad", b'{// comment\n}', b"[]"])
def test_doctor_invalid_client_settings_explain_client_exit(installed, contents):
    pkg, path, _ = installed
    if contents is None:
        path.unlink()
    else:
        path.write_bytes(contents)
    result = _doctor(pkg, path)
    assert result.returncode == 1
    assert b"exit 0" in result.stdout and b"no hook" in result.stdout


@pytest.mark.integration
@pytest.mark.parametrize(("version", "code"), [("2.1.294", 1), ("unknown", 3)])
def test_doctor_client_version(installed, version, code):
    pkg, path, _ = installed
    _client_stub(pkg.package.parent, version)
    result = _doctor(pkg, path)
    assert result.returncode == code, (result.stdout, result.stderr)
    assert b"client version" in result.stdout


@pytest.mark.integration
@pytest.mark.parametrize("field", ["matcher", "args", "timeout", "onFailure", "duplicate", "disableAllHooks"])
def test_doctor_rejects_changed_registration(installed, field):
    pkg, path, _ = installed
    data = json.loads(path.read_bytes())
    group = data["hooks"]["PreToolUse"][0]
    if field == "matcher":
        group[field] = "Bash"
    elif field == "duplicate":
        group["hooks"].extend(group["hooks"])
    elif field == "disableAllHooks":
        data[field] = True
    else:
        group["hooks"][0][field] = None
    path.write_text(json.dumps(data), encoding="utf-8")
    result = _doctor(pkg, path, "--json")
    assert result.returncode == 1, (result.stdout, result.stderr)
    assert any(c["name"] == ("client settings" if field == "disableAllHooks" else "PreToolUse")
               and c["status"] == "failed" for c in json.loads(result.stdout)["checks"])


@pytest.mark.integration
def test_doctor_project_override_is_local_to_cwd(installed):
    pkg, path, _ = installed
    sibling = pkg.home / "other-project" / ".claude"
    sibling.mkdir(parents=True)
    local = pkg.home / ".claude"
    local.mkdir()
    write_config(sibling / "settings.json", autoMemoryDirectory=str(sibling))
    result = _doctor(pkg, path)
    assert result.returncode == 0, (result.stdout, result.stderr)
    write_config(local / "settings.local.json", autoMemoryDirectory=str(local))
    result = _doctor(pkg, path, "--json")
    assert result.returncode == 3, (result.stdout, result.stderr)
    assert any(c["status"] == "not checked" and "settings.local.json" in c["detail"]
               for c in json.loads(result.stdout)["checks"])


def test_doctor_event_failures_leave_other_events_running(doctor, tmp_path, monkeypatch):
    from mnemogate import client_settings

    registrations = client_settings.handlers(sys.executable)
    ready = {event: groups[0]["hooks"][0] for event, groups in registrations.items()}
    ready["SessionStart"]["command"] = "older"
    def simulate(argv, **kwargs):
        if argv[0] == "older":
            return 0, b'{"version":"0.1.0"}', b""
        if "-c" in argv:
            return 0, b'{"version":"0.2.0"}', b""
        if argv[-1] == "post-tool-use":
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
        if argv[-1] == "pre-tool-use":
            return 7, b"", b""
        assert argv[-1] == "user-prompt-submit"
        return 0, b"", b""

    monkeypatch.setattr(doctor, "_execute", simulate)
    monkeypatch.setattr(doctor, "_package_version", lambda: "0.2.0")
    monkeypatch.setattr(doctor, "_client_version", lambda *_: doctor.Check("client version", "ok", "stub"))
    checks = {c.name: c for c in doctor._probe(ready, {}, tmp_path)}
    assert checks["SessionStart"].status == "failed"
    assert all(version in checks["SessionStart"].detail for version in ("0.1.0", "0.2.0"))
    assert checks["PostToolUse"].status == "failed" and "timed out" in checks["PostToolUse"].detail
    assert checks["PreToolUse"].status == "failed" and "got 7" in checks["PreToolUse"].detail
    assert checks["UserPromptSubmit"].status == "ok"


@pytest.fixture
def doctor():
    from mnemogate import doctor

    return doctor


@pytest.fixture
def config(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(home / "client"))
    monkeypatch.setattr(settings, "_lab_values", lambda: None)
    path = settings.user_settings_file()
    path.parent.mkdir(parents=True)
    return path


def write_config(config, **values):
    config.write_text(json.dumps(values), encoding="utf-8")


def named(doctor, key, env=None, **kwargs):
    return [check for check in doctor.settings_checks(env or {}, **kwargs) if check.name == key]


def test_check_is_frozen_and_rejects_unknown_status(doctor):
    check = doctor.Check("example", "ok", "detail")
    with pytest.raises(FrozenInstanceError):
        check.status = "failed"
    with pytest.raises(ValueError):
        doctor.Check("example", "unknown", "detail")


@pytest.mark.parametrize(("statuses", "code"), [
    ([], 3), (["ok"], 0), (["ok", "not checked"], 3),
    (["not checked", "failed", "ok"], 1),
])
def test_exit_code(doctor, statuses, code):
    assert doctor.exit_code([doctor.Check("example", status, "detail") for status in statuses]) == code


@pytest.mark.parametrize(("content", "reason"), [
    (None, "Settings file is missing"),
    ("directory", "Could not read settings file"),
    ("[", "Invalid JSON"),
    ('{"not_a_setting": []}', "Unknown keys"),
])
def test_bad_settings_leave_every_other_check_visible(doctor, config, content, reason):
    if content == "directory":
        config.mkdir()
    elif content is not None:
        config.write_text(content, encoding="utf-8")
    checks = {check.name: check for check in doctor.settings_checks({})}
    assert checks.keys() == {"settings", "store", "own_hosts", "private_prefixes", "memory_dir"}
    failure = checks.pop("settings")
    assert failure.status == "failed"
    assert reason in failure.detail and str(config) in failure.detail
    if content == "directory":
        assert settings.load({}).error in failure.detail
    assert all(check.status == "not checked" for check in checks.values())


def test_selected_settings_error_is_preserved(doctor, config, tmp_path):
    write_config(config, private_prefixes=[])
    selected = tmp_path / "selected.json"
    env = {settings.ENV_FILE: str(selected)}
    (check,) = named(doctor, "settings", env)
    assert check.status == "failed"
    assert settings.load(env).error in check.detail


def test_valid_settings_and_uncreated_store(doctor, config, tmp_path):
    store = tmp_path / "approvals"
    write_config(config, store=str(store), private_prefixes=[])
    before = config.read_bytes()
    checks = doctor.settings_checks({})
    assert checks and all(check.status == "ok" for check in checks)
    assert config.read_bytes() == before
    assert not store.exists()


@pytest.mark.parametrize("use_missing_parent", [False, True])
def test_invalid_store(doctor, config, tmp_path, use_missing_parent):
    store = tmp_path / "other-home" / "approvals"
    write_config(config, **({"store": str(store)} if use_missing_parent else {}))
    (check,) = named(doctor, "store")
    assert check.status == "failed"
    assert str(config) in check.detail and "store" in check.detail and "absolute" in check.detail
    if use_missing_parent:
        assert repr(str(store)) in check.detail


@pytest.mark.parametrize(("bad", "good", "target"), [
    ("https://garden.example", "garden.example", "garden.example"),
    ("garden.example/api", "garden.example", "garden.example"),
    ("garden.example:443", "garden.example", "garden.example"),
    ("user" + "@" + "garden.example", "garden.example", "garden.example"),
    ("203.0.113." + "0/24", "203.0.113." + "17", "203.0.113." + "17"),
    ("*.garden.example", ".garden.example", "sub.garden.example"),
    ("garden bed.example", "garden.example", "garden.example"),
])
def test_bad_host_and_its_replacement(doctor, config, monkeypatch, bad, good, target):
    monkeypatch.setattr(detectors, "_settings", lambda: settings.load({}))
    write_config(config, own_hosts=[bad])
    (check,) = named(doctor, "own_hosts")
    assert check.status == "failed"
    assert all(text in check.detail for text in (str(config), "own_hosts", bad))
    assert (good if bad.startswith("*") else "example" + ".org") in check.detail
    assert not detectors._outbound_lab_host(target, detectors._outbound_lab_hosts(None))
    write_config(config, own_hosts=[good])
    assert all(check.status == "ok" for check in named(doctor, "own_hosts"))
    assert detectors._outbound_lab_host(target, detectors._outbound_lab_hosts(None))


@pytest.mark.parametrize(("entry", "target"), [
    ("2001:" + "db8:" + ":a", "2001:" + "db8:" + ":a"), ("GARDEN.EXAMPLE", "garden.example"),
    ("garden.example.", "garden.example"), (".GARDEN.EXAMPLE.", "sub.garden.example"),
])
def test_valid_detector_host_forms(doctor, config, monkeypatch, entry, target):
    monkeypatch.setattr(detectors, "_settings", lambda: settings.load({}))
    write_config(config, own_hosts=[entry])
    (check,) = named(doctor, "own_hosts")
    assert check.status == "ok"
    assert detectors._outbound_lab_host(target, detectors._outbound_lab_hosts(None))


def test_every_invalid_host_is_reported(doctor, config):
    bad = ("user" + "@" + "garden.example", "garden.example/api")
    write_config(config, own_hosts=["garden.example", *bad])
    failures = [check.detail for check in named(doctor, "own_hosts") if check.status == "failed"]
    assert len(failures) == len(bad)
    assert all(any(entry in detail for detail in failures) for entry in bad)


def test_private_prefixes_must_be_declared(doctor, config):
    write_config(config)
    (check,) = named(doctor, "private_prefixes")
    assert check.status == "failed"
    assert str(config) in check.detail and "private_prefixes" in check.detail and "[]" in check.detail
    write_config(config, private_prefixes=[])
    (check,) = named(doctor, "private_prefixes")
    assert check.status == "ok"


def test_private_prefix_directory_available_or_missing(doctor, config, tmp_path):
    folder = tmp_path / "private"
    write_config(config, private_prefixes=[str(folder)])
    (check,) = named(doctor, "private_prefixes")
    assert check.status == "not checked"
    assert all(text in check.detail for text in (str(config), "private_prefixes", repr(str(folder))))
    folder.mkdir()
    (check,) = named(doctor, "private_prefixes")
    assert check.status == "ok"


def test_unreadable_private_prefix(doctor, config, tmp_path, monkeypatch):
    def denied(path):
        raise PermissionError("permission denied")

    write_config(config, private_prefixes=[str(tmp_path)])
    monkeypatch.setattr(doctor, "scandir", denied)
    (check,) = named(doctor, "private_prefixes")
    assert check.status == "not checked"
    assert "permission denied" in check.detail


def test_double_slash_has_platform_specific_meaning(doctor, config, monkeypatch):
    from contextlib import nullcontext

    monkeypatch.setattr(doctor, "scandir", lambda path: nullcontext())
    entry = "//server/share"
    write_config(config, private_prefixes=[entry])
    (check,) = named(doctor, "private_prefixes", path_rules=PurePosixPath)
    assert check.status == "failed"
    assert all(text in check.detail for text in (str(config), "private_prefixes", entry, "'/server/share'"))
    (check,) = named(doctor, "private_prefixes", path_rules=PureWindowsPath)
    assert check.status == "ok"


def test_missing_and_unset_memory_dir(doctor, config, tmp_path):
    folder = tmp_path / "memory"
    write_config(config, memory_dir=str(folder))
    (check,) = named(doctor, "memory_dir")
    assert check.status == "failed"
    assert all(text in check.detail for text in (str(config), "memory_dir", repr(str(folder))))
    folder.mkdir()
    (check,) = named(doctor, "memory_dir")
    assert check.status == "ok"
    write_config(config)
    (check,) = named(doctor, "memory_dir")
    assert check.status == "ok"
    assert "every project folder is guarded" in check.detail.lower()


def test_effective_memory_dir_uses_environment(doctor, config, tmp_path):
    selected = tmp_path / "selected.json"
    write_config(config, memory_dir=str(tmp_path / "missing"))
    write_config(selected, memory_dir=str(tmp_path))
    env = {settings.ENV_FILE: str(selected)}
    (check,) = named(doctor, "memory_dir", env)
    assert check.status == "ok"
    missing = str(tmp_path / "env-memory")
    env[settings.ENV_MEMORY_DIR] = missing
    (check,) = named(doctor, "memory_dir", env)
    assert check.status == "failed"
    assert settings.ENV_MEMORY_DIR in check.detail and repr(missing) in check.detail


def test_shipped_doctor_uses_the_package_profile(tmp_path):
    pkg = Copy(tmp_path, "mnemogate")
    pkg.env["CLAUDE_CONFIG_DIR"] = str(pkg.home / "client")
    store = pkg.home / "approvals"
    write_config(pkg.settings, store=str(store), private_prefixes=[])
    result = run(pkg, "-c", "from mnemogate.doctor import exit_code, settings_checks; "
                 "raise SystemExit(exit_code(settings_checks()))", code=0)
    assert not result.stdout and not result.stderr
    assert not store.exists()


@pytest.mark.integration
@pytest.mark.parametrize("command", [("retire",), ("index", "keep")])
@pytest.mark.parametrize("ledger_state", ["missing", "empty", "recorded"])
def test_first_use_before_approval(tmp_path, command, ledger_state):
    pkg = Copy(tmp_path, "mnemogate")
    pkg.env["CLAUDE_CONFIG_DIR"] = str(pkg.home / "client")
    store = pkg.home / "approvals"
    write_config(pkg.settings, memory_dir=str(pkg.root), ledger=str(pkg.ledger), store=str(store))
    existing = note(pkg.root, "feedback_existing")
    if ledger_state == "empty":
        pkg.ledger.touch()
    elif ledger_state == "recorded":
        cli(pkg, "genesis", code=0)
    result = cli(pkg, *command, existing.stem, "--reason", "Fixture note")
    if ledger_state == "recorded":
        assert result.returncode == 3, (result.stdout, result.stderr)
        assert (store / "requests.jsonl").is_file()
    else:
        assert result.returncode == 2, (result.stdout, result.stderr)
        (line,) = (result.stdout + result.stderr).splitlines()
        assert "no ledger" in line and "mnemogate genesis" in line
        assert not store.exists()
    assert existing.is_file()


@pytest.mark.integration
def test_doctor_report_on_many_projects_takes_three_lines(installed):
    pkg, path, _ = installed
    for i in range(12):
        memory = pkg.client / "projects" / f"project-{i:02}" / "memory"
        note(memory, "feedback_one")
        note(memory, "feedback_two")
        if i < 2:
            ledger = pkg.settings.parent / "projects" / f"project-{i:02}" / "ledger.jsonl"
            ledger.parent.mkdir(parents=True)
            ledger.touch()
    result = _doctor(pkg, path, "--json")
    assert result.returncode == 0, (result.stdout, result.stderr)
    notes = {c["name"]: c["detail"] for c in json.loads(result.stdout)["checks"] if c["detail"].startswith("note:")}
    lines = [c for c in json.loads(result.stdout)["checks"] if c["detail"].startswith("note:")]
    assert len(lines) == len(notes) == 3
    assert "24" in notes["unrecorded notes"] and "12 projects" in notes["unrecorded notes"]
    assert "10 projects" in notes["project ledger"] and "project-02" in notes["project ledger"]
    assert "2 ledgers" in notes["ledger git"] and "git init" in notes["ledger git"]


@pytest.mark.integration
def test_doctor_from_the_home_folder_knows_the_user_settings(installed):
    pkg, path, _ = installed
    pkg.env["CLAUDE_CONFIG_DIR"] = str(pkg.home / ".claude")
    memory = pkg.home / "own-memory"
    memory.mkdir()
    (pkg.home / ".claude").mkdir()
    write_config(pkg.home / ".claude" / "settings.json", autoMemoryDirectory=str(memory))
    result = _doctor(pkg, path, "--json")
    assert result.returncode == 0, (result.stdout, result.stderr)


@pytest.mark.integration
@pytest.mark.parametrize("destination", ["unset", "directory", "broken-parent"])
def test_doctor_reports_unusable_project_ledger(installed, destination):
    pkg, path, _ = installed
    values = {"memory_dir": str(pkg.root), "private_prefixes": [],
              "store": str(pkg.home / "approvals")}
    if destination == "directory":
        values["ledger"] = str(pkg.root)
    elif destination == "broken-parent":
        pkg.ledger.touch()
        values["ledger"] = str(pkg.ledger / "ledger.jsonl")
    write_config(pkg.settings, **values)
    result = _doctor(pkg, path, "--json")
    checks = json.loads(result.stdout)["checks"]
    assert result.returncode == 1, checks
    assert any(c["name"] == "project ledger" and c["status"] == "failed"
               and "ledger" in c["detail"] for c in checks)
