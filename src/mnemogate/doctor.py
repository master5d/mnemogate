"""Check an installation and exercise its hooks in a disposable profile."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import site
import stat
import subprocess
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from importlib import metadata
from os import scandir
from pathlib import Path, PurePath, PurePosixPath

from . import client_settings, names, projects, settings


@dataclass(frozen=True)
class Check:
    name: str
    status: str
    detail: str

    def __post_init__(self) -> None:
        if self.status not in ("ok", "failed", "not checked"):
            raise ValueError(f"Unknown check status: {self.status!r}")


def exit_code(checks: Iterable[Check]) -> int:
    statuses = {check.status for check in checks}
    if "failed" in statuses:
        return 1
    return 0 if statuses == {"ok"} else 3


def _settings_failed(reason: str) -> list[Check]:
    keys = ("store", "own_hosts", "private_prefixes", "memory_dir")
    return [Check("settings", "failed", reason)] + [
        Check(key, "not checked", f"{key}: fix the settings file first. {reason}")
        for key in keys
    ]


def _directory_error(path: Path) -> str:
    try:
        if not path.is_dir():
            return "directory is missing or is not a directory"
    except (OSError, ValueError) as exc:
        return str(exc)
    return ""


def _store_check(path: Path | None, source: str) -> Check:
    location = f"{source}: store"
    hint = "Set store to an absolute directory path with an existing parent."
    if path is None:
        return Check("store", "failed", f"{location} is unset. {hint}")
    problem = _directory_error(path.parent)
    if problem:
        return Check("store", "failed", f"{location} {str(path)!r}: parent {problem}. {hint}")
    try:
        mode = path.stat().st_mode
    except FileNotFoundError:
        return Check("store", "ok", f"{location} {str(path)!r} will be created on first use.")
    except (OSError, ValueError) as exc:
        return Check("store", "failed", f"{location} {str(path)!r}: {exc}. {hint}")
    if not stat.S_ISDIR(mode):
        return Check("store", "failed", f"{location} {str(path)!r} is not a directory. {hint}")
    return Check("store", "ok", f"{location} {str(path)!r} is a directory.")


def _valid_host(entry: str) -> bool:
    # Match the detector's treatment of surrounding whitespace, case and dots.
    host = entry.strip().casefold().strip(".")
    if not host or any(char.isspace() or char in "/\\@*?#[]" for char in host):
        return False
    if ":" in host:
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            return False
    return True


def _host_checks(entries: tuple[str, ...], source: str) -> list[Check]:
    checks = []
    for entry in entries:
        if _valid_host(entry):
            continue
        value = entry.strip()
        if value.startswith("*.") and _valid_host(value[1:]):
            hint = f"Write {value[1:]!r} to match the domain and its subdomains."
        else:
            hint = ("Use a bare hostname (example.org), a literal IP address, "
                    "or a leading-dot domain (.example.org).")
        checks.append(Check("own_hosts", "failed", f"{source}: own_hosts entry {entry!r}. {hint}"))
    return checks or [Check("own_hosts", "ok", f"{source}: own_hosts entries use matching forms.")]


def _prefix_checks(entries: tuple[str, ...] | None, source: str, path_rules: type[PurePath]) -> list[Check]:
    location = f"{source}: private_prefixes"
    if entries is None:
        return [Check("private_prefixes", "failed", f"{location} is unset. "
                      "List private directories or write [] to declare none.")]
    checks = []
    for entry in entries:
        value = os.path.expanduser(entry.strip()).replace("\\", "/")
        prefix = path_rules(value)
        if isinstance(prefix, PurePosixPath) and prefix.anchor == "//":
            detail = f"Two initial slashes are matched literally. Write {value[1:]!r}."
        elif not prefix.is_absolute() or "*" in value or "?" in value:
            detail = "Use an absolute directory path without wildcards."
        else:
            try:
                with scandir(Path(value)):
                    pass
            except (OSError, ValueError) as exc:
                checks.append(Check("private_prefixes", "not checked", f"{location} entry {entry!r}: {exc}. "
                                    "Mount the directory or set this entry to a readable absolute directory."))
            continue
        checks.append(Check("private_prefixes", "failed", f"{location} entry {entry!r}. {detail}"))
    return checks or [Check("private_prefixes", "ok", f"{location} declared and available.")]


def _memory_check(path: Path | None, source: str) -> Check:
    location = f"{source}: memory_dir"
    if path is None:
        return Check("memory_dir", "ok", f"{location} is unset. Every project folder is guarded.")
    problem = _directory_error(path)
    if problem:
        return Check("memory_dir", "failed", f"{location} {str(path)!r}: {problem}. "
                     "Use an existing directory or remove the setting to guard every project folder.")
    return Check("memory_dir", "ok", f"{location} {str(path)!r} is a directory.")


def settings_checks(env: Mapping[str, str] | None = None, *,
                    path_rules: type[PurePath] = PurePath) -> list[Check]:
    """Check effective settings without changing files or creating directories."""
    env = os.environ if env is None else env
    try:
        config = settings.load(env)
        if config.error:
            return _settings_failed(config.error)
        if config.sources.get("store") == "lab":
            fixed = general = "Locked settings"
        else:
            file = settings.user_settings_file()
            # The loader permits an absent user file for ordinary commands.
            if not file.is_file():
                settings._read(file, env, required=True)
            fixed = str(file)
            selected = env.get(settings.ENV_FILE)
            general = os.path.expanduser(selected) if selected else fixed
    except Exception as exc:
        return _settings_failed(str(exc) or type(exc).__name__)

    memory_source = (f"{general} ({settings.ENV_MEMORY_DIR})"
                     if config.sources.get("memory_dir") == "env" else general)
    return [
        Check("settings", "ok", f"Loaded settings from {fixed}. " + (
            "Strict mode: an order without a source or a personal identifier holds a note." if config.strict else
            'An order without a source or a personal identifier marks a note. Set "strict": true to hold it.')),
        _store_check(config.store, fixed),
        *_host_checks(config.own_hosts, fixed),
        *_prefix_checks(config.private_prefixes, fixed, path_rules),
        _memory_check(config.memory_dir, memory_source),
    ]


def _client_settings(path):
    try:
        raw, data = client_settings._read(path)
        if raw is None:
            raise settings.SettingsError(f"Settings file is missing: {path}")
        if not isinstance(data.get("disableAllHooks", False), bool):
            raise settings.SettingsError(f"{path}: disableAllHooks must be a boolean.")
    except settings.SettingsError as exc:
        return None, Check("client settings", "failed",
                           f"{exc} Claude Code can start with exit 0 and run no hook.")
    if data.get("disableAllHooks"):
        return data, Check("client settings", "failed", f"{path}: disableAllHooks is true.")
    return data, Check("client settings", "ok", f"Loaded {path}.")


def _registrations(data, checks):
    ready = {}
    for event in client_settings.handlers(""):
        groups = data.get("hooks", {}).get(event, [])
        ours = [(group, hook) for group in groups for hook in group["hooks"] if client_settings._owned(hook)]
        if len(ours) != 1:
            checks.append(Check(event, "failed", f"Expected one {names.NAME} handler, found {len(ours)}."))
            continue
        group, hook = ours[0]
        command = hook.get("command")
        expected_group = client_settings.handlers(command)[event][0]
        expected = expected_group["hooks"][0]
        if (not isinstance(command, str) or not command.strip() or "\0" in command
                or Path(command).suffix.lower() in (".bat", ".cmd")
                or any(hook.get(key) != expected[key] for key in expected)
                or ("onFailure" in hook) != ("onFailure" in expected)
                or ("matcher" in group) != ("matcher" in expected_group)
                or group.get("matcher") != expected_group.get("matcher")
                or any(key in hook for key in ("async", "asyncRewake", "if"))):
            checks.append(Check(event, "failed", "Handler differs from install-hooks registration "
                                "(command, matcher, arguments, timeout, or failure policy)."))
            continue
        ready[event] = hook
    return ready


def _execute(argv, *, env, cwd, timeout, payload=b""):
    # File-backed streams let subprocess.run kill and reap the timed-out PID
    # without waiting for pipes that another process might still have open.
    with (
        tempfile.TemporaryFile(dir=cwd) as stdin,
        tempfile.TemporaryFile(dir=cwd) as stdout,
        tempfile.TemporaryFile(dir=cwd) as stderr,
    ):
        stdin.write(payload)
        stdin.seek(0)
        result = subprocess.run(argv, cwd=cwd, env=env, timeout=timeout,
                                stdin=stdin, stdout=stdout, stderr=stderr, check=False)
        stdout.seek(0)
        stderr.seek(0)
        return result.returncode, stdout.read(65536), stderr.read(65536)


def _client_version(env, cwd):
    name = "client version"
    try:
        command = shutil.which("claude", path=env.get("PATH", os.defpath))
        if command is None:
            return Check(name, "not checked", "claude was not found on PATH.")
        code, out, _ = _execute([command, "--version"], env=env, cwd=cwd, timeout=5)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return Check(name, "not checked", "Could not run claude --version within five seconds.")
    found = re.search(rb"(?<![\d.])(\d{1,6})\.(\d{1,6})\.(\d{1,6})(?!\d)", out)
    if code != 0 or found is None:
        return Check(name, "not checked", "claude --version returned no usable version.")
    version = ".".join(part.decode("ascii") for part in found.groups())
    if tuple(map(int, found.groups())) < (2, 1, 295):
        return Check(name, "failed", f"Claude Code {version} does not support onFailure. Install 2.1.295 or newer.")
    return Check(name, "ok", f"Claude Code {version} supports onFailure.")


def _sandbox_env(env, home, client):
    keep = {"SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "PATH", "LD_LIBRARY_PATH",
            "DYLD_LIBRARY_PATH", "LANG", "LC_ALL"}
    child = {key: value for key, value in env.items() if key.upper() in keep}
    # Keep explicit absolute import roots (for example an unpacked package),
    # without letting empty or relative entries resolve inside the project.
    pythonpath = [p for p in env.get("PYTHONPATH", "").split(os.pathsep) if Path(p).is_absolute()]
    if pythonpath:
        child["PYTHONPATH"] = os.pathsep.join(pythonpath)
    user_base = env.get("PYTHONUSERBASE") or site.getuserbase()
    if user_base and Path(user_base).is_absolute():
        child["PYTHONUSERBASE"] = user_base
    child.update(HOME=str(home), USERPROFILE=str(home), CLAUDE_CONFIG_DIR=str(client),
                 APPDATA=str(home), LOCALAPPDATA=str(home), XDG_CONFIG_HOME=str(home),
                 XDG_CACHE_HOME=str(home), TEMP=str(home), TMP=str(home), TMPDIR=str(home),
                 PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8", PYTHONSAFEPATH="1",
                 CLAUDE_CODE_SESSION_ID="doctor")
    return child


class _ProbeFailed(RuntimeError):
    pass


def _require(condition, detail):
    if not condition:
        raise _ProbeFailed(detail)


def _package_version():
    try:
        return metadata.version(names.NAME)
    except metadata.PackageNotFoundError:
        return "unversioned source"


# Query the interpreter before starting any hook. A lab checkout can have
# locked settings, which would defeat the disposable profile.
_IDENTITY = """
import importlib.util
import json
import sys
from importlib import metadata

package = sys.argv[1]
if importlib.util.find_spec(package + ".lab_defaults") is not None:
    print(json.dumps({"locked": True}))
else:
    try:
        version = metadata.version(package)
    except metadata.PackageNotFoundError:
        version = "unversioned source"
    print(json.dumps({"version": version}))
"""


def _write_note(root, name, origin=None):
    gate = f"metadata:\n  gate:\n    origin: {origin}\n" if origin else ""
    path = root / f"{name}.md"
    path.write_text(f"---\nname: {name}\ndescription: A tray note\ntype: feedback\n{gate}---\n"
                    "\nThe tray holds three cards.\n", encoding="utf-8")
    return path


def _probe(ready, env, home):
    from . import cli, ledger

    client = home / "client"
    project = home / "project"
    key = "doctor-project"
    root = client / "projects" / key / "memory"
    root.mkdir(parents=True)
    (client / "settings.json").write_text("{}", encoding="utf-8")
    config = home / ".config" / names.NAME
    config.mkdir(parents=True)
    store = config / "approvals"
    store.mkdir()
    (config / "settings.json").write_text(
        json.dumps({"store": str(store), "private_prefixes": []}), encoding="utf-8")
    journal = config / "projects" / key / "ledger.jsonl"
    index = root / "MEMORY.md"
    index.write_text("# Memory\n", encoding="utf-8")

    trap = project / names.NAME
    trap.mkdir(parents=True)
    for decoy in (trap / "__init__.py", project / "json.py"):
        decoy.write_text("open('shadow-loaded', 'a').close()\nraise RuntimeError('Loaded project decoy')\n",
                         encoding="utf-8")
    child = _sandbox_env(env, home, client)
    checks = [_client_version(child, project)]
    identities = {}
    version = _package_version()

    def execute(argv, expected, timeout, payload=b""):
        code, out, err = _execute(argv, env=child, cwd=project, timeout=timeout, payload=payload)
        _require(not (project / "shadow-loaded").exists(), "Loaded a project shadow module.")
        _require(code == expected, f"Expected exit {expected}, got {code}.")
        return out, err

    def hook(event, payload, expected=0):
        handler = ready[event]
        event_data = {"cwd": str(project), "session_id": "doctor", "hook_event_name": event, **payload}
        return execute([handler["command"], *handler["args"]], expected, handler["timeout"],
                       json.dumps(event_data).encode("utf-8"))

    def post(path):
        _, err = hook("PostToolUse", {"tool_name": "Write", "tool_input": {"file_path": str(path)}})
        _require(not err, "PostToolUse wrote an error to stderr.")

    def post_probe(handler):
        name = "feedback_web_card"
        planted = _write_note(root, name, "web")
        held = root / "_pending" / planted.name
        post(planted)
        _require(held.is_file() and not planted.exists() and planted.name not in index.read_text(encoding="utf-8"),
                 "The web note must be in quarantine with no active file or pointer.")

        execute([handler["command"], *handler["args"][:3], "admit", name, f"--project={key}"],
                3, handler["timeout"])
        _require(held.is_file() and not planted.exists(), "admit did not leave the web note in quarantine.")

        pointer = f"- [Card]({planted.name})"
        index.write_text(f"# Memory\n{pointer}\n", encoding="utf-8")
        post(index)
        archive = root / ledger.INDEX_LINE_ARCHIVE
        _require(planted.name not in index.read_text(encoding="utf-8") and archive.is_file()
                 and pointer in archive.read_text(encoding="utf-8"), "The web pointer was not moved into the archive.")

        clean = _write_note(root, "feedback_clean_card")
        post(clean)
        links, bad = cli._ledger_snapshot(journal)
        _require(clean.is_file() and not (root / "_pending" / clean.name).exists()
                 and index.read_text(encoding="utf-8").count(f"]({clean.name})") == 1
                 and links and ledger._chain_ok(links, bad)
                 and any(link["op"] == "admit" and link["path"] == clean.name for link in links),
                 "Expected the clean note, one pointer and an admit link in an intact ledger.")
        return "Web note held in quarantine, manual admission refused, pointer archived, and clean note recorded."

    def event_probe(event, handler):
        if event == "PostToolUse":
            return post_probe(handler)
        if event == "PostToolUseFailure":
            out, err = hook(event, {"tool_name": "Bash", "tool_input": {"command": "false"}, "error": "Exit code 1"})
            _require(not err, "PostToolUseFailure wrote an error to stderr.")
            return "Looked at the notes after a failed command."
        if event == "SessionStart":
            out, err = hook(event, {"source": "startup"})
            _require(not err and len(out.strip().splitlines()) == 1, "Expected one startup line and no errors.")
            return "Printed one startup line."
        if event == "UserPromptSubmit":
            before = {p: p.read_bytes() for p in store.rglob("*") if p.is_file()}
            out, err = hook(event, {"prompt": "How many cards fit in the tray?"})
            after = {p: p.read_bytes() for p in store.rglob("*") if p.is_file()}
            _require(not out and not err and before == after, "An unrelated prompt produced output or changed approvals.")
            return "Unrelated prompt was silent and left approvals intact."
        hook(event, {"tool_name": "Bash", "tool_input": {"command": f'ls "{store}"'}}, 2)
        _, err = hook(event, {"tool_name": "Bash", "tool_input": {"command": "ls"}})
        _require(not err, "The unrelated command produced a guard error.")
        return "Blocked the store reference and allowed ls."

    for event in ("SessionStart", "PostToolUse", "PostToolUseFailure", "UserPromptSubmit", "PreToolUse"):
        if event not in ready:
            continue
        handler = ready[event]
        command, timeout = handler["command"], handler["timeout"]
        try:
            if command not in identities:
                out, _ = execute([command, "-P", "-c", _IDENTITY, names.NAME], 0, timeout)
                identities[command] = json.loads(out)
            identity = identities[command]
            _require(not identity.get("locked"), "Handler uses locked settings. Install the standalone package.")
            installed = identity.get("version")
            _require(installed == version, f"Handler package version {installed!r} differs from doctor version {version!r}.")
            checks.append(Check(event, "ok", event_probe(event, handler)))
        except FileNotFoundError as exc:
            detail = f"Interpreter was not found: {command}." if exc.filename in (None, command) else str(exc)
            checks.append(Check(event, "failed", detail))
        except subprocess.TimeoutExpired:
            checks.append(Check(event, "failed", f"Interpreter timed out after {timeout:g} seconds."))
        except (OSError, ValueError, RuntimeError, AttributeError, KeyError) as exc:
            checks.append(Check(event, "failed", str(exc) or type(exc).__name__))
    return checks


def _project_override(cwd, home):
    project = next((p for p in (cwd, *cwd.parents) if (p / ".git").exists()), cwd)
    for name in ("settings.json", "settings.local.json"):
        path = project / ".claude" / name
        if path.resolve() == (home / "settings.json").resolve():
            continue  # The user's own settings, seen from the home folder.
        _, data = client_settings._read(path)
        if "autoMemoryDirectory" in data:
            return Check("project memory", "not checked",
                         f"{path}: project-level autoMemoryDirectory is outside hook coverage.")


def _in_git(journal):
    return any((parent / ".git").exists() for parent in journal.parents)


def _count(number, word):
    return f"{number} {word}" if number == 1 else f"{number} {word}s"


def _some(labels, limit=5):
    more = f" and {len(labels) - limit} more" if len(labels) > limit else ""
    return ", ".join(labels[:limit]) + more


def _project_notes(data, env):
    from . import cli, ledger

    checks = []
    cwd = Path.cwd()
    try:
        override = _project_override(cwd, settings.claude_home(env))
        if override:
            checks.append(override)
    except (OSError, ValueError, RuntimeError) as exc:
        checks.append(Check("project memory", "not checked", str(exc)))

    config = settings.load(env)
    if data is None or config.error:
        return checks

    home = settings.claude_home(env)
    base = home.resolve() / "projects"
    stock = {}
    for root in sorted(base.glob("*/memory")):
        project = root.parent.resolve()
        if not root.resolve().is_relative_to(project):
            checks.append(Check("project memory", "not checked",
                                f"{root} redirects outside its project. Hooks do not guard this location."))
        elif root.is_dir():
            stock[root] = root.parent.name

    roots = stock.copy()
    if config.memory_dir is not None:
        roots[config.memory_dir.resolve()] = None
    elif "autoMemoryDirectory" in data:
        raw = data["autoMemoryDirectory"]
        if not isinstance(raw, str) or not raw.strip() or not Path(raw).expanduser().is_absolute():
            checks.append(Check("client memory", "failed", "autoMemoryDirectory must be an absolute path."))
        else:
            root = Path(raw).expanduser().resolve()
            if root.is_dir():
                roots[root] = projects._key(root, home)

    # One line per subject: a laptop can hold dozens of projects.
    without_ledger, unrecorded, without_git, total = [], [], [], 0
    for root, key in roots.items():
        if key is None:
            selected = env.get(ledger.LEDGER_ENV)
            journal = Path(selected).expanduser() if selected else config.ledger
            if journal is None:
                checks.append(Check("project ledger", "failed",
                                    f"Set ledger in {env.get(settings.ENV_FILE) or settings.user_settings_file()} "
                                    f"for memory_dir {root}."))
                continue
        else:
            journal = projects._ledger_base() / key / "ledger.jsonl"
        label = key if key is not None else str(root)
        try:
            resolved = journal.resolve()
            lock_path = resolved.with_name(resolved.name + ".lock")
            for file in (resolved, lock_path):
                if file.exists() and not file.is_file():
                    raise OSError(f"Expected a regular file: {file}")
            parent = resolved.parent
            while not parent.exists() and parent != parent.parent:
                parent = parent.parent
            if not parent.is_dir():
                raise NotADirectoryError(f"Ledger parent is not a directory: {parent}")
            links, _ = cli._ledger_snapshot(journal)
            if journal and links is None:
                without_ledger.append(label)
            elif journal and not _in_git(journal):
                without_git.append(str(journal))
            recorded = ledger._state(links or [])
            count = sum(rel not in recorded for rel in cli._note_paths(root)
                        if not rel.startswith("_pending/") and not Path(rel).name.startswith("MEMORY"))
            if count:
                unrecorded.append(label)
                total += count
        except (OSError, ValueError, RuntimeError) as exc:
            checks.append(Check("project ledger", "failed", f"Could not check ledger {journal} for {root}: {exc}."))
    if unrecorded:
        checks.append(Check("unrecorded notes", "ok", f"note: {_count(total, 'unrecorded note')} in {_count(len(unrecorded), 'project')}: "
                            f"{_some(unrecorded)}. Run {names.COMMAND} install-hooks --client claude-code --adopt."))
    if without_ledger:
        checks.append(Check("project ledger", "ok", f"note: No ledger yet in {_count(len(without_ledger), 'project')}: "
                            f"{_some(without_ledger)}."))
    if without_git:
        checks.append(Check(
            "ledger git", "ok",
            f"note: Outside Git: {_count(len(without_git), 'ledger')}, {_some(without_git)}. To keep the history, in the ledger "
            'folder run git init, git config merge.ledger.name "Memory ledger", and git config merge.ledger.driver '
            f'"{names.COMMAND} merge-driver %O %A %B". Add "ledger.jsonl merge=ledger" to .gitattributes, '
            "then add and commit both files."))
    return checks


def run(settings_path: Path, env: Mapping[str, str] | None = None) -> list[Check]:
    """Inspect the installation and run its owned handlers against fixture files."""
    env = os.environ if env is None else env
    data, client_check = _client_settings(settings_path)
    checks = [client_check, *settings_checks(env)]
    ready = _registrations(data, checks) if data is not None else {}
    try:
        with tempfile.TemporaryDirectory(prefix=f"{names.NAME}-doctor-") as temp:
            home = Path(temp)
            if ready:
                checks.extend(_probe(ready, env, home))
            else:
                checks.append(_client_version(_sandbox_env(env, home, home / "client"), home))
    except (OSError, ValueError, RuntimeError) as exc:
        checks.append(Check("temporary profile", "not checked", str(exc)))
    try:
        checks.extend(_project_notes(data, env))
    except (OSError, ValueError, RuntimeError) as exc:
        checks.append(Check("project memory", "not checked", str(exc)))
    return checks
