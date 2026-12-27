"""Manage this package's hooks in a Claude Code settings file."""

import json
import os
import stat
import tempfile
from copy import deepcopy
from pathlib import Path

from . import names
from .settings import SettingsError, publish_new


def handlers(python: str) -> dict:
    events = (
        ("PostToolUse", "Write|Edit|Bash|PowerShell", "post-tool-use"),
        # A command with a non-zero exit code can still have written a note.
        ("PostToolUseFailure", "Bash|PowerShell", "post-tool-use"),
        ("SessionStart", None, "session-start"),
        ("UserPromptSubmit", None, "user-prompt-submit"),
        ("PreToolUse", "Bash|PowerShell|Write|Edit", "pre-tool-use"),
    )
    hooks = {}
    for event, matcher, verb in events:
        handler = {
            "type": "command", "command": python,
            "args": ["-P", "-m", names.NAME, "hook", verb], "timeout": 30,
        }
        if event == "PreToolUse":
            handler["onFailure"] = "block"
        group = {"matcher": matcher} if matcher is not None else {}
        group["hooks"] = [handler]
        hooks[event] = [group]
    return hooks


def _invalid_constant(value: str):
    raise ValueError(f"Invalid JSON constant {value}")


def _object(pairs) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key {key!r}")
        result[key] = value
    return result


def _expect(value, kind, path: Path, location: str) -> None:
    if not isinstance(value, kind):
        expected = "object" if kind is dict else "array"
        raise SettingsError(f"{path}: expected a JSON {expected} at {location}")


def _read(path: Path) -> tuple[bytes | None, dict]:
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return None, {}
    except OSError as exc:
        raise SettingsError(f"Could not read {path}: {exc}") from exc
    try:
        data = json.loads(raw.decode("utf-8-sig"), parse_constant=_invalid_constant, object_pairs_hook=_object)
    except UnicodeDecodeError as exc:
        raise SettingsError(f"{path}: invalid UTF-8 at byte {exc.start}") from exc
    except (ValueError, RecursionError) as exc:
        raise SettingsError(f"{path}: invalid JSON: {exc}") from exc

    _expect(data, dict, path, "the root")
    hooks = data.get("hooks", {})
    _expect(hooks, dict, path, "hooks")
    for event, groups in hooks.items():
        event_path = f"hooks.{event}"
        _expect(groups, list, path, event_path)
        for index, group in enumerate(groups):
            group_path = f"{event_path}[{index}]"
            _expect(group, dict, path, group_path)
            _expect(group.get("hooks"), list, path, f"{group_path}.hooks")
            for handler_index, handler in enumerate(group["hooks"]):
                _expect(handler, dict, path, f"{group_path}.hooks[{handler_index}]")
    return raw, data


def load(path: Path) -> dict:
    """Read an optional settings file and validate the hook containers."""
    return _read(path)[1]


def _owned(handler: dict) -> bool:
    args = handler.get("args")
    if not isinstance(args, list):
        return False
    if args[:1] == ["-P"]:
        args = args[1:]
    return (len(args) == 4 and args[:3] == ["-m", names.NAME, "hook"]
            and args[3] in ("post-tool-use", "session-start", "user-prompt-submit", "pre-tool-use"))


def _strip(data: dict) -> tuple[dict, list[str]]:
    """Drop only owned handlers and groups emptied by their removal. Name the events that this left empty."""
    result, emptied = deepcopy(data), []
    for event, groups in result.get("hooks", {}).items():
        retained = []
        for group in groups:
            before = group["hooks"]
            after = [handler for handler in before if not _owned(handler)]
            if after or not before:
                group["hooks"] = after
                retained.append(group)
        if groups and not retained:
            emptied.append(event)
        result["hooks"][event] = retained
    return result, emptied


def _prune(result: dict, emptied) -> dict:
    """Delete the emptied events, and the hooks section if nothing else is in it."""
    for event in emptied:
        del result["hooks"][event]
    if emptied and not result["hooks"]:
        del result["hooks"]
    return result


def remove(data: dict) -> dict:
    """Take the owned hooks out and leave the rest as it was before the installation."""
    return _prune(*_strip(data))


def merge(data: dict, ours: dict) -> dict:
    """Replace owned handlers and append fresh registrations after foreign groups."""
    result, emptied = _strip(data)
    hooks = result.setdefault("hooks", {})
    for event, groups in ours.items():
        hooks.setdefault(event, []).extend(deepcopy(groups))
    return _prune(result, [event for event in emptied if event not in ours])


def _encode(data: dict) -> bytes:
    return (json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode("utf-8")


def _stage(path: Path, payload: bytes, suffix: str, mode: int | None = None) -> Path:
    temp = tempfile.NamedTemporaryFile(dir=path.parent, prefix=f"{path.name}.", suffix=suffix, delete=False)
    staged = Path(temp.name)
    try:
        with temp:
            temp.write(payload)
        if mode is not None:
            staged.chmod(mode)
    except BaseException:
        staged.unlink(missing_ok=True)
        raise
    return staged


def write(path: Path, data: dict, *, expected: dict | None = None) -> Path | None:
    """Back up the original bytes and atomically replace the resolved target."""
    target = path.resolve()
    raw, previous = _read(target)
    if expected is not None and previous != expected:
        raise SettingsError(f"{path}: client settings changed during the operation. Retry the command.")
    if raw is not None and json.dumps(previous, sort_keys=True) == json.dumps(data, sort_keys=True):
        return None
    payload = _encode(data)
    mode = stat.S_IMODE(target.stat().st_mode) if raw is not None and os.name == "posix" else None
    target.parent.mkdir(parents=True, exist_ok=True)
    staged = _stage(target, payload, ".tmp", mode)
    backup = None
    try:
        if raw is not None:
            backup = _stage(path, raw, ".bak")
        if path.resolve() != target or _read(target)[0] != raw:
            raise SettingsError(f"{path}: client settings changed during the operation. Retry the command.")
        os.replace(staged, target)
    except BaseException:
        if backup is not None:
            backup.unlink(missing_ok=True)
        raise
    finally:
        staged.unlink(missing_ok=True)
    return backup


def bootstrap(path: Path) -> bool:
    """Publish complete package defaults only if the user file is still absent."""
    try:
        path.lstat()
        return False
    except FileNotFoundError:
        pass
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {"store": str(path.parent / "approvals"), "private_prefixes": []}
    staged = _stage(path, _encode(data), ".tmp")
    try:
        publish_new(staged, path)
    except FileExistsError:
        return False
    finally:
        staged.unlink(missing_ok=True)
    return True
