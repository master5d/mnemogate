"""Load gate settings without caching the result.

The lab locks every key to prevent hook environment variables from silently
disabling checks. Package mode uses environment, file, then default values.

Read owner approval settings (store, own_hosts, private_prefixes, host_inventory,
languages, and strict) from the fixed user file. An agent could redirect an approval
store chosen through the environment. The ledger handles its environment override at
call time.
"""
from __future__ import annotations

import importlib
import importlib.util
import json
import os
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from pathlib import Path

from . import names

ENV_FILE = names.env("SETTINGS")
ENV_MEMORY_DIR = names.env("MEMORY_DIR")
# Only these keys can come from the selected settings file.
GENERAL_KEYS = frozenset({"memory_dir", "ledger", "opens_gold", "upstream", "index_sections"})
_PATH_KEYS = frozenset({"memory_dir", "ledger", "store", "opens_gold", "host_inventory"})
_TUPLE_KEYS = frozenset({"own_hosts", "private_prefixes", "languages"})
_DEFAULT_INDEX_SECTIONS = {
    "user": "## User",
    "feedback": "## Feedback",
    "reference": "## Reference",
    "project": "## Project",
}
_DISCOVER = object()
_ANNOUNCED: set[str] = set()


class SettingsError(RuntimeError):
    """Settings could not be read or a required path is missing."""


def publish_new(staged: Path, target: Path) -> None:
    """Publish a complete staged file. Raise FileExistsError instead of replacing an existing target."""
    try:
        os.link(staged, target)
        return
    except FileExistsError:
        raise
    except OSError:
        pass  # exFAT and some network drives have no hard links.
    if os.name == "nt":
        os.rename(staged, target)  # On Windows a rename never replaces the target.
    else:
        _copy_new(staged, target)


def _copy_new(staged: Path, target: Path) -> None:
    """Copy to a file that must not exist. A rename would replace it. A reader can see the copy while it grows."""
    copy = open(target, "xb")
    try:
        with copy:
            copy.write(Path(staged).read_bytes())
            copy.flush()
            os.fsync(copy.fileno())
    except BaseException:
        os.unlink(target)
        raise


@dataclass(frozen=True)
class Settings:
    memory_dir: Path | None = None
    ledger: Path | None = None
    store: Path | None = None
    opens_gold: Path | None = None
    host_inventory: Path | None = None
    opens_task: str = ""
    opens_command: str = ""   # Refresh hint. {gold} stands for the opens_gold path.
    upstream: str = ""
    own_hosts: tuple[str, ...] = ()
    languages: tuple[str, ...] = ("en",)
    strict: bool = False   # Hold orders without a source and personal identifiers instead of marking them.
    private_prefixes: tuple[str, ...] | None = None   # None means undeclared zones. () declares no zones.
    sources: dict[str, str] = field(default_factory=dict)   # Per-key source
    error: str = ""
    index_sections: dict[str, str] = field(default_factory=_DEFAULT_INDEX_SECTIONS.copy)


KEYS = frozenset(f.name for f in fields(Settings)) - {"sources", "error"}


def main_tree_of(repo: Path) -> Path:
    """Resolve a linked worktree to its main tree so both use the same ledger."""
    dotgit = repo / ".git"
    try:
        if dotgit.is_file():
            line = dotgit.read_text(encoding="utf-8").strip()
            if line.startswith("gitdir:"):
                gitdir = Path(line.split(":", 1)[1].strip())
                if not gitdir.is_absolute():
                    gitdir = (repo / gitdir).resolve()
                parts = gitdir.parts
                if ".git" in parts:
                    return Path(*parts[:parts.index(".git")])
    except OSError:
        pass
    return repo


def claude_home(env=None) -> Path:
    env = os.environ if env is None else env
    return Path(os.path.expanduser(env.get("CLAUDE_CONFIG_DIR") or "~/.claude"))


def user_settings_file() -> Path:
    return Path(os.path.expanduser("~")) / ".config" / names.NAME / "settings.json"


def load(env=None, defaults=_DISCOVER) -> Settings:
    """Return errors in Settings.error so imports work and hooks can report the cause.

    Pass a mapping to lock lab settings, or None for package mode.
    """
    env = os.environ if env is None else env
    try:
        if defaults is _DISCOVER:
            defaults = _lab_values()
        return _package(env) if defaults is None else _lab(defaults, env)
    except Exception as e:
        text = str(e) if isinstance(e, SettingsError) else f"{type(e).__name__}: {e}"
        return Settings(sources=dict.fromkeys(KEYS, "default"), error=text or type(e).__name__)


def _lab_values():
    """Use package mode if lab defaults are absent. Report broken lab defaults."""
    try:
        name = f"{__package__}.lab_defaults"
        if importlib.util.find_spec(name) is None:
            return None
        values = importlib.import_module(name).values()
        if not isinstance(values, Mapping):
            raise TypeError("values() must return a mapping")
        return values
    except Exception as e:
        raise SettingsError(f"Could not load lab_defaults: {type(e).__name__}: {e}") from e


def _lab(values, env) -> Settings:
    if set(values) != KEYS:
        raise SettingsError(f"lab_defaults: keys do not match the schema: {sorted(set(values) ^ KEYS)}")
    _announce([n for n in (ENV_FILE, ENV_MEMORY_DIR) if env.get(n)],
              "ignored because lab settings are locked")
    sections = _value("index_sections", values["index_sections"], env, "lab_defaults")
    return Settings(**{**values, "index_sections": sections}, sources=dict.fromkeys(KEYS, "lab"))


def _package(env) -> Settings:
    fixed = user_settings_file()
    if not fixed.is_absolute():   # Reject an undefined home to avoid reading settings from the working directory.
        raise SettingsError(f"Home directory is undefined: {fixed}")
    user = _read(fixed, env, required=False)
    general = user
    named = env.get(ENV_FILE)
    if named:
        path = Path(os.path.expanduser(named))
        if not path.is_absolute():
            raise SettingsError(f"{ENV_FILE}: use an absolute path instead of {named!r}")
        # Replace general settings so a sandbox cannot inherit the live ledger.
        general = _read(path, env, required=True)
        _announce([k for k in sorted(set(general) - GENERAL_KEYS) if general[k] != user.get(k)],
                  f"from {ENV_FILE} ignored. Set these keys in {fixed}")
    values = {k: v for k, v in user.items() if k not in GENERAL_KEYS}
    values.update((k, v) for k, v in general.items() if k in GENERAL_KEYS)
    sources = {k: "file" if k in values else "default" for k in KEYS}
    if env.get(ENV_MEMORY_DIR):
        values["memory_dir"] = _value("memory_dir", env[ENV_MEMORY_DIR], env, ENV_MEMORY_DIR)
        sources["memory_dir"] = "env"
    return Settings(**values, sources=sources)


def _read(path: Path, env, *, required: bool) -> dict:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        if required:
            raise SettingsError(f"Settings file is missing: {path}") from None
        return {}
    except (OSError, ValueError) as e:
        raise SettingsError(f"Could not read settings file: {path}: {e}") from e
    try:
        data = json.loads(text)
    except (ValueError, RecursionError) as e:
        raise SettingsError(f"Invalid JSON in settings file: {path}: {e}") from e
    if not isinstance(data, dict):
        raise SettingsError(f"Settings file must contain a JSON object: {path}")
    unknown = sorted(set(data) - KEYS)
    if unknown:
        raise SettingsError(f"Unknown keys {unknown}: {path}")
    return {k: _value(k, v, env, path) for k, v in data.items()}


def _value(key: str, raw, env, where):
    if key == "index_sections":
        if not isinstance(raw, dict) or not all(
            isinstance(name, str) and name.strip() and isinstance(title, str) and title.strip()
            for name, title in raw.items()
        ):
            raise SettingsError(f"{key}: use a dictionary of note types and headings as non-empty strings ({where})")
        return {**_DEFAULT_INDEX_SECTIONS, **raw}
    if key == "strict":
        if not isinstance(raw, bool):
            raise SettingsError(f"{key}: use true or false ({where})")
        return raw
    if key in _TUPLE_KEYS:
        if not isinstance(raw, list) or not all(isinstance(x, str) and x.strip() for x in raw):
            raise SettingsError(f"{key}: use a list of non-empty strings ({where})")
        return tuple(raw)
    if not isinstance(raw, str) or (key in _PATH_KEYS and not raw.strip()):
        raise SettingsError(f"{key}: use a string ({where})")
    if key not in _PATH_KEYS:
        return raw
    path = Path(os.path.expanduser(raw))
    if key == "memory_dir":
        path = claude_home(env) / path
    if not path.is_absolute():
        raise SettingsError(f"{key}: use an absolute path instead of {raw!r} ({where})")
    return path


def _announce(keys: list[str], why: str) -> None:
    """Report each name once per process. Keep stderr quiet unless there is a notice."""
    new = [n for n in keys if n not in _ANNOUNCED]
    if not new:
        return
    _ANNOUNCED.update(new)
    try:
        print(f"{names.NAME}: {', '.join(new)} {why}", file=sys.stderr)
    except (OSError, ValueError):
        pass
