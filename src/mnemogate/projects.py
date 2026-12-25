"""Locate per-project memory roots and their ledgers."""

import hashlib
import json
import os
from pathlib import Path

from . import names, settings


def _custom_root(home: Path) -> Path | None:
    config = home / "settings.json"
    try:
        data = json.loads(config.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError) as exc:
        raise settings.SettingsError(f"Could not read client settings: {config}: {exc}") from exc
    if not isinstance(data, dict):
        raise settings.SettingsError(f"Client settings must contain a JSON object: {config}")
    if "autoMemoryDirectory" not in data:
        return None
    raw = data["autoMemoryDirectory"]
    if not isinstance(raw, str) or not raw.strip():
        raise settings.SettingsError(f"autoMemoryDirectory must be a non-empty path: {config}")
    try:
        path = Path(raw).expanduser()
        if path.is_absolute():
            return path.resolve()
    except (OSError, ValueError, RuntimeError) as exc:
        raise settings.SettingsError(f"Invalid autoMemoryDirectory: {config}: {exc}") from exc
    raise settings.SettingsError(f"autoMemoryDirectory must be an absolute path: {config}")


def _stock_root(path: Path, base: Path) -> Path | None:
    if path.is_relative_to(base):
        parts = path.relative_to(base).parts
        if len(parts) >= 2 and Path(parts[1]) == Path("memory"):
            return base / parts[0] / "memory"
    return None


def root_of(path: str, env=None) -> Path | None:
    """Find the memory directory that contains the resolved file path."""
    home = settings.claude_home(env)
    custom = _custom_root(home)
    base = home.resolve() / "projects"
    try:
        target = Path(path).resolve()
        lexical = Path(os.path.abspath(path))
    except (OSError, ValueError, RuntimeError):
        return None
    # A path from within one stock root must not redirect writes to another root.
    named = _stock_root(lexical, base) or _stock_root(lexical, home.absolute() / "projects")
    if named and not target.is_relative_to(base / named.parent.name / "memory"):
        return None
    if custom is not None and lexical.is_relative_to(custom) and not target.is_relative_to(custom):
        return None
    root = _stock_root(target, base)
    if (custom is not None and target != custom and target.is_relative_to(custom)
            and (root is None or custom.is_relative_to(root))):
        return custom
    return root if target != root else None


def _key(root: Path, home: Path) -> str:
    if _stock_root(root, home.resolve() / "projects") == root:
        return root.parent.name
    normalized = os.path.normcase(str(root))
    return "custom-" + hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:8]


def key_of(root: Path) -> str:
    return _key(root.resolve(), settings.claude_home())


def _ledger_base() -> Path:
    return Path.home() / ".config" / names.NAME / "projects"


def ledger_of(root: Path) -> Path:
    return _ledger_base() / key_of(root) / "ledger.jsonl"


def _roots(env, include_untracked: bool) -> list[Path]:
    home = settings.claude_home(env)
    custom = _custom_root(home)
    base = home.resolve() / "projects"
    ledgers = _ledger_base()
    # Check ledger directories as well as client directories so deleted memory is still visible.
    keys = {p.parent.name for p in ledgers.glob("*/ledger.jsonl") if p.is_file()}
    # A held note can precede the first ledger link.
    keys.update(p.parent.parent.name for p in base.glob("*/memory/_pending") if p.is_dir())
    roots = set()
    if custom is not None:
        key = _key(custom, home)
        if key in keys or (custom / "_pending").is_dir() or (include_untracked and custom.is_dir()):
            roots.add(custom)
        keys.discard(key)
    roots.update(base / key / "memory" for key in keys)
    if include_untracked:
        roots.update(p for p in base.glob("*/memory") if p.is_dir())
    return sorted(root for root in roots if root.resolve() == root)


def known(env=None) -> list[Path]:
    """Return memory directories with a ledger or a quarantine, including missing directories."""
    return _roots(env, include_untracked=False)


def available(env=None) -> list[Path]:
    """Also include existing memory directories that do not yet have a ledger."""
    return _roots(env, include_untracked=True)
