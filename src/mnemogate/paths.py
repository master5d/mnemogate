"""Load memory paths once at import time.

Unconfigured paths are exposed as None. Import still works so the path
accessors can report why a required path is missing.
"""
from pathlib import Path

from . import names
from .settings import SettingsError, load, main_tree_of  # noqa: F401 (public re-export)

_S = load()

MEMORY_DIR = _S.memory_dir
PENDING_DIR = MEMORY_DIR and MEMORY_DIR / "_pending"
INDEX = MEMORY_DIR and MEMORY_DIR / "MEMORY.md"
LEDGER = _S.ledger
# Store duplicate acknowledgments beside the ledger so linked worktrees share them.
DUPES_ACK = LEDGER and LEDGER.parent / "memory-dupes-ack.jsonl"
# Append-only list of hot entries the owner chose to keep.
EXPIRE_KEEP = LEDGER and LEDGER.parent / "memory-expire-keep.jsonl"
# Use actual note opens for forgetting. Benchmarks and synthetic opens would skew this count.
OPENS_GOLD = _S.opens_gold
OPENS_TASK = _S.opens_task or None
OPENS_COMMAND = _S.opens_command or None
UPSTREAM = _S.upstream or None      # Ref for the ledger tree check. None uses the tracked branch.


def _need(value, key: str) -> Path:
    if value is None:
        raise SettingsError(_S.error or f"Configure {key} in ~/.config/{names.NAME}/settings.json.")
    return value


def memory_dir() -> Path:
    return _need(MEMORY_DIR, "memory_dir")


def ledger_file() -> Path:
    return _need(LEDGER, "ledger")


def dupes_ack_file() -> Path:
    return _need(DUPES_ACK, "ledger")


def expire_keep_file() -> Path:
    return _need(EXPIRE_KEEP, "ledger")
