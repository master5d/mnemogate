"""Find notes that something other than the client's own write tools changed.

The cache holds the time, the size and the recorded hash of each file that was equal to its record at the
last look. It chooses what to hash. The ledger decides: when it changes, every record is compared again.
A lost or damaged cache means that every file is hashed.
"""

import json
import os
import tempfile
import time

from . import edits, index, ledger

# A write in the same tick of the file system clock can leave the same time and size.
_SETTLED_NS = 2_000_000_000


def _scan(root) -> dict:
    """Return {relative path: [mtime_ns, size]} for the active notes and indexes."""
    found, folders = {}, [("", root)]
    while folders:
        prefix, folder = folders.pop()
        with os.scandir(folder) as entries:
            for entry in entries:
                rel = prefix + entry.name
                if entry.is_dir(follow_symlinks=False):
                    if rel not in (".git", "_pending"):
                        folders.append((rel + "/", entry.path))
                elif entry.name.lower().endswith(".md") and rel != ledger.INDEX_LINE_ARCHIVE:
                    try:
                        if entry.is_dir():
                            continue  # A link to a folder is not a note.
                        info = entry.stat()
                        found[rel] = [info.st_mtime_ns, info.st_size]
                    except FileNotFoundError:
                        continue
                    except OSError:
                        found[rel] = [0, 0]  # The hash step names it as unreadable.
    return found


def _load(cache):
    """Return (ledger stamp, {path: [mtime_ns, size, recorded SHA-256]}, open findings) or None."""
    try:
        seen = json.loads(cache.read_text(encoding="utf-8"))
        files = {rel: (mtime, size, sha) for rel, (mtime, size, sha) in seen["files"].items()}
        return seen["ledger"], files, seen["open"]
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return None


def _save(cache, seen) -> None:
    """Replace the cache in one step. Without it the next look is slower, not wrong."""
    staged = None
    try:
        cache.parent.mkdir(parents=True, exist_ok=True)
        handle, staged = tempfile.mkstemp(dir=cache.parent, suffix=".tmp")
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            json.dump(seen, stream)
        os.replace(staged, cache)
    except OSError:
        if staged is not None:
            try:
                os.unlink(staged)
            except OSError:
                pass


def find(root, ledger_path, cache, *, timeout=5.0) -> list:
    """Return (path, what, SHA-256 or error, mtime) for each file that differs from its record.

    `what` is "new", "changed", "deleted" or "unreadable".
    """
    try:
        info = ledger_path.stat()
    except FileNotFoundError:
        return []  # The session start asks the owner to adopt this project.
    stamp = [info.st_mtime_ns, info.st_size]
    started = time.time_ns()
    now = _scan(root)
    past, known, unsettled = _load(cache) or (None, {}, True)
    if past == stamp and not unsettled and {rel: list(mark[:2]) for rel, mark in known.items()} == now:
        return []
    with ledger.exclusive(ledger_path, timeout=timeout):
        recorded = {rel: sha for rel, sha in ledger._state(ledger._read(ledger_path)).items()
                    if sha is not None and not rel.startswith("_pending/")}
        found, clean = [], {}
        for rel, mark in sorted(now.items()):
            want = recorded.get(rel)
            if want is None and rel == index.INDEX_NAME:
                clean[rel] = (*mark, "")  # The client keeps this file until the gate records it.
                continue
            if want is not None and known.get(rel) == (*mark, want):
                clean[rel] = (*mark, want)
                continue
            try:
                sha = ledger._sha_file(root / rel)
            except FileNotFoundError:
                continue
            except OSError as exc:
                found.append((rel, "unreadable", type(exc).__name__, 0))
                continue
            if sha != want:
                found.append((rel, "new" if want is None else "changed", sha, mark[0]))
            elif mark[0] < started - _SETTLED_NS:
                clean[rel] = (*mark, want)
        for rel in sorted(recorded.keys() - now.keys()):
            # The gate itself takes a note out of memory when it holds an edit and has no earlier text.
            if not (root / rel).exists() and not edits.held_path(root, rel).exists():
                found.append((rel, "deleted", "", 0))
    if (stamp, clean, bool(found)) != (past, known, unsettled):
        _save(cache, {"ledger": stamp, "files": clean, "open": bool(found)})
    return found
