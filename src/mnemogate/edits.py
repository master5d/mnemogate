"""Hold an edit that adds a blocking flag to an admitted note, and put the recorded text back.

An edit counts as dangerous if it raises a flag that the recorded text does not have. It moves to _pending/edits/, and `seal` asks the owner about
it there. The recorded text comes back only if its bytes match the hash in the ledger, so a forged
hook event cannot plant another text. If no source has those bytes, the note leaves memory until
someone decides: verify then reports it as missing.
"""
import hashlib
import io
import os
import time
from pathlib import Path

from . import ledger as _ledger
from . import passport as _pp
from . import quarantine as _q
from . import revert as _revert

FOLDER = "_pending/edits"
SEARCH_SECONDS = 8      # Claude Code stops the hook after 30 seconds, and the search holds the ledger lock.
MAX_PLACES = 200        # Places in the note where the edit can have been


def is_held(rel: str) -> bool:
    return rel.startswith(FOLDER + "/")


def held_path(root: Path, rel: str) -> Path:
    path = Path(root) / FOLDER / rel
    return _q.note_path(path.parent, path.stem)


def change_of(payload) -> dict:
    """Read from a hook event what the client changed. Every field is optional and untrusted."""
    payload = payload if isinstance(payload, dict) else {}
    inputs, answer = payload.get("tool_input"), payload.get("tool_response")
    inputs = inputs if isinstance(inputs, dict) else {}
    answer = answer if isinstance(answer, dict) else {}
    return {"old": inputs.get("old_string"), "new": inputs.get("new_string"), "original": answer.get("originalFile")}


def _candidates(current: str, change: dict):
    """Yield texts that the note can have had before the edit."""
    if isinstance(change.get("original"), str):
        yield change["original"]
    old, new = change.get("old"), change.get("new")
    if not isinstance(old, str) or not isinstance(new, str) or not new:
        return
    old, new = (part.replace("\r\n", "\n") for part in (old, new))
    text = io.StringIO(current, newline=None).read()
    place = text.find(new)
    for _ in range(MAX_PLACES):
        if place < 0:
            break
        yield text[:place] + old + text[place + len(new):]
        place = text.find(new, place + 1)
    yield text.replace(new, old)


def recorded_text(root: Path, rel: str, want: str, current: str, change=None, *, local_only=False) -> tuple:
    """Return the bytes with the recorded hash and where they came from, or (None, "")."""
    for text in _candidates(current, change or {}):
        for data in (text.encode("utf-8", "surrogatepass"),
                     _pp.preserve_format(text, current).encode("utf-8", "surrogatepass")):
            if hashlib.sha256(data).hexdigest() == want:
                return data, "the edit itself"
    if local_only:
        return None, ""
    deadline = time.monotonic() + SEARCH_SECONDS
    for search in (lambda: _revert._from_git(root, rel, want, deadline=deadline),
                   lambda: _revert._from_history(_revert.default_file_history(), want, deadline=deadline)):
        found = search()
        if found["data"] is not None:
            return found["data"], found["where"]
    return None, ""


def set_aside(root: Path, rel: str) -> None:
    """Keep a held edit that something newer replaces as a backup."""
    held = held_path(root, rel)
    if not held.is_file():
        return
    folder = Path(root) / _revert.REVERTED_DIR
    folder.mkdir(parents=True, exist_ok=True)
    name = _revert._backup_name(f"{FOLDER}/{rel}")
    dest, n = folder / name, 1
    while dest.exists():
        dest, n = folder / f"{name[:-4]}.{n}.bak", n + 1
    os.replace(held, dest)


def new_flags(path: Path, blocking: list, recorded: bytes | None, *, strict: bool = False) -> list:
    """Return the blocking flags that the recorded text does not have. Without that text all count as new."""
    if recorded is None:
        return list(blocking)
    text = io.StringIO(recorded.decode("utf-8", "replace"), newline=None).read()
    return sorted(set(blocking) - set(_q.review_edit(path, text, strict=strict)["blocking"]))


def hold(root: Path, rel: str, original: bytes, text: str, data: bytes | None) -> None:
    """Move the flagged text out of memory and put the recorded bytes back, if there are any."""
    note, current = Path(root) / rel, original.decode("utf-8")
    kept = _pp.preserve_format(text, current).encode("utf-8")
    held = held_path(root, rel)
    if held.is_file() and held.read_bytes() != kept:
        set_aside(root, rel)
    _q._write(held, kept)       # First the copy, then the note: a crash between them loses nothing.
    if data is not None:
        _q._write(note, data, expected=original)
    else:
        _q._check_unchanged(note, original)
        os.remove(note)


def waiting(root: Path, rel: str, ledger_path=None) -> Path | None:
    """Return the held edit that seal has to decide: the note itself is recorded, or it is gone.

    Without a live record the file is not an edit of an admitted note. Only admit can take it.
    """
    held, note = held_path(root, rel), Path(root) / rel
    want = _ledger.sealed_sha(rel, ledger_path=ledger_path) if held.is_file() else None
    if want is None or (note.exists() and _ledger._sha_file(note) != want):
        return None
    return held
