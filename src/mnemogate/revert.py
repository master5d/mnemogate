"""Restore the exact bytes of the last sealed version of an admitted note.

The owner has already admitted the target version. The ledger stores its
whole-file SHA-256, so accept bytes from a source only if they match that hash.
Search the explicit --from file alone when given. Otherwise search the memory
Git index and all revisions of the path, then the harness file history.

Fail closed with rc 2 if the chain is broken, the note has no link or was
removed, or no source matches. Report an unavailable check separately from
a hash mismatch. Preserve the previous bytes in a .bak file outside the set
of gated notes. Use a temporary file and atomic replacement. Seal a revert
link with the same hash to record the operation without changing the baseline.
"""
import contextlib
import hashlib
import os
import shutil
import subprocess
import time
from pathlib import Path

from . import names
from . import ledger as _ledger
from . import paths as _paths
from .quarantine import note_path

GIT_TIMEOUT = 20          # Seconds per Git call
HISTORY_MAX_BYTES = 2_000_000   # Skip backups too large to be memory notes
REVERTED_DIR = "_reverted"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def default_file_history() -> Path:
    base = os.environ.get("CLAUDE_CONFIG_DIR")
    return (Path(base) if base else Path.home() / ".claude") / "file-history"


def resolve_rel(target: str, root: Path) -> str:
    """Resolve a note name, filename or path relative to the memory root."""
    p = Path(target)
    if p.is_absolute():
        try:
            rel = p.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            raise ValueError(f"Path is outside the memory root: {target}")
    else:
        rel = target.replace("\\", "/")
        if not rel.lower().endswith(".md"):
            rel += ".md"
    if ".." in rel.split("/") or rel.startswith("/"):
        raise ValueError(f"Invalid path: {target}")
    if rel.startswith("_pending/"):
        raise ValueError(f"{rel} is in quarantine. Use reject or admit for this pending note.")
    if not (root / rel).exists():
        path = Path(rel)
        rel = (path.parent / note_path(root / path.parent, path.stem).name).as_posix()
    return rel


def _left(deadline) -> float:
    """Seconds for the next step. Raise when a caller with a deadline has none left."""
    if deadline is None:
        return GIT_TIMEOUT
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("No time left for the search")
    return min(GIT_TIMEOUT, left)


def _git(args, cwd: Path, binary=False, deadline=None):
    r = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, timeout=_left(deadline))
    if r.returncode != 0:
        raise RuntimeError((r.stderr or b"").decode("utf-8", "replace").strip() or f"git {args[0]} rc {r.returncode}")
    return r.stdout if binary else r.stdout.decode("utf-8", "replace")


def _from_git(root: Path, rel: str, want: str, deadline=None) -> dict:
    """Search Git for bytes matching the sealed hash. Return data, check count and any error."""
    try:
        # Git may resolve a junction to a different path prefix. Use its own relative prefix.
        top = Path(_git(["rev-parse", "--show-toplevel"], root, deadline=deadline).strip())
        path_in_repo = _git(["rev-parse", "--show-prefix"], root, deadline=deadline).strip() + rel
        blobs = []
        staged = _git(["ls-files", "-s", "--", path_in_repo], top, deadline=deadline).split()
        if len(staged) >= 2:
            blobs.append(staged[1])
        raw = _git(["log", "--all", "--format=", "--raw", "--no-abbrev", "--no-renames", "--", path_in_repo], top,
                   deadline=deadline)
        for line in raw.splitlines():
            if line.startswith(":"):
                parts = line.split("\t", 1)[0].split()
                blobs += [b for b in parts[2:4] if b.strip("0")]
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        return {"data": None, "checked": 0, "error": f"{type(exc).__name__}: {str(exc)[:160]}"}
    seen, checked = set(), 0
    for blob in blobs:
        if blob in seen:
            continue
        seen.add(blob)
        try:
            data = _git(["cat-file", "blob", blob], top, binary=True, deadline=deadline)
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            return {"data": None, "checked": checked, "error": f"cat-file {blob[:12]}: {str(exc)[:120]}"}
        checked += 1
        if _sha(data) == want:
            return {"data": data, "checked": checked, "error": None, "where": f"git {blob[:12]}"}
    return {"data": None, "checked": checked, "error": None}


def _from_history(hist: Path, want: str, deadline=None) -> dict:
    """Check harness backup hashes without printing backup contents."""
    if not hist.is_dir():
        return {"data": None, "checked": 0, "error": None, "absent": True}
    checked = 0
    try:
        files = sorted((p for p in hist.glob("*/*") if p.is_file()), key=lambda p: p.stat().st_mtime, reverse=True)
    except OSError as exc:
        return {"data": None, "checked": 0, "error": f"{type(exc).__name__}: {exc}"}
    for p in files:
        try:
            _left(deadline)
        except TimeoutError as exc:
            return {"data": None, "checked": checked, "error": str(exc)}
        try:
            if p.stat().st_size > HISTORY_MAX_BYTES:
                continue
            data = p.read_bytes()
        except OSError:
            continue
        checked += 1
        if _sha(data) == want:
            return {"data": data, "checked": checked, "error": None, "where": f"file-history {p.parent.name[:8]}/{p.name}"}
    return {"data": None, "checked": checked, "error": None}


def _backup_name(rel: str) -> str:
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    return f"{rel.replace('/', '__')}.{stamp}.bak"


def revert(target: str, root=None, ledger_path=None, source=None, file_history=None, dry_run=False,
           actor="claude") -> dict:
    """Return the outcome and any source, backup or link. Refusals return rc 2."""
    root = Path(root) if root else _paths.memory_dir()
    try:
        rel = resolve_rel(target, root)
    except ValueError as exc:
        return {"ok": False, "rc": 2, "rel": target, "message": str(exc)}
    out = {"ok": False, "rc": 2, "rel": rel}
    entries = _ledger._read(ledger_path)
    if not _ledger._chain_ok(entries, _ledger._bad_lines(ledger_path)):
        out["message"] = "The ledger chain is broken. Run verify/reanchor before trusting the link hash."
        return out
    links = [e for e in entries if e["path"] == rel and e["op"] not in _ledger.NON_BASELINE_OPS]
    if not links:
        out["message"] = f"No ledger link for {rel}. Revert needs a sealed version."
        return out
    last = links[-1]
    if last["op"] in ("remove", "retire") or not last["sha256"]:
        out["message"] = f"{rel}: last link {last['seq']} records {last['op']}. Revert cannot restore a removed note."
        return out
    want = last["sha256"]
    target_p = root / rel
    current = target_p.read_bytes() if target_p.is_file() else None
    if current is not None and _sha(current) == want:
        return {**out, "ok": True, "rc": 0, "noop": True,
                "message": f"{rel} already matches link {last['seq']} ({want[:12]}). No changes made."}

    tried = []
    if source:
        sp = Path(source)
        try:
            data = sp.read_bytes()
        except OSError as exc:
            out["message"] = f"Could not read --from source: {type(exc).__name__}: {exc}"
            return out
        if _sha(data) != want:
            out["message"] = (f"--from source {sp.name}: SHA-256 {_sha(data)[:12]} does not match link "
                              f"{last['seq']} ({want[:12]}). The file is unchanged.")
            return out
        found = {"data": data, "where": f"--from {sp}"}
    else:
        found = None
        g = _from_git(root, rel, want)
        if g["data"] is not None:
            found = g
        else:
            tried.append(f"Memory Git: NOT CHECKED ({g['error']})" if g["error"]
                         else f"Memory Git: checked {g['checked']} versions, none matched")
        if found is None:
            hist = Path(file_history) if file_history else default_file_history()
            h = _from_history(hist, want)
            if h["data"] is not None:
                found = h
            elif h.get("absent"):
                tried.append(f"file-history: directory is missing ({hist})")
            else:
                tried.append(f"file-history: NOT CHECKED ({h['error']})" if h["error"]
                             else f"file-history: checked {h['checked']} backups, none matched")
    if found is None:
        out["message"] = (f"No source found for link {last['seq']} ({want[:12]}): " + "; ".join(tried)
                          + ". The file is unchanged. If you have a copy, use --from <file>.")
        return out

    backup = root / REVERTED_DIR / _backup_name(rel) if current is not None else None
    out.update(source=found["where"], backup=str(backup) if backup else None, seq=last["seq"], sha256=want)
    if dry_run:
        out.update(ok=True, rc=0, message=(f"dry-run: would restore {rel} to link {last['seq']} ({want[:12]}) "
                                           f"from {found['where']}. Previous version backup: "
                                           f"{backup.relative_to(root).as_posix() if backup else 'no file'}. Nothing written."))
        return out
    tmp = target_p.with_name(target_p.name + ".revert.tmp")
    try:
        if backup is not None:
            backup.parent.mkdir(parents=True, exist_ok=True)
            n = 1
            while backup.exists():
                backup = backup.with_name(f"{_backup_name(rel)[:-4]}.{n}.bak")
                n += 1
            shutil.copyfile(target_p, backup)
            if _sha(backup.read_bytes()) != _sha(current):
                out["message"] = f"Backup ({backup}) does not match the previous file. The file is unchanged."
                return out
            out["backup"] = str(backup)
        target_p.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_bytes(found["data"])
        os.replace(tmp, target_p)
    except OSError as exc:  # On Windows another program can hold the note.
        kept = f" Its copy: {out['backup']}." if out.get("backup") else ""
        out["message"] = f"Could not write {rel} ({type(exc).__name__}: {exc}). The file is unchanged.{kept}"
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
        return out
    if _sha(target_p.read_bytes()) != want:
        out["message"] = f"Written SHA-256 for {rel} does not match the link. Check the file. Previous version: {backup}"
        return out
    kept = backup.relative_to(root).as_posix() if backup else "no previous file"
    entry = _ledger.seal(rel, "revert", f"Restored link {last['seq']} from {found['where']}. Previous version: {kept}",
                         actor, root=root, ledger_path=ledger_path, extra={"authority": names.NAME})
    out.update(ok=True, rc=0, entry=entry,
               message=f"Restored {rel} to link {last['seq']} ({want[:12]}) from {found['where']}. "
                       f"Previous version: {kept}. Revert link {entry['seq']}.")
    return out
