"""Keep an external hash chain for the memory directory."""
import errno
import hashlib
import io
import json
import os
import random
import re
import shutil
import sys
import threading
import time
from contextlib import contextmanager
from weakref import WeakValueDictionary
from pathlib import Path

from . import names
from . import passport as _pp
from . import paths as _paths
from .lexicon_ru import LEGACY_REASONS

_FIELDS = ("seq", "ts", "path", "sha256", "prev", "op", "reason", "actor")
# Hash authority fields only when present so older links keep their hashes.
# Treat missing authority as legacy.
_OPTIONAL = ("authority", "confirm_msg", "confirm_req", "reason_code")
LEDGER_ENV = names.env("LEDGER")
TREE_CHECK_ENV = names.env("TREE_CHECK")
# Name each approval channel so an audit can tell them apart. A session reply is
# the weaker one: it rests on a local file that an agent with shell access could
# write. The passkey channel verifies a signature, user presence and user verification.
AUTHORITIES = ("agent-asserted", "auto", "owner-confirmed", "owner-session", "owner-pult", "second-case", names.NAME)
# Keep historical confirmations valid and distinguish current approval channels.
OWNER_WORD = ("owner-confirmed", "owner-session", "owner-pult")


# Reason is human-readable. Readers must support the hashed machine code before writers add it.
PROBE_FOUND = "probe.found"
PROBE_MISSED = "probe.missed"
PROBE_UNKNOWN = "probe.unknown"      # Read result only. Never write this code.
REASON_CODES = (PROBE_FOUND, PROBE_MISSED)
# Check the missed prefix first. Interpret old links without rewriting them.
_LEGACY_PROBE = tuple(
    (prefix, code)
    for key, code in (("probe_missed", PROBE_MISSED), ("probe_found", PROBE_FOUND))
    for prefix in LEGACY_REASONS[key]
)


def authority(entry: dict) -> str:
    return entry.get("authority") or "legacy"


def reason_code(entry: dict) -> str:
    """Prefer the stored code, then the legacy probe prefix, then PROBE_UNKNOWN. For other operations use op."""
    if entry.get("reason_code"):
        return entry["reason_code"]
    if entry["op"] != "probe":
        return entry["op"]
    for prefix, code in _LEGACY_PROBE:
        if entry["reason"].startswith(prefix):
            return code
    return PROBE_UNKNOWN


def _root(root=None) -> Path:
    return Path(root) if root else _paths.memory_dir()


_ENV_ANNOUNCED = False


def _ledger(ledger_path=None) -> Path:
    """Prefer an explicit path, then an environment override, then the live ledger. Announce an override once."""
    global _ENV_ANNOUNCED
    if ledger_path:
        return Path(ledger_path)
    env = os.environ.get(LEDGER_ENV)
    if env:
        if not _ENV_ANNOUNCED:
            _ENV_ANNOUNCED = True
            print(f"{names.NAME}: using {LEDGER_ENV}={env} instead of the live ledger", file=sys.stderr)
        return Path(env)
    return _paths.ledger_file()


class LedgerBusy(OSError):
    """Another writer still holds this ledger."""


_thread_locks = WeakValueDictionary()
_thread_locks_guard = threading.Lock()
_held = threading.local()


@contextmanager
def exclusive(ledger_path=None, timeout=20.0):
    """Hold the ledger's writer lock across a transaction, including nested writes."""
    path = _ledger(ledger_path).resolve()
    lock_path = path.with_name(path.name + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    # Compare files, not paths: Windows can resolve a journal that another process is just creating
    # to the extended form, and the same lock would then look like a foreign one.
    # The lock file is never removed, so its identity is stable.
    with lock_path.open("ab") as handle:
        info = os.fstat(handle.fileno())
    key = (info.st_dev, info.st_ino)
    held = getattr(_held, "files", None)
    if held is None:
        held = _held.files = set()
    if key in held:
        yield
        return

    deadline = time.monotonic() + timeout
    busy = LedgerBusy(f"Ledger is busy after {timeout:g}s: {path}. Retry after the other writer finishes.")
    with _thread_locks_guard:
        thread_lock = _thread_locks.get(key)
        if thread_lock is None:
            thread_lock = _thread_locks[key] = threading.Lock()
    if not thread_lock.acquire(timeout=max(0, deadline - time.monotonic())):
        raise busy
    try:
        with lock_path.open("ab") as handle:
            if os.name == "nt":
                import msvcrt

                handle.seek(0)
                acquire = lambda: msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                acquire = lambda: fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            while True:
                try:
                    acquire()
                    break
                except OSError as exc:
                    if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                        raise
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise busy from exc
                    time.sleep(min(0.05, remaining))
            held.add(key)
            try:
                yield
            finally:
                held.remove(key)
                if os.name == "nt":
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
    finally:
        thread_lock.release()


def link_hash(entry: dict) -> str:
    fields = {k: entry[k] for k in _FIELDS}
    fields.update({k: entry[k] for k in _OPTIONAL if k in entry})
    payload = json.dumps(fields, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _sha_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


_REQUIRED = set(_FIELDS) | {"link_hash"}


def _well_formed(obj) -> bool:
    return isinstance(obj, dict) and _REQUIRED <= obj.keys()


def _read(ledger_path) -> list:
    """Read valid links. Count malformed JSON or missing link fields separately in _bad_lines."""
    p = _ledger(ledger_path)
    if not p.exists():
        return []
    out = []
    for line in io.open(p, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not _well_formed(obj):
            continue
        out.append(obj)
    return out


def _bad_lines(ledger_path) -> int:
    p = _ledger(ledger_path)
    if not p.exists():
        return 0
    n = 0
    for line in io.open(p, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            n += 1
            continue
        if not _well_formed(obj):
            n += 1
    return n


_TREE_ANNOUNCED = False


def _warn_if_tree_behind(p: Path) -> None:
    """Warn once when the ledger tree lags its local upstream ref.

    Use the tracked branch if none is set. Stay offline. Report a failed or
    disabled advisory check and let the append proceed.
    """
    global _TREE_ANNOUNCED
    if _TREE_ANNOUNCED:
        return
    _TREE_ANNOUNCED = True
    ref = _paths.UPSTREAM or "@{upstream}"
    if os.environ.get(TREE_CHECK_ENV) == "0":
        print(f"{names.NAME}: {TREE_CHECK_ENV}=0 disabled the ledger tree check against {ref}", file=sys.stderr)
        return
    if ref.startswith("-"):      # Git could read this ref as an option in the suggested command.
        print(f"{names.NAME}: could not check whether the ledger tree is behind: upstream {ref!r} is not a branch name", file=sys.stderr)
        return
    import subprocess
    try:
        r = subprocess.run(["git", "-C", str(p.parent), "rev-list", "--count", f"HEAD..{ref}"],
                           capture_output=True, text=True, timeout=10)
        n = int(r.stdout.strip()) if r.returncode == 0 else None
    except (OSError, ValueError, subprocess.SubprocessError):
        n = None
    if n is None:
        print(f"{names.NAME}: could not check whether the ledger tree is behind {ref} (Git or upstream unavailable). The ledger may diverge on push.",
              file=sys.stderr)
    elif n > 0:
        merge = f"git merge --ff-only {_paths.UPSTREAM or ''}".rstrip()   # Git defaults to the tracked branch.
        print(f"{names.NAME}: WARNING: ledger tree is {n} commit(s) behind {ref}. The link will extend a stale chain "
              f"and may diverge from the upstream ledger. First run `git fetch` and `{merge}` in the main tree.",
              file=sys.stderr)


def _append(entry: dict, ledger_path) -> None:
    p = _ledger(ledger_path)
    if not ledger_path and not os.environ.get(LEDGER_ENV):
        _warn_if_tree_behind(p)
    p.parent.mkdir(parents=True, exist_ok=True)
    with io.open(p, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")


INDEX_LINE_ARCHIVE = "_pending/MEMORY.lines.md"


def _tracked(root: Path) -> list:
    """Return relative paths of gated notes, quarantine files and indexes."""
    out = []
    for p in sorted(root.rglob("*.[mM][dD]")):
        rel = p.relative_to(root).as_posix()
        if rel.startswith(".git/") or os.path.normcase(rel) == os.path.normcase(INDEX_LINE_ARCHIVE):
            continue
        out.append(rel)
    return out


def _extra(extra) -> dict:
    extra = dict(extra or {})
    unknown = set(extra) - set(_OPTIONAL)
    if unknown:
        raise ValueError(f"Unknown link fields: {sorted(unknown)}")
    if "authority" in extra and extra["authority"] not in AUTHORITIES:
        raise ValueError(f"Unknown authority: {extra['authority']}")
    if "reason_code" in extra and extra["reason_code"] not in REASON_CODES:
        raise ValueError(f"Unknown reason_code: {extra['reason_code']}")
    return extra


def seal(path, op: str, reason: str, actor: str, ledger_path=None, root=None, extra=None, expect="") -> dict:
    """Append a link for the file. With `expect`, refuse if its bytes have another SHA-256."""
    with exclusive(ledger_path):
        root = _root(root)
        root_resolved = root.resolve()
        p = Path(str(path))
        candidate = p.resolve() if p.is_absolute() else (root / p).resolve()
        try:
            rel = candidate.relative_to(root_resolved).as_posix()
        except ValueError:
            raise ValueError(f"Path is outside root: {path}")
        target = root / rel
        if op not in ("remove", "retire") and not target.exists():
            # Remove and retire can seal a path after moving the file.
            raise ValueError(f"File is missing: {rel}")
        prior = _read(ledger_path)
        entry = {
            "seq": (prior[-1]["seq"] + 1) if prior else 1,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "path": rel,
            "sha256": _sha_file(target) if target.exists() else "",
            "prev": prior[-1]["link_hash"] if prior else "",
            "op": op,
            "reason": reason,
            "actor": actor,
        }
        if expect and entry["sha256"] != expect:
            raise ValueError(f"{rel} changed after the check. Run the command again")
        entry.update(_extra(extra))
        entry["link_hash"] = link_hash(entry)
        _append(entry, ledger_path)
        return entry


def mark(op: str, reason: str, actor: str, ledger_path=None, extra=None) -> dict:
    """Append a service link without a file, such as a review link."""
    with exclusive(ledger_path):
        prior = _read(ledger_path)
        entry = {
            "seq": (prior[-1]["seq"] + 1) if prior else 1,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "path": "", "sha256": "",
            "prev": prior[-1]["link_hash"] if prior else "",
            "op": op, "reason": reason, "actor": actor,
        }
        entry.update(_extra(extra))
        entry["link_hash"] = link_hash(entry)
        _append(entry, ledger_path)
        return entry


def asserted_since_review(entries: list) -> dict:
    """Count agent-asserted admissions since the last owner-approved review.

    Otherwise an agent could reset the count by appending its own review link.
    """
    last_review, names, auto = "", [], 0
    for e in entries:
        if e.get("op") == "review" and authority(e) in OWNER_WORD:
            last_review, names, auto = e["ts"], [], 0
        elif e.get("op") == "admit" and authority(e) in ("agent-asserted", "auto"):
            names.append(e["path"])
            auto += authority(e) == "auto"
        elif e.get("op") == "seal" and authority(e) == "agent-asserted" and e["path"] not in names:
            names.append(e["path"])     # An edit that carries a mark.
        elif e.get("op") == "retire":
            names = [n for n in names if n != e["path"]]
    return {"count": len(names), "names": names, "last_review": last_review, "auto": auto}


def sample_names(names, n: int, seed: int) -> list:
    """Sample names reproducibly regardless of input order. Return the whole queue if n is large enough."""
    pool = sorted(set(names))
    return sorted(random.Random(seed).sample(pool, min(max(n, 0), len(pool))))


def retired_names(entries: list) -> set:
    """Return retired names without reading note content.

    A retire link records the name and reason for reimport. A later owner-approved
    admission clears the exclusion.
    """
    out = set()
    for e in entries:
        path = e.get("path") or ""
        if "/" in path or not path.lower().endswith(".md"):
            continue
        if e.get("op") == "retire":
            out.add(path[:-3])
        elif e.get("op") == "admit":
            out.discard(path[:-3])
    return out


# Keep the recall wikilink syntax here to avoid loading the recall module at startup.
# A parity test checks that the patterns stay in sync.
_WIKILINK = re.compile(r"\[\[([^\]|#]+)")


def _links_in(name: str, text: str, names: set) -> list:
    """Find retired names linked by one index or note."""
    if name.startswith("MEMORY"):
        return sorted(n for n in names if f"({n}.md)" in text)
    return sorted({m.strip() for m in _WIKILINK.findall(text)} & names)


def links_to(root, names) -> dict:
    """List notes and indexes that still link to retired names.

    Retirement removes rendered placements but can leave note links and static
    lines. Report them for author review. Copies mounted in other workspaces
    are outside this scan. Verification checks the same links in its file walk.
    """
    names = set(names)
    if not names:
        return {}
    root = Path(root)
    out = {}
    for p in sorted(root.glob("*.[mM][dD]")):
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        hit = _links_in(p.name, text, names)
        if hit:
            out[p.name] = hit
    return out


# Start the recall check at the rollout cutoff so older admissions do not flood the summary.
PROBE_SINCE = "2026-10-05"


def recall_state(entries: list, root: Path) -> dict:
    """List notes admitted since PROBE_SINCE without a successful latest probe.

    Count only probes after admission. Missed means a probe failed. Unprobed
    means there was no probe.
    """
    admitted, last = {}, {}
    for e in entries:
        path = e.get("path") or ""
        if "/" in path or not path.lower().endswith(".md"):
            continue
        if e.get("op") == "admit":
            if e["ts"][:10] >= PROBE_SINCE:
                admitted[path] = True
            last.pop(path, None)
        elif e.get("op") == "retire":
            admitted.pop(path, None)
        elif e.get("op") == "probe":
            last[path] = reason_code(e) == PROBE_FOUND
    unprobed, missed = [], []
    for path in sorted(admitted):
        if not (root / path).exists():
            continue
        if path not in last:
            unprobed.append(path[:-3])
        elif not last[path]:
            missed.append(path[:-3])
    return {"unprobed": unprobed, "missed": missed}


def genesis(root=None, ledger_path=None, actor="owner") -> int:
    with exclusive(ledger_path):
        if _read(ledger_path):
            raise RuntimeError("The ledger is not empty. Genesis can only run once.")
        root = _root(root)
        n = 0
        for rel in _tracked(root):
            seal(rel, "genesis", "genesis: sealed existing memory as legacy",
                 actor, ledger_path=ledger_path, root=root)
            n += 1
        return n


def _chain_ok(entries: list, bad_lines: int) -> bool:
    prev = ""
    for e in entries:
        if e.get("prev", "") != prev or link_hash(e) != e.get("link_hash"):
            return False
        prev = e["link_hash"]
    return not bad_lines


def _relink(tail: list, last_seq: int, last_hash: str) -> list:
    """Copy and rehang a chain tail after ``last_hash``."""
    out = []
    previous = last_hash
    for i, original in enumerate(tail):
        entry = original.copy()
        entry["seq"] = last_seq + i + 1
        entry["prev"] = previous
        entry["link_hash"] = link_hash(entry)
        out.append(entry)
        previous = entry["link_hash"]
    return out


def _content_key(e) -> tuple:
    return (e["path"], e["sha256"], e["op"], e["reason"], e["ts"], e["actor"])


def merge_chains(ours: list, theirs: list) -> dict:
    """Merge two valid chain representations sharing a common prefix."""
    common = 0
    for left, right in zip(ours, theirs):
        if left["link_hash"] != right["link_hash"]:
            break
        common += 1
    if common == 0:
        raise ValueError("The chains have no common prefix.")

    ours_tail = ours[common:]
    theirs_tail = theirs[common:]
    if not ours_tail:
        entries = list(theirs)
        if not _chain_ok(entries, 0):
            raise RuntimeError("The merged chain failed verification.")
        return {"entries": entries, "fork_seq": common and ours[common - 1]["seq"] or 0,
                "ours_tail": 0, "theirs_tail": len(theirs_tail),
                "dropped_duplicates": 0, "relinked": 0}
    if not theirs_tail:
        entries = list(ours)
        if not _chain_ok(entries, 0):
            raise RuntimeError("The merged chain failed verification.")
        return {"entries": entries, "fork_seq": ours[common - 1]["seq"],
                "ours_tail": len(ours_tail), "theirs_tail": 0,
                "dropped_duplicates": 0, "relinked": 0}

    ours_keys = {_content_key(e) for e in ours_tail}
    kept_theirs = [e for e in theirs_tail if _content_key(e) not in ours_keys]
    dropped = len(theirs_tail) - len(kept_theirs)
    prefix = list(ours[:common])
    result = prefix + list(ours_tail)
    result.extend(_relink(kept_theirs, result[-1]["seq"], result[-1]["link_hash"]))
    if not _chain_ok(result, 0):
        raise RuntimeError("The merged chain failed verification.")
    return {"entries": result, "fork_seq": ours[common - 1]["seq"],
            "ours_tail": len(ours_tail), "theirs_tail": len(theirs_tail),
            "dropped_duplicates": dropped, "relinked": len(kept_theirs)}


def untangle(entries: list) -> tuple[list, list]:
    """Split a textually concatenated/interleaved fork into two chains."""
    if not entries:
        return [], []
    chain_a = [entries[0]]
    chain_b = []
    prefix = [entries[0]]
    fork_hash = None
    for entry in entries[1:]:
        attached = False
        if chain_a and chain_a[-1]["link_hash"] == entry["prev"]:
            chain_a.append(entry)
            attached = True
        elif chain_b and chain_b[-1]["link_hash"] == entry["prev"]:
            chain_b.append(entry)
            attached = True
        elif fork_hash is not None and entry["prev"] == fork_hash and not chain_b:
            chain_b = prefix + [entry]
            attached = True
        if attached:
            if fork_hash is None and chain_a:
                # The first entry whose predecessor is no longer A's tip starts
                # the second branch; retain the original common prefix below.
                pass
            continue
        if fork_hash is None:
            prior_hashes = {e["link_hash"]: i for i, e in enumerate(chain_a)}
            if entry["prev"] in prior_hashes:
                fork_at = prior_hashes[entry["prev"]]
                prefix = chain_a[:fork_at + 1]
                fork_hash = prefix[-1]["link_hash"]
                chain_b = prefix + [entry]
                attached = True
        if not attached:
            raise ValueError(f"Link {entry['seq']} does not attach to either chain.")
    if not chain_b:
        return entries, []
    return chain_a, chain_b


def merge(theirs_path=None, textual=False, actor="owner", ledger_path=None) -> dict:
    """Merge a fork, preserving both tails and atomically replacing the ledger."""
    with exclusive(ledger_path):
        if (theirs_path is None) == (not textual):
            raise ValueError("Specify exactly one merge mode.")
        p = _ledger(ledger_path)
        ours_raw = _read(p)
        if textual:
            ours, theirs = untangle(ours_raw)
            source_bad = _bad_lines(p)
        else:
            ours = ours_raw
            if theirs_path is None or not Path(theirs_path).exists():
                raise ValueError(f"merge: theirs file is missing: {theirs_path}")
            theirs = _read(theirs_path)
            source_bad = _bad_lines(p) + _bad_lines(theirs_path)
        merged = merge_chains(ours, theirs)
        # A missing fork does not prove chain integrity. Leave malformed lines to
        # reanchor so merge cannot silently repair a broken chain.
        if merged["entries"] == ours_raw and merged["relinked"] == 0:
            raise RuntimeError("The chain is intact. No merge needed.")
        if source_bad and not textual:
            raise RuntimeError(f"The ledger has {source_bad} corrupt lines. Run reanchor before merge.")

        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        archived = p.with_name(f"{p.stem}.premerge-{stamp}{p.suffix}")
        shutil.copyfile(p, archived)
        if not textual:
            theirs_p = Path(theirs_path)
            try:
                outside = theirs_p.resolve().parent != p.resolve().parent
            except FileNotFoundError:
                outside = theirs_p.parent != p.parent
            if outside:
                theirs_archived = theirs_p.with_name(f"{theirs_p.stem}.theirs-{stamp}{theirs_p.suffix}")
                shutil.copyfile(theirs_p, theirs_archived)

        entries = list(merged["entries"])
        service = {
            "seq": entries[-1]["seq"] + 1,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "path": "", "sha256": "", "prev": entries[-1]["link_hash"],
            "op": "merge",
            "reason": (f"merge: fork after seq {merged['fork_seq']}. Ours {merged['ours_tail']} + "
                       f"theirs {merged['theirs_tail']}. Dropped {merged['dropped_duplicates']} duplicates. "
                       f"Relinked {merged['relinked']}. Archive {archived.name}. "
                       f"Corrupt lines {source_bad}."),
            "actor": actor,
        }
        service["link_hash"] = link_hash(service)
        entries.append(service)
        tmp = p.with_name(p.name + ".merge.tmp")
        if tmp.exists():
            tmp.unlink()
        try:
            with io.open(tmp, "w", encoding="utf-8", newline="\n") as fh:
                for entry in entries:
                    fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
            os.replace(tmp, p)
        except Exception:
            if tmp.exists():
                tmp.unlink()
            raise
        return {k: v for k, v in merged.items() if k != "entries"} | {
            "archived": str(archived), "written": len(entries)}


def reanchor(reason: str, actor: str, root=None, ledger_path=None) -> dict:
    """Repair a broken chain while keeping the old ledger as evidence.

    Archive the old ledger, start with an anchor naming the reason and archive,
    then seal current notes outside quarantine. Refuse an intact chain so an
    unnecessary anchor cannot hide history.
    """
    with exclusive(ledger_path):
        if not reason or not reason.strip():
            raise ValueError("reanchor: specify a reason with --reason.")
        root = _root(root)
        p = _ledger(ledger_path)
        entries = _read(ledger_path)
        bad = _bad_lines(ledger_path)
        if not p.exists() or (not entries and not bad):
            raise RuntimeError("The ledger is empty. Run genesis first.")
        if _chain_ok(entries, bad):
            raise RuntimeError("The chain is intact. No reanchor needed.")
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        archived = p.with_name(f"{p.stem}.broken-{stamp}{p.suffix}")
        # Archive a copy first, then replace the ledger atomically. An interruption
        # leaves the original available for retry. Extra archives are harmless.
        shutil.copyfile(p, archived)
        tmp = p.with_name(p.name + ".reanchor.tmp")
        if tmp.exists():
            tmp.unlink()
        entry = {
            "seq": 1,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "path": "",
            "sha256": "",
            "prev": "",
            "op": "anchor",
            "reason": f"re-anchor: {reason.strip()}. Previous ledger: {archived.name} "
                      f"({len(entries)} links, {bad} corrupt lines)",
            "actor": actor,
        }
        entry["link_hash"] = link_hash(entry)
        try:
            _append(entry, tmp)
            n = 0
            for rel in _tracked(root):
                if rel.startswith("_pending/"):
                    continue
                seal(rel, "reanchor", "reanchor: sealed current state after the chain break",
                     actor, ledger_path=tmp, root=root)
                n += 1
            os.replace(tmp, p)
        except Exception:
            if tmp.exists():
                tmp.unlink()
            raise
        return {"archived": str(archived), "sealed": n}


def _state(entries: list) -> dict:
    """Return the last SHA-256 per path, or None for removed paths."""
    st = {}
    for e in entries:
        if not e["path"]:
            continue  # Anchor links have no file.
        if e["op"] in NON_BASELINE_OPS:
            continue
        st[e["path"]] = None if e["op"] in ("remove", "retire") else e["sha256"]
    return st


# Observation links must leave the baseline alone so a recall probe cannot hide an unsealed edit.
NON_BASELINE_OPS = ("probe",)


def sealed_sha(path: str, ledger_path=None):
    """Return the last sealed hash, or None if the path is removed or unsealed."""
    return _state(_read(ledger_path)).get(path)


def known(ledger_path=None) -> set:
    return {p for p, sha in _state(_read(ledger_path)).items() if sha is not None}


def _header_origin(data: bytes):
    """Read just the frontmatter origin. Return None if absent or not UTF-8.

    Let parse errors reach the caller so broken frontmatter is reported.
    """
    record = io.BytesIO(data)
    first = record.readline()
    if first.removeprefix(b"\xef\xbb\xbf").rstrip(b"\r\n") != b"---":
        return None
    header = [first]
    for line in record:
        header.append(line)
        if line.rstrip(b"\r\n") == b"---":
            break
    try:
        raw = b"".join(header).decode("utf-8")
    except UnicodeDecodeError:
        return None
    pp, _ = _pp.parse(raw)
    return pp.origin


def verify(root=None, ledger_path=None) -> dict:
    root = _root(root)
    entries = _read(ledger_path)
    bad_lines = _bad_lines(ledger_path)
    chain_ok = _chain_ok(entries, bad_lines)
    anchor = entries[0]["ts"] if entries and entries[0].get("op") == "anchor" else ""
    st = _state(entries)
    present = set(_tracked(root))
    missing = [rel for rel, sha in st.items() if sha is not None and rel not in present and not (root / rel).exists()]
    unsealed = sorted(r for r in present - set(st) if not r.startswith("_pending/"))
    # Read each file once for its hash, description, retired links and quarantine age.
    retired_missing = {n for n in retired_names(entries) if not (root / f"{n}.md").exists()}
    changed, dangling, long_desc = [], {}, 0
    unparsed_headers, origins = {}, {}
    now, stale, session = time.time(), 0, 0
    for rel in sorted(present):
        p = root / rel
        sha = st.get(rel)
        try:
            data = p.read_bytes()
        except OSError:
            if sha is not None:
                raise  # Report an unreadable sealed file as a verification failure.
            continue
        if sha is not None and hashlib.sha256(data).hexdigest() != sha:
            changed.append(rel)
        text = data.decode("utf-8", errors="ignore")
        if rel.startswith("_pending/"):
            if now - p.stat().st_mtime > 30 * 86400:
                stale += 1
            if "lifetime: session" in text:
                session += 1
            continue
        if "/" not in rel and retired_missing:
            hit = _links_in(p.name, text, retired_missing)
            if hit:
                dangling[p.name] = hit
        if not rel.startswith("MEMORY") and rel.lower().endswith(".md"):
            # Report parse errors for this note and keep checking other notes.
            try:
                if len(_pp.flat_fields(text).get("description", "")) > _pp.DESC_MAX:
                    long_desc += 1
            except Exception as exc:  # noqa: BLE001 — Any header parse failure
                unparsed_headers[rel] = type(exc).__name__
            if "/" not in rel:
                try:
                    origin = _header_origin(data)
                except Exception as exc:  # noqa: BLE001 — Gate parsing can fail after flat fields succeed
                    unparsed_headers.setdefault(rel, type(exc).__name__)
                else:
                    if origin is not None:
                        origins[p.name] = origin
    pend = [r for r in present if r.startswith("_pending/")]
    idx = root / "MEMORY.md"
    index_lines = sum(1 for _ in io.open(idx, encoding="utf-8")) if idx.exists() else 0
    return {
        "long_descriptions": long_desc,
        "asserted": asserted_since_review(entries),
        "recall": recall_state(entries, root),
        "dangling": dangling,
        "changed": sorted(changed),
        "missing": sorted(missing),
        "unsealed": unsealed,
        "chain_ok": chain_ok,
        "anchor": anchor,
        "pending": {"total": len(pend), "stale": stale, "session": session},
        "index_lines": index_lines,
        "bad_lines": bad_lines,
        "unparsed_headers": dict(sorted(unparsed_headers.items())),
        "origins": origins,
    }
