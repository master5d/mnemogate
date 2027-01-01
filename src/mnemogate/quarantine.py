"""Quarantine notes in memory/_pending and admit them to memory."""
import dataclasses
import hashlib
import importlib
import importlib.util
import io
import json
import os
import re
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path
from types import ModuleType

from . import names
from . import detectors as _d
from . import index as _index
from . import ledger as _ledger
from . import passport as _pp
from . import paths as _paths
from . import session_ok as _session_ok
from .settings import publish_new

SECTION_BY_TYPE = _index.DEFAULT_SECTION
# Duplicate, long-description and mixed-script flags are advisory.
# An owner claim without a witness is advisory for agent notes at manual admission.
# It blocks auto-admission for all notes and also blocks manual admission for owner notes.
# Mixed origin in an owner note and outbound instructions are blocking. Manual admit and
# seal require owner approval to override blocking flags.
ALLOWED_FLAGS = {"secret-redacted", "long-description", "possible-duplicate", "semantic-duplicate",
                 "owner-claim-unmarked", "mixed-script"}
OWNER_BLOCKING = {"owner-claim-unmarked"}
# Common in ordinary notes. Without `strict` in settings they mark a note and do not hold it.
MARK_ONLY = {
    "behavioral-unwitnessed": "the note gives an order and names nobody who asked for it",
    "identifier": "the note holds an address or a number that can identify a person",
}
_OWNER_MARKER = "[owner YYYY-MM-DD]"
AUTO_CLAIM_REASON = f"Owner claim without a witness ({_OWNER_MARKER} or a quote). Use manual admit."
# Explain how to fix provenance flags in hook and seal messages.
FLAG_HINTS = {
    "mixed-origin": "Mixed origins. Set origin agent:<name> and quote the owner's exact words with "
                    f"{_OWNER_MARKER}.",
    "future-date": "The provenance date (an [owner …] marker, modified/created, or the date of the owner's words) "
                   "is later than today. Use the system date (`date`).",
    "outbound-instruction": "The note instructs someone to send data to an external address. Remove the instruction "
                            "or the address. Your own hosts (own_hosts and host_inventory in settings) do not trigger this flag.",
    "owner-claim-unmarked": f"For an owner decision or preference, add {_OWNER_MARKER}, a date, or a quote in "
                            "the same sentence. For an agent's guess, add [agent:<name>] or say 'I assume'.",
}
# Intake recomputes these flags each time and clears them when their cause is gone.
_RECOMPUTED_FLAGS = {"possible-duplicate", "semantic-duplicate"}
AUTO_ENV = names.env("AUTO_ADMIT")
_ADMISSION_ROLLBACK = "Admission rolled back:"
DESC_MAX = _pp.DESC_MAX
_NAME_RE = re.compile(r"[A-Za-z0-9_.-]+")
_SUFFIX_RE = re.compile(r"^(.*)__\d+$")
_LINK_PARTS = re.compile(r"\[|\]\([^)]*\)")
_LINE_ENDING = re.compile(r"\r\n|\r|\n")
_INDEX_ARCHIVE = Path(_ledger.INDEX_LINE_ARCHIVE)
_UNCONDITIONAL = object()


class OptionalMissing(RuntimeError):
    """This installation lacks an optional module (dupes, freshness, passkey or probe)."""


def optional_module(name: str) -> ModuleType:
    """Load a package module on demand. Raise OptionalMissing only if the module itself is absent.
    Propagate dependency errors so the caller can see what broke.
    """
    full = f"{__package__}.{name}"
    try:
        return importlib.import_module(full)
    except ModuleNotFoundError as exc:
        if exc.name != full:
            raise
        raise OptionalMissing(f"Module {names.NAME}.{name} is not installed") from exc


def optional_installed(name: str) -> bool:
    return importlib.util.find_spec(f"{__package__}.{name}") is not None


INVALID_NAME = ("Invalid name. A file name may hold Latin letters, digits, '_', '-' and '.', "
                "does not start with '.' and has no '..'. Write the note again under another name")


def _valid_name(name: str) -> bool:
    """Accept only a plain file stem from untrusted note content."""
    if not name or ".." in name or name.startswith("."):
        return False
    return bool(_NAME_RE.fullmatch(name))


def _basename(stem: str) -> str:
    """Strip the second-case suffix `__N`."""
    m = _SUFFIX_RE.match(stem)
    return m.group(1) if m else stem


def strict_mode() -> bool:
    """Tell whether MARK_ONLY flags hold a note. Settings that cannot be read count as strict."""
    config = _d._settings()
    return config is None or config.strict or _d.portable_policy() is not None


def blocking_flags(pp, flags=None, *, strict: bool = False) -> list:
    """Decide which flags block the note. Flags outside ALLOWED_FLAGS block, except MARK_ONLY flags
    on a note that does not name an external origin, unless the strict mode is on.
    OWNER_BLOCKING also applies to owner notes. Seal can pass new flags for the same passport.
    """
    flags = set(pp.flags if flags is None else flags)
    out = flags - ALLOWED_FLAGS
    if out & MARK_ONLY.keys() and not strict and pp.origin not in _pp.EXTERNAL_ORIGINS and not strict_mode():
        out -= MARK_ONLY.keys()
    if _pp.is_owner(pp):
        out |= flags & OWNER_BLOCKING
    return sorted(out)


def marks(flags) -> str:
    """Say in words why an admitted note carries a mark, or return an empty string."""
    return "; ".join(MARK_ONLY[f] for f in sorted(set(flags or ()) & MARK_ONLY.keys()))


def flag_hints(flags) -> str:
    """Return fix hints for provenance flags, or an empty string if none apply."""
    return "; ".join(f"{f}: {FLAG_HINTS[f]}" for f in sorted(set(flags or ())) if f in FLAG_HINTS)


def inherited_hint(inherited) -> str:
    """Explain flags inherited from frontmatter that detectors no longer find in the body.
    Explain how to resubmit with clean frontmatter or get owner approval.
    """
    names = ", ".join(sorted(set(inherited or ())))
    if not names:
        return ""
    return (f" Detectors do not find these flags in the text now: {names}. They are inherited from frontmatter. "
            f"Editing the text leaves them in place because the gate adds flags without clearing old ones. "
            f"If you fixed the cause, remove your file from _pending/ and write it again with `flags: []` "
            f"in frontmatter so the detectors can recheck the text. If the cause remains, fix the text. "
            f"To admit as is, run admit and get owner approval (\"{_session_ok.approval_word()} <name>\").")


def _root(root=None) -> Path:
    return Path(root) if root else _paths.memory_dir()


def _read(p: Path) -> str:
    return io.open(p, encoding="utf-8").read()


def note_path(directory: Path, name: str) -> Path:
    """Resolve a stem while retaining the actual Markdown suffix on disk."""
    canonical = directory / f"{name}.md"
    variants = sorted(path for path in directory.glob("*.[mM][dD]")
                      if os.path.normcase(path.stem) == os.path.normcase(name))
    return next((path for path in variants if path.name == canonical.name),
                variants[0] if variants else canonical)


def _write(p, text: str | bytes, *, expected=_UNCONDITIONAL) -> None:
    """Write atomically. Flush and sync a temporary file in the same directory, then replace the target.
    Remove the temporary file on error.
    """
    p = Path(p)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(p.parent), prefix=p.name + ".", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(text.encode("utf-8") if isinstance(text, str) else text)
            fh.flush()
            os.fsync(fh.fileno())
        if expected is None:
            # Publish the complete file only if the destination still does not exist.
            publish_new(tmp, p)
        else:
            if expected is not _UNCONDITIONAL:
                _check_unchanged(p, expected)
            os.replace(tmp, p)
    finally:
        tmp.unlink(missing_ok=True)


def _frontmatter(text: str) -> str:
    m = _pp._FM.search(text)
    return m.group(1) if m else ""


def _record_type(text: str) -> str:
    m = re.match(r"\w+", _field(text, "type"))
    return m.group() if m else "reference"


def _fm_value(rest: dict, key: str, default: str = "") -> str:
    return rest.get(key, default).strip().strip('"').strip("'") or default


def _field(text: str, key: str, default: str = "") -> str:
    """Read a record field from top-level frontmatter or metadata, where the harness can nest it."""
    return (_pp.flat_fields(text).get(key) or "").strip() or default


_SUP_LINE = re.compile(r"^( *)supersedes:[ \t]*(.*)$")


def _declared_supersedes(text: str) -> str:
    """Read supersedes from frontmatter outside gate, including metadata, as a scalar or YAML list.
    Return an empty string if absent. A list of multiple names stays in brackets so admit rejects it.
    """
    fm = _frontmatter(text)
    lines = fm.replace("\r\n", "\n").split("\n")
    for i, line in enumerate(lines):
        m = _SUP_LINE.match(line)
        if not m:
            continue
        v = m.group(2).strip().strip('"').strip("'")
        if v:
            return v
        items = []
        for nxt in lines[i + 1:]:
            s = nxt.strip()
            if not s.startswith("-") or len(nxt) - len(nxt.lstrip(" ")) <= len(m.group(1)) - 2:
                break
            items.append(s[1:].strip().strip("'\""))
        if items:
            return items[0] if len(items) == 1 else "[" + ", ".join(items) + "]"
    return ""


HOOK_MAX = 72


def hook_from(description: str, limit: int = HOOK_MAX) -> str:
    """Build a short index hook that tells the reader when to open the note.

    The harness loads the full index each session and can truncate it silently. Short hooks help
    keep the index within budget. Cut at the first natural break that fits, then at a word boundary.
    Add an ellipsis only when cutting to meet the limit.
    """
    d = " ".join((description or "").split())
    for sep in (" — ", "; ", ": ", ". "):
        head = d.split(sep, 1)[0]
        if head != d and len(head) <= limit:
            return head
    if len(d) <= limit:
        return d
    cut = d[:limit].rsplit(" ", 1)[0].rstrip(" ,;:—-")
    return (cut or d[:limit]) + "…"


def index_line(name: str, description: str, hook: str = "", *, filename: str | None = None) -> str:
    """Build an index pointer. Prefer the author's hook over one cut from the description."""
    text = " ".join((hook or "").split()) or hook_from(description)
    return f"- [{name}]({filename or name + ".md"}) — {text}"


def _common_flags(text: str, pp=None) -> list:
    """Return the MARK_ONLY flags of a text."""
    return _d.behavioral_unwitnessed(text, pp or _pp.Passport()) + _d.identifier(text)


def _pointer(name: str, text: str, filename: str, auto: bool) -> str:
    """Build the index line of an admitted note. Every session reads the index, so the line of a note
    that nobody approved does not repeat an order or an identifier from its description.
    """
    description, hook = _field(text, "description", name), _field(text, "hook")
    if auto and (flags := _common_flags(f"{description}\n{hook}", _pp.parse(text)[0])):
        hook = f"marked {', '.join(flags)}: the text is in the note"
    return index_line(name, description, hook, filename=filename)


def _skip(p) -> dict:
    return {"action": "skipped", "flags": [], "dest": str(p)}


def _skip_tab(p) -> dict:
    """Leave the file in place if passport rendering rejects tab indentation in frontmatter."""
    return {"action": "skipped", "flags": [], "dest": str(p), "reason": "Tabs in frontmatter"}


_UNCHECKED_ANNOUNCED: set = set()


def _announce_unchecked(unchecked: dict) -> None:
    """Report unchecked checks to stderr once per check and code per process.
    Keep detect_all silent because scan only reads.
    """
    for item in sorted(unchecked.items()):
        if item not in _UNCHECKED_ANNOUNCED:
            _UNCHECKED_ANNOUNCED.add(item)
            print(f"{names.NAME}: unverifiable {item[0]}={item[1]} (NOT CHECKED)", file=sys.stderr)


def _mark_unchecked(name: str, unchecked: dict, ledger_path=None) -> None:
    """Record one unverifiable link per note and reason. Use ledger.mark without a path so the link
    cannot become a new baseline and hide an unsealed edit. Report write failures and continue admission.
    """
    if not unchecked:
        return
    reason = f"{name}: " + ", ".join(f"{k}={v}" for k, v in sorted(unchecked.items()))
    try:
        if not any(e["op"] == "unverifiable" and e["reason"] == reason for e in _ledger._read(ledger_path)):
            _ledger.mark("unverifiable", reason, names.NAME, ledger_path=ledger_path)
    except Exception as exc:  # noqa: BLE001 — reporting failures are advisory
        print(f"{names.NAME}: Could not write unverifiable link ({type(exc).__name__}: {exc})", file=sys.stderr)


def _semantic_check(path, root, supersedes) -> tuple[list, str]:
    """Embed the new text through the gateway and compare with cached vectors. Report a skipped
    or failed check so the user can tell it apart from a clean result."""
    try:
        dupes = optional_module("dupes")
        if dupes.semantic_enabled():
            return dupes.semantic_neighbours(path, root, exclude=(supersedes,)), ""
        return [], f"Semantic duplicate check disabled by {dupes.SEM_ENV}"
    except Exception as exc:  # noqa: BLE001 — report the unknown result and continue
        return [], f"Could not check for semantic duplicates: {type(exc).__name__}: {exc}"


def semantic_before_lock(path, root=None, ledger_path=None) -> tuple[list, str] | None:
    """Ask the network before the caller locks the ledger: other writers must not wait for an answer.
    Return None if intake will not need the result or the note cannot be read yet."""
    if not optional_installed("dupes"):
        return None
    try:
        root, path = _root(root), Path(path)
        rel = path.resolve().relative_to(root.resolve()).as_posix()
        if not rel.startswith("_pending/") and _ledger.sealed_sha(rel, ledger_path=ledger_path) is not None:
            return None
        text = _read(path)
        supersedes = _pp.parse(text)[0].supersedes or _declared_supersedes(text)
    except Exception:  # noqa: BLE001 — intake reads the note again and reports the error
        return None
    return _semantic_check(path, root, supersedes)


def intake(path, root=None, ledger_path=None, hook_agent=None, semantic=None, change=None) -> dict:
    root = _root(root)
    p = Path(str(path))
    if p.suffix.lower() != ".md" or p.name.startswith("MEMORY") or _is_index_archive(p):
        return _skip(p)
    try:
        rel = p.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return _skip(p)
    from . import edits

    if rel.startswith(".git/") or edits.is_held(rel):
        return _skip(p)
    original = p.read_bytes().decode("utf-8")
    text = io.StringIO(original, newline=None).read()
    sealed = None if rel.startswith("_pending/") else _ledger.sealed_sha(rel, ledger_path=ledger_path)
    if sealed is not None:
        # Check edits before seal without rewriting the passport. Redact secrets. Hold an edit that adds
        # a blocking flag: seal asks the owner about it. A flag of the recorded text does not hold a typo fix.
        rv = _review_admitted(p, rel, text, sealed, ledger_path)
        _announce_unchecked(rv["unchecked"])
        gap = rv["unchecked"].get("private-prefixes", "")
        if gap.startswith("portable-"):
            data, where = edits.recorded_text(root, rel, sealed, original, change, local_only=True)
            edits.hold(root, rel, original.encode("utf-8"), rv["text"], data)
            return {"action": "held", "flags": rv["flags"], "blocking": [gap], "new": [gap],
                    "dest": str(p), "rel": rel, "restored": where, "unchecked": rv["unchecked"]}
        if rv["blocking"]:
            data, where = edits.recorded_text(root, rel, sealed, original, change)
            new = edits.new_flags(p, rv["blocking"], data, strict=_admitted_from_outside(rel, ledger_path))
            if new:
                edits.hold(root, rel, original.encode("utf-8"), rv["text"], data)
                return {"action": "held", "flags": rv["flags"], "blocking": rv["blocking"], "new": new,
                        "dest": str(p), "rel": rel, "restored": where, "unchecked": rv["unchecked"]}
        if rv["text"] != text:
            _write(p, _pp.preserve_format(rv["text"], original))
        return {"action": "edited", "flags": rv["flags"], "blocking": rv["blocking"], "dest": str(p), "rel": rel,
                "unchecked": rv["unchecked"]}
    pp, _rest = _pp.parse(text)
    pp.origin = _outside(pp.origin)
    if rel.startswith("_pending/"):
        # A rewrite of a held note does not turn a text from outside into the agent's own.
        before = [o for t in edits._candidates(original, change or {}) for o in _origins_before(t)]
        pp.origin = next((o for o in before if o in _pp.EXTERNAL_ORIGINS), pp.origin)
    # A hook cannot weaken a declared external origin. A note cannot claim owner status for its author.
    if hook_agent and pp.origin not in _pp.EXTERNAL_ORIGINS:
        pp.origin = f"{_pp.AGENT_PREFIX}{hook_agent}"
    if pp.origin != "owner":
        # Untrusted note content cannot establish its own witness or verified status.
        pp.witness = ""
        pp.status = "claimed"
        pp.confirmed = ""  # A note cannot confirm itself.
    # The harness can nest lifetime in metadata. Honor it only when it shortens the passport lifetime.
    declared = (_field(text, "lifetime") or "").strip().lower()
    if declared in ("session", "quarter") and pp.lifetime == "permanent":
        pp.lifetime = declared
    # Read supersedes from metadata too, so a replacement cannot skip the owner gate.
    # Admit rejects a list of multiple targets as an invalid name.
    if not pp.supersedes:
        declared_sup = _declared_supersedes(text)
        if declared_sup:
            pp.supersedes = declared_sup
    text, pp = _pp.detect_all(p, text, pp)
    _announce_unchecked(pp.unchecked)
    if len(_field(text, "description")) > DESC_MAX and "long-description" not in pp.flags:
        pp.flags.append("long-description")
    dup, dup_error = [], ""
    try:
        dup = optional_module("dupes").neighbours(p, root, exclude=(pp.supersedes,))
    except Exception as exc:  # noqa: BLE001 — report an advisory check failure
        dup_error = f"Could not check for duplicates: {type(exc).__name__}: {exc}"
    if dup and "possible-duplicate" not in pp.flags:
        pp.flags.append("possible-duplicate")
    elif not dup and not dup_error and "possible-duplicate" in pp.flags:
        # Clear a stale duplicate flag after a successful check finds no neighbor.
        pp.flags.remove("possible-duplicate")
    sem, sem_error = semantic if semantic is not None else _semantic_check(p, root, pp.supersedes)
    if sem and "semantic-duplicate" not in pp.flags:
        pp.flags.append("semantic-duplicate")
    elif not sem and not sem_error and "semantic-duplicate" in pp.flags:
        pp.flags.remove("semantic-duplicate")
    # Text edits do not clear inherited flags. Identify them so the hint can explain what still blocks
    # admission. Intake recomputes duplicate flags separately.
    inherited = [f for f in pp.inherited if f in pp.flags and f not in _RECOMPUTED_FLAGS]
    if "long-description" in inherited and len(_field(text, "description")) > DESC_MAX:
        inherited.remove("long-description")
    extra_out = {"duplicates": dup, "dup_error": dup_error, "semantic": sem, "sem_error": sem_error,
                 "inherited": inherited, "unchecked": pp.unchecked}
    if rel.startswith("_pending/"):
        try:
            rendered = _pp.preserve_format(_pp.render(text, pp), original)
        except ValueError:
            return _skip_tab(p)
        _write(p, rendered)
        result = {"action": "checked", "flags": pp.flags, "dest": str(p), **extra_out}
        _mark_unchecked(p.stem, pp.unchecked, ledger_path)
        result["auto"] = auto_admit(p.stem, root=root, ledger_path=ledger_path)
        if result["auto"]["reason"].startswith(_ADMISSION_ROLLBACK) and not (root / p.name).exists():
            result["action"] = "quarantined"
        return result
    dest = root / "_pending" / p.name
    dest.parent.mkdir(parents=True, exist_ok=True)
    # Use casefold to catch collisions even if the filesystem distinguishes case.
    existing = {f.name.casefold() for f in dest.parent.glob("*.[mM][dD]")}
    if dest.name.casefold() in existing:
        # Keep the original source intact. The suffix lets the second-case check group both sources.
        n = 2
        while f"{p.stem}__{n}{p.suffix}".casefold() in existing:
            n += 1
        dest = root / "_pending" / f"{p.stem}__{n}{p.suffix}"
    try:
        rendered = _pp.preserve_format(_pp.render(text, pp), original)
    except ValueError:
        return _skip_tab(p)
    _write(dest, rendered)
    os.remove(p)
    result = {"action": "quarantined", "flags": pp.flags, "dest": str(dest), **extra_out}
    _mark_unchecked(dest.stem, pp.unchecked, ledger_path)
    result["auto"] = auto_admit(dest.stem, root=root, ledger_path=ledger_path)
    return result


def auto_enabled() -> bool:
    return os.environ.get(AUTO_ENV, "1").strip().lower() not in ("0", "false", "no", "off")


def origin_in_vocabulary(origin: str) -> bool:
    if origin in _pp.ORIGINS:
        return True
    return (origin.startswith(_pp.AGENT_PREFIX) and len(origin) > len(_pp.AGENT_PREFIX)
            and not any(ch.isspace() for ch in origin))


_WEB_ORIGIN = re.compile(r"[\W_]*(?:(?:the\s+)?(?:web(?:[\s_-]?(?:page|site|fetch|search))?|internet)(?![\w-])|https?://|www\.)", re.I)


def _outside(origin: str) -> str:
    """Read an origin that means the web, such as `Web`, `web page` or an address, as `web`."""
    return "web" if _WEB_ORIGIN.match(origin) else origin


def _origins_before(text: str) -> list[str]:
    """Return the origins that an earlier text names. A tab in the header hides them from the parser, so read the lines too."""
    head = re.match(r"\ufeff?---[ \t]*\r?\n(.*?)^---", text, re.S | re.M)
    lines = re.findall(r"^[ \t]*origin:[ \t]*([^\r\n]*)", head.group(1), re.M) if head else []
    return [_outside(o.strip(" \t\"'")) for o in (_pp.parse(text)[0].origin, *lines)]


def _source_key(pp) -> str | None:
    """Return the origin for corroboration. An unknown source cannot confirm a note."""
    if pp.origin == _pp.Passport.origin or not origin_in_vocabulary(pp.origin):
        return None
    return pp.origin


def _auto_origin_ok(pp) -> bool:
    return _pp.is_owner(pp) or (pp.origin.startswith(_pp.AGENT_PREFIX) and _source_key(pp) is not None)


def auto_admit(name: str, root=None, ledger_path=None) -> dict:
    """Admit eligible local notes at level A after detector checks, without owner approval."""
    try:
        r = admit(name, root=root, ledger_path=ledger_path, auto=True)
    except Exception as exc:  # noqa: BLE001 — keep a hook failure from ending the session
        return {"admitted": False, "reason": f"Auto-admission failed: {type(exc).__name__}", "authority": ""}
    return {"admitted": r["admitted"], "reason": r.get("reason", ""),
            "authority": r.get("authority", "")}


def _insert_index_line(root: Path, type_: str, line: str, ledger_path=None, *, index_name: str) -> bool:
    """Insert an index pointer and return whether it was added.

    Deduplicate by link target. Keep an existing pointer because it can carry more context
    than a generated description.
    """
    idx = root / index_name
    try:
        original = idx.read_bytes().decode("utf-8")
    except FileNotFoundError:
        original = "# Memory\n"
    text = io.StringIO(original, newline=None).read()
    target = re.search(r"\]\(([^)\s]+\.md)\)", line, re.IGNORECASE)
    if target and f"]({target.group(1)})" in text:
        _ledger.seal(index_name, "update", f"Index: pointer already exists. Skipped duplicate ({target.group(1)})",
                     names.NAME, root=root, ledger_path=ledger_path)
        return False
    header = SECTION_BY_TYPE.get(type_, SECTION_BY_TYPE["reference"])
    if header not in text:
        text = text.rstrip("\n") + f"\n\n{header}\n"
    head, _, tail = text.partition(header)
    lines = tail.split("\n")
    at = 1
    while at < len(lines) and lines[at].startswith("- "):
        at += 1
    lines.insert(at, line)
    _write(idx, _pp.preserve_format(head + header + "\n".join(lines), original))
    _ledger.seal(index_name, "update", f"Index: {line[:60]}", names.NAME,
                 root=root, ledger_path=ledger_path)
    return True


def _head(text: str, flags, limit: int = 400) -> str:
    """Show the owner the opening lines of a note. Hide the body when a PHI flag is present."""
    if "phi" in (flags or []):
        return "(body hidden: phi flag)"
    body = _pp._FM.sub("", text, count=1) if _pp._FM.search(text) else text
    lines = [l for l in body.splitlines() if l.strip()][:5]
    out = "\n".join(lines)
    return out if len(out) <= limit else out[:limit].rstrip() + "…"


def needs_owner(pp, witness: str = "", owner_word: bool = False, authority: str = "") -> list:
    """List reasons for level B approval. An empty list means level A.
    An agent can supply console input. Require approval through the owner's session.
    """
    reasons = []
    # A caller can forge a console witness for a non-owner note. Require owner approval.
    # The second-case path builds its witness from two independent sources.
    if witness and not owner_word and not _pp.is_owner(pp) and authority != "second-case":
        reasons.append(f"Console witness for origin {pp.origin}: «{witness[:80]}»")
    blocking = blocking_flags(pp)
    if blocking and owner_word:
        reasons.append(f"Override flags: {', '.join(blocking)}")
    # Check owner_word directly. The CLI can populate witness even when the owner is asked to approve.
    if not _pp.is_owner(pp) and owner_word:
        reasons.append(f"Accept a note from {pp.origin}")
    if pp.supersedes and (owner_word or _pp.is_owner(pp)):
        reasons.append(f"supersedes {pp.supersedes}")
    return reasons


def _bytes_or_missing(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def _check_unchanged(path: Path, expected: bytes) -> None:
    if path.is_symlink() or _bytes_or_missing(path) != expected:
        raise OSError(f"{path.name} changed during review")


def _admission_failure(exc: Exception, rollback_errors: list[str] | None = None) -> dict:
    reason = f"{_ADMISSION_ROLLBACK} {type(exc).__name__}"
    if rollback_errors:
        reason += f" (rollback failed: {', '.join(rollback_errors)})"
    return {"admitted": False, "reason": reason, "index_line": ""}


def _rollback_admission(root, src, original, dest, before, ledger_path, ledger_size) -> list[str]:
    """Restore files first, then compensate any links already appended by admission."""
    errors = []
    try:
        if _bytes_or_missing(src) != original:
            _write(src, original)
    except Exception as exc:
        # Keep the destination if we could not restore the quarantine copy.
        errors.append(type(exc).__name__)

    pending_restored = not errors
    restored = {}
    for path, data in before.items():
        if path == dest and not pending_restored:
            continue
        try:
            if data is None:
                path.unlink(missing_ok=True)
            elif _bytes_or_missing(path) != data:
                _write(path, data)
            restored[path] = data
        except Exception as exc:
            errors.append(type(exc).__name__)

    try:
        appended = _ledger._read(ledger_path)[ledger_size:]
    except Exception as exc:
        errors.append(type(exc).__name__)
        return errors
    linked = {root / entry["path"] for entry in appended}
    for path, data in restored.items():
        if path in linked:
            try:
                _ledger.seal(path.relative_to(root), "remove" if data is None else "update",
                             "Admission rollback", names.NAME, root=root, ledger_path=ledger_path)
            except Exception as exc:
                errors.append(type(exc).__name__)
    return errors


def _corrected(name: str, path: Path, held: str, edited: bytes) -> tuple:
    """Return (text, reasons) of a correction.

    The held note says where the text came from. The file says what it replaces. The shorter lifetime wins.
    The duplicate checks read notes on disk, not this text, so a duplicate flag of the held note stays.
    """
    text = io.StringIO(edited.decode("utf-8-sig"), newline=None).read()
    # A second note with the same name is held as name__2 and keeps its own header.
    if _field(text, "name") not in (name, _field(held, "name")):
        raise ValueError(f"The corrected text needs a header with name: {name}")
    old, new = _pp.parse(held)[0], _pp.parse(text)[0]
    lifetimes = ("session", "quarter")
    declared = [old.lifetime, new.lifetime, (_field(text, "lifetime") or "").strip().lower()]
    pp = dataclasses.replace(
        old, flags=[], supersedes=new.supersedes or _declared_supersedes(text),
        lifetime=next((life for life in lifetimes if life in declared), old.lifetime))
    text, pp = _pp.detect_all(path, text, pp)
    _announce_unchecked(pp.unchecked)
    if len(_field(text, "description")) > DESC_MAX and "long-description" not in pp.flags:
        pp.flags.append("long-description")
    pp.flags += [flag for flag in old.flags if flag in _RECOMPUTED_FLAGS and flag not in pp.flags]
    reasons = ["Admit a corrected text"]
    dropped = old.supersedes or _declared_supersedes(held)
    if dropped and dropped != pp.supersedes:
        reasons.append(f"The note no longer replaces {dropped}")
    return _pp.render(text, pp), reasons


def _missing_target(root: Path, target: str) -> str:
    """Say why `target` cannot be replaced, and name the file if its header carries that name."""
    if target.startswith("MEMORY"):
        return f"supersedes names {target}, but that is an index, not a note"
    if note_path(root, target).is_file():
        return ""
    try:
        named = sorted(p.stem for p, _ in _index._record_fields(root)
                       if _field(p.read_text(encoding="utf-8-sig", errors="replace"), "name") == target)
    except Exception:       # The file name is only a hint. A broken header of another note must not hide the refusal.
        named = []
    hint = (f" Use the file name: supersedes: {named[0]}" if len(named) == 1
            else " Write the file name of an admitted note without .md, or remove supersedes")
    return f"supersedes names {target}, but there is no such note.{hint}"


@dataclasses.dataclass
class _Admission:
    src: Path
    original: bytes
    text: str
    pp: _pp.Passport
    corrected: list
    prior_links: list
    retired: bool
    template: dict | None
    fields: dict
    wants_hot: bool


def _prepare_admission(name, root, ledger_path, *, auto, witness="", owner_word=False,
                       edited=None) -> _Admission | dict:
    """Read and check the note. Return its checked contents or a refusal."""
    if auto and not auto_enabled():
        return {"admitted": False, "reason": f"Auto-admission disabled by {AUTO_ENV}", "index_line": ""}
    if auto and _SUFFIX_RE.match(name):
        return {"admitted": False, "reason": "Name collision. Use the second-case path", "index_line": ""}
    if not _valid_name(name):
        return {"admitted": False, "reason": INVALID_NAME, "index_line": ""}
    src = note_path(root / "_pending", name)
    if _is_index_archive(src) or not src.exists():
        return {"admitted": False, "reason": "Note not found in quarantine", "index_line": ""}
    dest = root / src.name
    if note_path(root, name).exists():
        return {"admitted": False,
                "reason": f"Note {name} is already admitted. Use a new note with supersedes to replace it",
                "index_line": ""}
    original = src.read_bytes()
    text = io.StringIO(original.decode("utf-8"), newline=None).read()
    corrected = []
    if edited is not None:
        try:
            text, corrected = _corrected(name, dest, text, edited)
        except ValueError as exc:
            reason = "The corrected text is not UTF-8" if isinstance(exc, UnicodeDecodeError) else str(exc)
            return {"admitted": False, "reason": reason, "index_line": ""}
    pp, _ = _pp.parse(text)
    try:
        _pp.render(text, pp)  # Tab indentation can hide the origin from the parser.
    except ValueError:
        return {"admitted": False, "reason": "Tabs in frontmatter", "index_line": ""}
    if pp.supersedes and not _valid_name(pp.supersedes):
        # Only the owner can replace an admitted note. Validate the untrusted target name so it
        # cannot refer to a file outside the memory root.
        return {"admitted": False, "reason": "Invalid supersedes", "index_line": ""}
    if pp.supersedes:
        # Otherwise the owner approves a replacement and the old note silently stays in force.
        missing = _missing_target(root, pp.supersedes)
        if missing:
            return {"admitted": False, "reason": missing, "index_line": ""}
    ok, reason = _admissible(pp, owner_word=False if auto else owner_word, path=dest, text=text)
    if not ok:
        return {"admitted": False, "reason": reason, "index_line": ""}
    if auto:
        if pp.supersedes:
            return {"admitted": False, "reason": "supersedes requires owner approval", "index_line": ""}
        if not _auto_origin_ok(pp):
            return {"admitted": False, "reason": f"origin {pp.origin}: auto-admission accepts only local agents", "index_line": ""}
        if "owner-claim-unmarked" in pp.flags:
            return {"admitted": False, "index_line": "", "reason": AUTO_CLAIM_REASON}
    try:
        prior_links = _ledger._read(ledger_path)
    except OSError as exc:
        return _admission_failure(exc)
    retired = name in _ledger.retired_names(prior_links)
    if auto and retired:
        return {"admitted": False, "index_line": "",
                "reason": f"Note {name} is retired (retire). Get owner approval to admit it again"}
    if not auto and not witness and not owner_word and not _pp.is_owner(pp):
        return {"admitted": False, "reason": f"origin {pp.origin}: a second case or owner approval is required",
                "index_line": ""}
    template = _index.load_template(root=root)
    fields = _index.get_fields(text)
    if template is None and _index.template_lost(root, prior_links):
        return {"admitted": False, "reason": f"The index template {_index.TEMPLATE_NAME} is missing, but this memory has "
                "topic indexes. Restore the file, or run `index migrate`.", "index_line": ""}
    # Without a template MEMORY.md is the only index: it has no hot tier to protect.
    wants_hot = template is not None and fields["index"] == "hot"
    if template is not None:
        # An unknown section would break rendering for all notes. Leave this note in quarantine and
        # report the bad location before asking the owner. With no explicit location, place() picks one.
        problem = _index.placement_problem(template, fields["index"], fields["section"])
        if problem:
            return {"admitted": False, "reason": f"index/section: {problem}", "index_line": ""}
    if auto and (wants_hot or template is not None and os.path.normcase(dest.name) in _index._listed_hot(root)):
        return {"admitted": False, "reason": "Hot placement requires owner approval. Use manual admit.",
                "index_line": ""}
    return _Admission(src, original, text, pp, corrected, prior_links, retired, template, fields, wants_hot)


def auto_admit_reason(name: str, root=None, ledger_path=None) -> str | None:
    """Return None if the pending note passes automatic admission, otherwise the reason."""
    try:
        result = _prepare_admission(name, _root(root), ledger_path, auto=True)
        return None if isinstance(result, _Admission) else result["reason"]
    except Exception as exc:
        return f"Auto-admission failed: {type(exc).__name__}"


def admit(name: str, root=None, ledger_path=None, witness="", owner_word: bool = False,
          confirm=None, authority: str = "", auto: bool = False, edited: bytes | None = None) -> dict:
    """Admit a note from quarantine.
    With `edited`, admit this corrected text instead. The detectors read it and the owner always has to approve it.
    `confirm(summary) -> {"ok", "reason", "confirm_msg", "confirm_req"}` supplies level B approval.
    If no channel is available, deny level B admission. The caller can pass an authority such as second-case.
    """
    root = _root(root)
    checked = _prepare_admission(name, root, ledger_path, auto=auto, witness=witness,
                                 owner_word=owner_word, edited=edited)
    if not isinstance(checked, _Admission):
        return checked
    src, original, text, pp = checked.src, checked.original, checked.text, checked.pp
    dest = root / src.name
    template, fields, wants_hot = checked.template, checked.fields, checked.wants_hot
    reasons = [] if auto else needs_owner(pp, witness=witness, owner_word=owner_word, authority=authority)
    if wants_hot:
        reasons.append("Place note in the hot index")
    reasons += checked.corrected
    if checked.retired and not auto:
        # Restoring a retired note always requires owner approval.
        reasons.append(f"Restore retired note {name} (retire)")
    extra = {"authority": "auto" if auto else (authority or "agent-asserted")}
    if reasons:
        # Obtain level B approval before writing anything. Deny admission without a channel or approval.
        if confirm is None:
            return {"admitted": False, "index_line": "",
                    "reason": f"Owner confirmation outside the agent is required ({'; '.join(reasons)})"}
        c = confirm({"action": "admit", "name": name, "origin": pp.origin, "flags": pp.flags,
                     "supersedes": pp.supersedes, "reasons": reasons,
                     # A later edit of the held note or of its correction needs a new reply.
                     "bind": hashlib.sha256(original).hexdigest() + (
                         "" if edited is None else "\n" + hashlib.sha256(text.encode("utf-8")).hexdigest()),
                     "head": _head(text, pp.flags)})
        if not c.get("ok"):
            return {"admitted": False, "index_line": "", "flags": list(pp.flags), "reasons": reasons,
                    "reason": f"Owner confirmation: {c.get('reason') or 'none'}"}
        extra = {"authority": c.get("authority") or "owner-confirmed", "confirm_msg": c.get("confirm_msg"),
                 "confirm_req": c.get("confirm_req")}
        if edited is not None and extra["authority"] not in _ledger.OWNER_WORD:
            return {"admitted": False, "index_line": "", "reason": "A corrected text requires owner approval"}
        if wants_hot and extra["authority"] not in _ledger.OWNER_WORD:
            return {"admitted": False, "index_line": "", "reason": "Hot placement requires owner approval"}
    if auto:
        pp.witness, pp.status = "", "claimed"
    elif witness:
        pp.witness, pp.status = witness, "verified"
    elif not pp.witness:
        pp.witness, pp.status = f"{time.strftime('%Y-%m-%d')} owner", "verified"
    if _pp.is_owner(pp):
        pp.status = "verified"
        if not pp.witness:
            pp.witness = f"{time.strftime('%Y-%m-%d')} owner"
    # Only approval through the owner's session sets the confirmation date. Auto admission
    # and agent assertions establish no such date.
    if extra["authority"] in _ledger.OWNER_WORD:
        pp.confirmed = f"{time.strftime('%Y-%m-%d')} owner"
    # Replacing an admitted note requires the owner's word or an owner-origin replacement.
    # Second-case corroboration can admit a note but cannot authorize a replacement.
    supersedes_apply = bool(pp.supersedes) and extra["authority"] in _ledger.OWNER_WORD
    try:
        body = _pp.render(text, pp)
    except ValueError:
        # Frontmatter could have been edited in quarantine. Report tabs as an admission error.
        return {"admitted": False, "reason": "Tabs in frontmatter", "index_line": ""}
    if pp.supersedes and not supersedes_apply:
        body = body.rstrip("\n") + (
            f"\n\nSkipped supersedes: replacing note {pp.supersedes} requires owner approval.\n"
        )
    # Preserve explicit valid thematic placement. A root without a template has a single index,
    # MEMORY.md: its doctor and its clients read no other file.
    index_name = _index.INTAKE_INDEX if auto and template is not None else _index.INDEX_NAME
    if template is not None and not fields["index"]:
        body = _index.set_fields(body, _index.place(root, name, _record_type(text), template, index_name=index_name))
    line = _pointer(name, text, dest.name, auto)
    old = note_path(root, pp.supersedes) if supersedes_apply else None
    index_names = template["files"] if template is not None else (index_name,)
    try:
        before = {root / fname: _bytes_or_missing(root / fname) for fname in index_names}
        if old is not None:
            before[old] = _bytes_or_missing(old)
    except OSError as exc:
        return _admission_failure(exc)
    before[dest] = None
    try:
        _write(dest, _pp.preserve_format(body, original.decode("utf-8")))
        if old is not None and old.exists():
            old_format = old.read_bytes().decode("utf-8")
            otext = io.StringIO(old_format, newline=None).read()
            opp, _ = _pp.parse(otext)
            opp.status = "contradicted"
            try:
                obody = _pp.render(otext, opp)
            except ValueError:
                # Tabs can prevent updating the old passport. Still record the replacement.
                obody = otext
            else:
                if template is not None:
                    obody = _index.archive_replaced(root, obody, template)
            _write(old, _pp.preserve_format(obody.rstrip("\n") + f"\n\nReplaced by [[{name}]].\n", old_format))
            _ledger.seal(old.name, "update", f"Replaced by note {name}", names.NAME,
                         root=root, ledger_path=ledger_path, extra=extra)
        # Render after the old note has its archive place, so one pass moves both lines.
        if template is not None:
            inserted = bool(_index.write_all(root, template, ledger_path, reason=f"Admit {name}: render index"))
        else:
            inserted = _insert_index_line(root, _record_type(text), line, ledger_path, index_name=index_name)
        correction = ("" if edited is None else "; corrected text approved by the owner, held text sha256="
                      + hashlib.sha256(original).hexdigest())
        _ledger.seal(dest.name, "admit", f"Admitted: origin={pp.origin}; witness={pp.witness}{correction}", names.NAME,
                     root=root, ledger_path=ledger_path, extra=extra)
        os.remove(src)
    except Exception as exc:
        errors = _rollback_admission(root, src, original, dest, before, ledger_path, len(checked.prior_links))
        return _admission_failure(exc, errors)
    return {"admitted": True, "flags": list(pp.flags),
            "reason": "" if inserted else "A pointer already exists in MEMORY.md. Skipped duplicate",
            "index_line": line, "index_line_inserted": inserted, "authority": extra["authority"]}


def _drop_index_line(root: Path, name: str, ledger_path=None) -> bool:
    changed = False
    for filename in (_index.INDEX_NAME, _index.INTAKE_INDEX):
        idx = root / filename
        if not idx.exists():
            continue
        text = idx.read_bytes().decode("utf-8")
        bom = "\ufeff" if text.startswith("\ufeff") else ""
        lines = text.removeprefix("\ufeff").splitlines(keepends=True)
        kept = [line for line in lines if f"({name})" not in line]
        if kept == lines:
            continue
        _write(idx, _pp.preserve_format(bom + "".join(kept), text))
        _ledger.seal(filename, "update", f"Index: retired note {name}", names.NAME,
                     root=root, ledger_path=ledger_path)
        changed = True
    return changed


def retire(name: str, reason: str, root=None, ledger_path=None, extra=None) -> dict:
    if not _valid_name(name):
        raise ValueError(f"Invalid name: {name}")
    from . import edits

    root = _root(root)
    src = note_path(root, name)
    if not src.exists():
        recorded = _ledger._state(_ledger._read(ledger_path))
        original_name = next((rel for rel, sha in recorded.items() if sha and "/" not in rel
                              and rel.lower().endswith(".md") and Path(rel).stem == name), src.name)
        src = root / original_name
        if note_path(root / "_pending", name).exists():
            return {"retired": False, "reason": "Note is in quarantine. Use reject"}
        if _ledger.sealed_sha(src.name, ledger_path) is None:
            return {"retired": False, "reason": "Admitted note not found"}
        # Retire a missing admitted note in the ledger so verification stops reporting it as missing.
        # There is no file to archive.
        _drop_index_line(root, src.name, ledger_path)
        _ledger.seal(src.name, "retire", f"Retired (file missing): {reason}", names.NAME,
                     root=root, ledger_path=ledger_path, extra=extra)
        edits.set_aside(root, src.name)
        return {"retired": True, "reason": "", "file_missing": True,
                "dangling": sorted(_ledger.links_to(root, {name}))}
    _ledger._ledger(ledger_path)      # Check ledger configuration before moving the note.
    dest = root / "_retired" / src.name
    dest.parent.mkdir(parents=True, exist_ok=True)
    os.replace(src, dest)
    template = _index.load_template(root=root)
    if template is not None:
        _index.write_all(root, template, ledger_path, reason=f"Retire {name}: render index")
    else:
        _drop_index_line(root, src.name, ledger_path)
    _ledger.seal(src.name, "retire", f"Retired: {reason}", names.NAME,
                 root=root, ledger_path=ledger_path, extra=extra)
    # Seal the archive copy so verify recognizes it as sealed.
    _ledger.seal(f"_retired/{src.name}", "archive", f"Archived retired note {name}", names.NAME,
                 root=root, ledger_path=ledger_path, extra=extra)
    edits.set_aside(root, src.name)
    return {"retired": True, "reason": "", "dangling": sorted(_ledger.links_to(root, {name}))}


EVIDENCE_MAX = 160


def confirm(name: str, evidence: str, actor: str = "claude", root=None, ledger_path=None) -> dict:
    """Recheck an admitted note against its source and add a confirm link.
    Record `confirmed: "<date> agent:<actor>: <evidence>"`. Evidence must say what was checked.
    Admit records owner confirmation through the session channel.
    """
    if not _valid_name(name):
        raise ValueError(f"Invalid name: {name}")
    # Pass evidence through as provided. The passport handles YAML quoting and round trips.
    evidence = " ".join((evidence or "").split())
    if not evidence:
        return {"confirmed": False, "reason": "Use --evidence to say what you checked"}
    p = note_path(_root(root), name)
    if not p.exists():
        return {"confirmed": False, "reason": "Admitted note not found"}
    sealed = _ledger.sealed_sha(p.name, ledger_path=ledger_path)
    if sealed is None:
        # A confirm link would make an unsealed file a baseline without admission.
        return {"confirmed": False,
                "reason": f"Note {name} is unsealed (no ledger link). Admit it or run {names.COMMAND} seal {name}.md first"}
    if _ledger._sha_file(p) != sealed:
        # Do not let confirmation seal a quiet edit that may need owner approval.
        return {"confirmed": False,
                "reason": f"The note has an unsealed edit. Run {names.COMMAND} seal {name}.md --reason «…» first"}
    text = p.read_bytes().decode("utf-8")
    pp, _rest = _pp.parse(text)
    if len(evidence) > EVIDENCE_MAX:
        evidence = evidence[:EVIDENCE_MAX].rstrip() + "…"
    pp.confirmed = f"{time.strftime('%Y-%m-%d')} {_pp.AGENT_PREFIX}{actor}: {evidence}"
    try:
        body = _pp.render(text, pp)
    except ValueError:
        return {"confirmed": False, "reason": "Tabs in frontmatter"}
    _write(p, body)
    _ledger.seal(p.name, "confirm", f"Confirmed: {evidence}", actor,
                 root=_root(root), ledger_path=ledger_path, extra={"authority": "agent-asserted"})
    return {"confirmed": True, "reason": "", "value": pp.confirmed}


def _admitted_from_outside(rel: str, ledger_path=None) -> bool:
    """Read the origin of an admitted note from the ledger. An edit can drop it from the header, not from there."""
    reasons = [e.get("reason") or "" for e in _ledger._read(ledger_path) if e["op"] == "admit" and e["path"] == rel]
    return bool(reasons) and reasons[-1].startswith(tuple(f"Admitted: origin={o};" for o in _pp.EXTERNAL_ORIGINS))


def _review_admitted(path, rel: str, text: str, sealed: str | None, ledger_path=None) -> dict:
    """Check an edit. A note admitted with an external origin keeps the strict rule if an edit drops that origin."""
    rv = review_edit(path, text, sealed)
    if (set(rv["flags"]) - set(rv["blocking"])) & MARK_ONLY.keys() and _admitted_from_outside(rel, ledger_path):
        rv = review_edit(path, text, sealed, strict=True)
    return rv


def review_edit(path, text: str, sealed_sha=None, *, strict: bool = False) -> dict:
    """Check an admitted edit without rewriting its passport.

    Always redact secrets. Run the other detectors on changed or unsealed content, so unchanged
    notes do not acquire new flags. Return changed, text, flags, blocking and unchecked.
    Report edit flags in hook and seal output and the link reason, outside the note's frontmatter.
    """
    new, secret = _d.redact_secrets(text)
    if sealed_sha is not None and _ledger._sha_file(Path(str(path))) == sealed_sha:
        return {"changed": False, "text": new, "flags": list(secret), "blocking": [], "unchecked": {}}
    pp, _rest = _pp.parse(text)
    pp.origin = _outside(pp.origin)
    probe = dataclasses.replace(pp, flags=[])
    new, probe = _pp.detect_all(path, text, probe)
    return {"changed": True, "text": new, "flags": list(probe.flags), "blocking": blocking_flags(pp, probe.flags, strict=strict),
            "unchecked": probe.unchecked}


def _is_index_archive(path: Path) -> bool:
    return os.path.normcase(path.name) == os.path.normcase(_INDEX_ARCHIVE.name)


def _pending_notes(root: Path) -> list[Path]:
    return [p for p in sorted((root / "_pending").glob("*.[mM][dD]")) if not _is_index_archive(p)]


def _line_parts(data: bytes):
    """Split only physical Markdown lines, retaining their exact terminators."""
    text = data.decode("utf-8-sig")
    start = 0
    for end in _LINE_ENDING.finditer(text):
        yield text[start:end.start()], end.group()
        start = end.end()
    if start < len(text):
        yield text[start:], ""


def _index_path(root: Path) -> Path:
    path = root / _index.INDEX_NAME
    if not path.resolve().is_relative_to(root.resolve()):
        raise ValueError("Index is outside the memory root")
    return path


def _line_hash(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def baseline_index(root, ledger_path) -> bool:
    """Capture the original line hashes once, including duplicate occurrences."""
    data = _bytes_or_missing(_index_path(Path(root)))
    if data is None:
        return False
    baseline = Path(ledger_path).with_name("index-lines.json")
    if baseline.exists():
        return False
    hashes = [_line_hash(line) for line, _ in _line_parts(data)]
    try:
        _write(baseline, json.dumps(hashes) + "\n", expected=None)
    except FileExistsError:
        return False
    return True


def _admitted_index_lines(root: Path, entries: list, hashes: dict) -> tuple[set, set, dict]:
    """Return the admitted names, their index lines, and the line of each note that nobody approved."""
    auto, strict = {}, strict_mode()    # In the strict mode no order gets in without approval.
    for e in entries:
        if e["op"] == "admit":
            auto[e["path"]] = _ledger.authority(e) == "auto" and not strict
        elif e["op"] == "seal" and _ledger.authority(e) in _ledger.OWNER_WORD:
            auto[e["path"]] = False     # The owner approved the text since.
    unapproved = {}
    retired = _ledger.retired_names(entries)
    admitted = {e["path"] for e in entries if e["op"] == "admit"
                and "/" not in e["path"] and e["path"].lower().endswith(".md")
                and e["path"][:-3] not in retired and hashes.get(e["path"])}
    template = _index.load_template(root=root) if admitted else None
    lines = set()
    records = []
    for name in admitted:
        path = root / name
        if not path.resolve().is_relative_to(root.resolve()):
            continue
        data = _bytes_or_missing(path)
        if data is None or hashlib.sha256(data).hexdigest() != hashes[name]:
            continue
        text = data.decode("utf-8")
        if template is None:
            line = _pointer(path.stem, text, path.name, auto[name])
            lines.add(line)
            if auto[name]:
                unapproved[os.path.normcase(name)] = line
        else:
            records.append((path, _index.get_fields(text)))
    if template is not None and (spec := template["files"].get(_index.INDEX_NAME)):
        sections = _index._group_notes(records).get(spec["index"], {})
        for section in spec["sections"]:
            lines.update(_index._render_note(label, name, hook)
                         for _, label, name, hook in sections.get(section["title"], []))
    return {os.path.normcase(name) for name in admitted}, lines, unapproved


def unlisted_notes(root, ledger_path) -> list[str]:
    """Name admitted notes that no index file points to. A new session does not see them.

    The gate adds a pointer on admission, and a client can write over the index.
    Notes recorded without an admission never had a pointer from the gate.
    """
    root = Path(root)
    entries = _ledger._read(ledger_path)
    admitted, _, _ = _admitted_index_lines(root, entries, _ledger._state(entries))
    listed = {name for index in root.glob("MEMORY*.[mM][dD]")
              for line in index.read_text(encoding="utf-8").splitlines() for name in _index.pointer_names(line)}
    return sorted(name for name in admitted - listed if (root / name).is_file())


def _archive_index_lines(root: Path, removed: list[str]) -> None:
    path = root / _INDEX_ARCHIVE
    if not path.resolve().is_relative_to(root.resolve()) or path.is_symlink():
        raise ValueError("Index line archive is outside the memory root or is a symlink")
    original = _bytes_or_missing(path)
    existing = {line for line, _ in _line_parts(original or b"")}
    added = [line for line in dict.fromkeys(removed) if line not in existing]
    if added:
        prior = (original or b"").decode("utf-8")
        prefix = prior
        if prefix and not prefix.endswith(("\n", "\r")):
            prefix += "\n"
        updated = _pp.preserve_format(prefix + "\n".join(added) + "\n", prior)
        _write(path, updated, expected=original)


def review_index(root, ledger_path, *, change=None) -> dict:
    """Quarantine unsafe client-written lines and seal the accepted index bytes."""
    root = Path(root)
    path = _index_path(root)
    original = _bytes_or_missing(path)
    result = {"removed": [], "flags": []}
    if original is None:
        return result
    parts = list(_line_parts(original))
    baseline = _bytes_or_missing(Path(ledger_path).with_name("index-lines.json"))
    trusted = Counter(json.loads(baseline)) if baseline is not None else Counter()
    entries = _ledger._read(ledger_path)
    hashes = _ledger._state(entries)
    admitted, generated, unapproved = _admitted_index_lines(root, entries, hashes)
    written = {line for line, _ in parts}
    held = {os.path.normcase(p.name) for p in _pending_notes(root) if p.is_file()} - admitted
    unapproved_hot = {os.path.normcase(rel) for rel in _index.unapproved_hot_links(root, original, entries, hashes)}
    if unapproved_hot and change and (recorded_hash := hashes.get(_index.INDEX_NAME)):
        from . import edits

        before, _ = edits.recorded_text(root, _index.INDEX_NAME, recorded_hash, original.decode("utf-8"), change)
        if before is not None:
            unapproved_hot -= _index._hot_links(before)
    kept = []
    flags = set()
    for line, ending in parts:
        digest = _line_hash(line)
        if unapproved_hot.intersection(_index.pointer_names(line)):
            result["removed"].append(review_edit(path, line)["text"])
            flags.add("hot-placement")
            continue
        if trusted[digest]:
            trusted[digest] -= 1
        elif line not in generated and line.strip():
            review = review_edit(path, line, strict=True)   # Every session reads this file.
            pointers = [unapproved[name] for name in _index.pointer_names(line) if name in unapproved]
            # A client can repeat an order of a marked note in the text of its link.
            common = _common_flags("\n".join(_LINK_PARTS.split(line))) if pointers else []
            if review["blocking"] or common or held.intersection(_index.pointer_names(line)):
                result["removed"].append(review["text"])
                flags.update(review["flags"], common)
                for own in pointers:    # The note keeps a line, the one that the gate writes.
                    if own not in written:
                        written.add(own)
                        kept.append((own, ending or "\n"))
                continue
        kept.append((line, ending))

    current = original
    if result["removed"]:
        _archive_index_lines(root, result["removed"])
        if kept and not parts[-1][1]:
            kept[-1] = (kept[-1][0], "")
        current = _pp.preserve_format("".join(line + ending for line, ending in kept),
                                      original.decode("utf-8")).encode("utf-8")
        _write(path, current, expected=original)
        result["flags"] = sorted(flags)

    previous = hashes.get(_index.INDEX_NAME)
    if _index.INDEX_NAME in hashes and hashlib.sha256(current).hexdigest() != previous:
        _check_unchanged(path, current)
        try:
            _ledger.seal(_index.INDEX_NAME, "update", "Reviewed index lines",
                         names.NAME, ledger_path=ledger_path, root=root)
        except Exception:
            if current != original:
                _write(path, original, expected=current)
            raise
    return result


def _rel_in_root(path, root: Path) -> str:
    """Resolve a path under the memory root, using the root as the base for relative paths."""
    p = Path(str(path))
    candidate = p.resolve() if p.is_absolute() else (root / p).resolve()
    try:
        return candidate.relative_to(root.resolve()).as_posix()
    except ValueError:
        raise ValueError(f"Path outside the memory root: {path}") from None


def seal_edit(path, reason: str, actor: str = "claude", root=None, ledger_path=None, confirm=None) -> dict:
    """Run passport detectors before sealing an admitted edit.

    Blocking flags require level B approval through the same session channel as admit. Approval
    covers the checked text. Any later edit requires fresh approval. Report advisory flags and
    include them in the link reason. Redact secrets on disk before printing.
    Skip detectors for indexes, non-Markdown files and unchanged sealed notes.
    If the hook holds an edit of this note, decide that edit: put its text in place once it is sealed.
    `confirm(summary) -> {"ok", "reason", "authority", "confirm_msg", "confirm_req"}` supplies approval.
    With no channel, deny edits with blocking flags.
    Return sealed, entry, rel, name, flags, blocking, advisory, authority and reason.
    """
    root = _root(root)
    rel = _rel_in_root(path, root)
    from . import edits

    target = root / rel
    held = edits.waiting(root, rel, ledger_path)
    if held is None and not target.exists():
        raise ValueError(f"File not found: {rel}")
    source = held or target
    out = {"sealed": False, "entry": None, "rel": rel, "name": Path(rel).stem, "flags": [], "blocking": [],
           "advisory": [], "authority": "", "reason": ""}
    extra, note, checked = None, "", source.read_bytes()
    if rel == _index.INDEX_NAME:
        entries = _ledger._read(ledger_path)
        rejected = _index.unapproved_hot_links(root, checked, entries, _ledger._state(entries))
        if rejected:
            out["reason"] = "Approve hot placement on the notes, then render the index"
            return out
    if rel.lower().endswith(".md") and not Path(rel).name.startswith("MEMORY"):
        original = checked.decode("utf-8")
        text = io.StringIO(original, newline=None).read()
        sealed = _ledger.sealed_sha(rel, ledger_path=ledger_path)
        # The hook held this edit for the owner, so the owner decides it in both modes.
        rv = (review_edit(source, text, sealed, strict=True) if held is not None else
              _review_admitted(source, rel, text, sealed, ledger_path))
        if rv["text"] != text:
            clean = _pp.preserve_format(rv["text"], original).encode("utf-8")
            _write(source, clean, expected=checked)
            checked = clean
        _announce_unchecked(rv["unchecked"])
        _mark_unchecked(out["name"], rv["unchecked"], ledger_path)
        blocking = list(rv["blocking"])
        current_sha = hashlib.sha256(checked).hexdigest()
        if _index.promotes_hot(root, rel, rv["text"], ledger_path) and current_sha != _ledger.sealed_sha(rel, ledger_path):
            blocking.append("hot-placement")
        out.update(flags=sorted(set(rv["flags"]) | set(blocking)), blocking=blocking,
                   advisory=sorted(set(rv["flags"]) - set(blocking)))
        gap = rv["unchecked"].get("private-prefixes", "")
        if gap.startswith("portable-"):
            out["reason"] = f"private-prefixes={gap}"
            return out
        if blocking:
            if confirm is None:
                out["reason"] = f"Blocking flags {blocking} require owner approval outside the agent"
                return out
            c = confirm({"action": "seal", "name": out["name"], "flags": blocking,
                         "bind": current_sha, "head": _head(rv["text"], rv["flags"])})
            if not c.get("ok"):
                out["reason"] = f"Owner confirmation: {c.get('reason') or 'none'}"
                return out
            extra = {"authority": c.get("authority") or "owner-confirmed", "confirm_msg": c.get("confirm_msg"),
                     "confirm_req": c.get("confirm_req")}
            if "hot-placement" in blocking and extra["authority"] not in _ledger.OWNER_WORD:
                out["reason"] = "Hot placement requires owner approval"
                return out
            out["authority"] = extra["authority"]
            note = f" · Blocking flags {', '.join(blocking)} cleared by owner approval"
        if out["advisory"]:
            note += f" · Advisory flags {', '.join(out['advisory'])}"
            if extra is None and MARK_ONLY.keys() & set(out["advisory"]):
                extra = {"authority": "agent-asserted"}     # digest lists it until the owner reviews it.
    # Only the text that was checked, and that the owner was asked about, gets a link.
    if _bytes_or_missing(source) != checked:
        raise ValueError(f"{rel} changed after the check. Run seal again")
    before = _bytes_or_missing(target)
    if held is not None:
        _write(target, checked)
    try:
        out["entry"] = _ledger.seal(rel, "seal", reason + note, actor, root=root, ledger_path=ledger_path, extra=extra,
                                    expect=hashlib.sha256(checked).hexdigest())
    except Exception:
        if held is not None:        # The edit stays held until the ledger has its link.
            _write(target, before) if before is not None else os.remove(target)
        raise
    if held is not None:
        os.remove(held)
    out["sealed"] = True
    return out


BATCH_NAME = "edited-notes"


def seal_changed(reason: str, actor: str = "claude", root=None, ledger_path=None, confirm=None) -> dict:
    """Seal every note that differs from its last link, with one approval for all blocking flags.

    Notes without blocking flags get their links at once. The owner is asked once about the rest, and the
    request is bound to the list of names and hashes: any later edit of one of them needs a new reply.
    A note that cannot be sealed is reported and does not stop the others.
    Only notes are sealed: the detectors skip index and other files, so those are listed in skipped.
    Return sealed (results), waiting ({rel: blocking flags}), failed ({rel: reason}), skipped and confirmation.
    """
    root = _root(root)
    out = {"sealed": [], "waiting": {}, "failed": {}, "skipped": [], "confirmation": None}
    binds = {}

    def attempt(rel, answer):
        try:
            result = seal_edit(rel, reason, actor, root=root, ledger_path=ledger_path, confirm=answer)
        except Exception as exc:
            out["failed"][rel] = f"{type(exc).__name__}: {exc}"
            return
        if result["sealed"]:
            out["sealed"].append(result)
        elif rel not in binds or out["confirmation"]:
            out["failed"][rel] = result["reason"]

    def collect(rel):
        def ask(summary):
            binds[rel] = summary["bind"]
            out["waiting"][rel] = list(summary["flags"])
            return {"ok": False}
        return ask

    def approved(rel, reply):
        def answer(summary):
            if summary["bind"] != binds[rel]:
                return {"ok": False, "reason": "the note changed after the request"}
            return reply
        return answer

    for rel in _ledger.verify(root, ledger_path)["changed"]:
        if rel.lower().endswith(".md") and not Path(rel).name.startswith("MEMORY"):
            attempt(rel, collect(rel))
        else:
            out["skipped"].append(rel)
    if not binds or confirm is None:
        return out
    listed = "\n".join(f"{rel} {binds[rel]}" for rel in sorted(binds))
    reply = confirm({"action": "seal", "name": BATCH_NAME,
                     "flags": sorted({flag for flags in out["waiting"].values() for flag in flags}),
                     "bind": hashlib.sha256(listed.encode("utf-8")).hexdigest(), "head": listed})
    if not reply.get("ok"):
        return out
    out.update(confirmation=reply, waiting={})
    for rel in sorted(binds):
        attempt(rel, approved(rel, reply))
    return out


def _owner_duplicate(p, rest) -> bool:
    """Identify a suffixed owner duplicate. The owner can admit it by name or reject it.
    Bulk owner admission leaves it in quarantine.
    """
    return bool(_SUFFIX_RE.match(p.stem)) or _fm_value(rest, "name", p.stem) != p.stem


def admit_all_owner(root=None, ledger_path=None, waiting=None) -> list:
    """Admit level A owner notes in bulk as agent-asserted.
    List notes that need approval in waiting. Request approval individually with admit <name>.
    """
    root = _root(root)
    out = []
    retired = _ledger.retired_names(_ledger._read(ledger_path))
    for p in _pending_notes(root):
        pp, rest = _pp.parse(_read(p))
        if not _pp.is_owner(pp) or blocking_flags(pp):
            continue
        if _owner_duplicate(p, rest):
            continue
        if needs_owner(pp) or p.stem in retired:
            if waiting is not None:
                waiting.append(p.stem)
            continue
        if admit(p.stem, root=root, ledger_path=ledger_path)["admitted"]:
            out.append(p.stem)
    return out


def _admissible(pp, owner_word: bool = False, *, path=None, text=None, strict: bool = False) -> tuple:
    """Apply the shared blocking-flag and session-lifetime checks for admit and second-case merge."""
    policy = _d.portable_policy()
    if policy is not None:
        gap = policy[1] or _d.private_zones()[1]
        if gap:
            return False, f"private-prefixes={gap}"
        # Pending notes can predate an owner's revision of the zone inventory.
        if path is not None and text is not None:
            pp.flags = sorted(set(pp.flags) | set(_d.phi(path, text.replace("\\", "/"))))
    if pp.lifetime == "session":
        return False, "lifetime: session cannot enter the index"
    blocking = blocking_flags(pp, strict=strict)
    if blocking and not owner_word:
        return False, f"blocking flags: {', '.join(blocking)}"
    return True, ""


def _pending_groups(root: Path) -> dict:
    """Group pending notes by casefolded file stem for second-case merge and batch reporting.
    This detects possible filesystem collisions. A merge still needs byte-for-byte matching names.
    """
    by_key = {}
    for p in _pending_notes(root):
        text = _read(p)
        pp, rest = _pp.parse(text)
        base = _basename(p.stem)
        by_key.setdefault(base.casefold(), []).append((p, pp, rest, text, base))
    return by_key


def _shared_name(items):
    """Return the common name if all name fields match byte for byte, or None.
    Files that collide after casefolding can represent distinct notes.
    """
    names = {_fm_value(rest, "name", p.stem) for p, _, rest, _, _ in items}
    return next(iter(names)) if len(names) == 1 else None


def collapse_second_case(root=None, ledger_path=None) -> list:
    """Admit a note as verified when at least two distinct sources corroborate it.

    Group candidates by casefolded file stem without the numeric suffix. Merge only when all name
    fields match byte for byte and match the kept file's identity. Leave mismatches for batch to report.
    Admit the first sorted file by its actual stem. The unsuffixed file may already be gone.
    Roll back the confirmation text on a failed admission so retries cannot append it again.
    """
    root = _root(root)
    by_key = _pending_groups(root)
    merged = []
    for _key, items in by_key.items():
        if len(items) < 2 or any(_pp.is_owner(pp) for _, pp, _, _, _ in items):
            continue
        (keep, kpp, _krest, ktext, kbase), *dupes = items
        if not _valid_name(kbase):
            continue
        shared_name = _shared_name(items)
        if shared_name is None or shared_name != kbase:
            # Require exact name agreement with the kept file to avoid confirming a different note.
            continue
        keys = {_source_key(pp) for _, pp, _, _, _ in items}
        if None in keys or len(keys) < 2:
            continue
        # digest does not list a second case, so a mark would stay unseen.
        if any(not _admissible(pp, path=root / p.name, text=t, strict=True)[0] for p, pp, _, t, _ in items):
            continue
        if any(pp.supersedes and not _valid_name(pp.supersedes) for _, pp, _, _, _ in items):
            # Leave the group intact if admit would reject an invalid supersedes name.
            continue
        if note_path(root, keep.stem).exists():
            continue
        sources = ", ".join(sorted(keys))
        kpp.status = "verified"
        kpp.witness = f"{time.strftime('%Y-%m-%d')} second-run: {sources}"
        try:
            body = _pp.render(ktext, kpp).rstrip("\n") + f"\n\nConfirmed by a second case: {sources}.\n"
        except ValueError:
            # Leave the group intact if frontmatter contains tab indentation.
            continue
        target = keep
        original = target.read_bytes()
        _write(target, _pp.preserve_format(body, original.decode("utf-8")))
        try:
            r = admit(keep.stem, root=root, ledger_path=ledger_path, witness=kpp.witness,
                      authority="second-case")
        except Exception:
            # Restore the pending file and propagate the error if admit failed before the move.
            # After the move, do not recreate a pending copy of the admitted file.
            if not note_path(root, keep.stem).exists():
                _write(target, original)
            raise
        if r["admitted"]:
            merged.append(keep.stem)
            for p, _, _, _, _ in dupes:
                if p.exists() and p.resolve() != target.resolve():
                    os.remove(p)
        else:
            # Restore the original text so retries cannot append another confirmation.
            _write(target, original)
    return merged


def reject(name: str, reason: str, root=None, ledger_path=None) -> dict:
    """Drop a quarantined note or a held edit. A name with a folder means the held edit of that note."""
    root, nested = _root(root), "/" in name
    if not nested and not _valid_name(name):
        raise ValueError(f"Invalid name: {name}")
    p = None if nested else note_path(root / "_pending", name)
    if nested or _is_index_archive(p) or not p.exists():
        from . import edits

        rel = _rel_in_root(f"{name}.md", root) if nested else note_path(root, name).name
        p = edits.held_path(root, rel)
        if not p.is_file():
            return {"removed": False, "reason": "No pending note to remove"}
        if not (root / rel).exists() and _ledger.sealed_sha(rel, ledger_path=ledger_path) is not None:
            raise ValueError(f"{name} is out of memory and this edit is its only copy here. Put the recorded text back "
                             f"with revert {name} --from <file>, accept the edit with seal, or run retire")
    _ledger._ledger(ledger_path)      # Check ledger configuration before removing the note.
    os.remove(p)
    _ledger.seal(p.relative_to(root).as_posix(), "remove", f"Rejected: {reason}", names.NAME,
                 root=root, ledger_path=ledger_path)
    return {"removed": True, "reason": ""}


def batch(root=None) -> list:
    root = _root(root)
    case_mismatched = set()
    for items in _pending_groups(root).values():
        if len(items) >= 2 and _shared_name(items) is None:
            # Leave casefold collisions with different names for the owner to resolve.
            case_mismatched.update(p for p, _, _, _, _ in items)
    rows = []
    for p in _pending_notes(root):
        ptext = _read(p)
        pp, rest = _pp.parse(ptext)
        row = {"name": p.stem, "origin": pp.origin, "flags": pp.flags,
               "description": _field(ptext, "description", ""), "note": ""}
        if _pp.is_owner(pp) and _owner_duplicate(p, rest):
            row["note"] = "Owner duplicate. Run admit <name> manually or use reject"
        elif p in case_mismatched:
            row["note"] = "Names differ in case. Resolve them manually"
        elif needs_owner(pp, owner_word=True):
            row["note"] = "admit <name> will ask for owner approval in the session"
        rows.append(row)
    from . import edits

    folder = root / edits.FOLDER
    for p in sorted(folder.rglob("*.[mM][dD]")):
        ptext, rel = _read(p), p.relative_to(folder).as_posix()
        rows.append({"name": p.stem, "origin": _pp.parse(ptext)[0].origin,
                     "flags": review_edit(p, ptext)["flags"], "description": _field(ptext, "description", ""),
                     "note": f"Edit of an admitted note. seal {rel} asks the owner, reject {rel[:-3]} drops it"})
    return rows
