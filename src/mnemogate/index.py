"""Render memory indexes from note frontmatter and a template.

A note specifies its index, section, position, link label and text after the
dash. The template supplies headers, section titles and static lines. Check
reports drift from hand edits. Expire lists candidates for the owner to remove.

Migration moves hand-written placements into frontmatter and seals each note
edit. The first occurrence wins, with the hot index first. Keep other placements
as static lines and report them for the owner to reconcile.
"""
from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from urllib.parse import unquote

from . import names
from . import ledger as _ledger
from . import passport as _pp
from . import paths as _paths

INDEX_NAME = "MEMORY.md"
INDEX_PREFIX = "MEMORY-"
INTAKE_INDEX = "MEMORY-auto.md"
ARCHIVE_INDEX = "topic:archive"   # MEMORY-archive.md: where a replaced note goes
INDEX_MAX_UNITS = 25_000
# Keep the template with its memory root so temporary roots stay independent.
TEMPLATE_NAME = ".memory-index.json"
EXPIRE_DAYS = 21
FIELDS = ("index", "section", "pos", "label", "hook")

_LINK = re.compile(r"\[([^\]]*)\]\(([^)\s]+\.[mM][dD])\)")
_INDEX_POINTER = re.compile(
    r"\[\[([^\]\n]+)\]\]|\[[^\]]*\]\(\s*(<[^>]+>|[^)\s]+)"
    r"""(?:\s+(?:"[^"]*"|'[^']*'|\([^)]*\)))?\s*\)"""
)
_FM_END = re.compile(r"\A---\r?\n.*?\r?\n---\r?\n", re.S)


# Parse hand-written indexes

def placement_problem(template: dict, index: str, section: str) -> str:
    """Validate placement of a record against the index template.
    Returns empty string if placement is valid, otherwise a description of the problem.
    """
    # Both empty – no placement needed.
    if not index and not section:
        return ""
    # Missing index.
    if not index:
        return "Missing index"
    # Missing section.
    if not section:
        return "Missing section"
    # Map index values to file names.
    idx_to_file = {spec.get("index"): fname for fname, spec in template.get("files", {}).items()}
    if index not in idx_to_file:
        existing = ", ".join(sorted([k for k in idx_to_file.keys() if k]))
        return f"Unknown index {index}. Use one of: {existing}"
    # Check section exists in the target file.
    fname = idx_to_file[index]
    sections = [s.get("title") for s in template["files"][fname].get("sections", [])]
    if section not in sections:
        sec_list = ", ".join(sections)
        return f"Missing section {section} in index {index} (file {fname}). Use one of: {sec_list}"
    return ""


def utf16_units(text: str) -> int:
    return len(text.encode("utf-16-le")) // 2


def topic_of(filename: str) -> str:
    """MEMORY.md → hot; MEMORY-shell.md → topic:shell."""
    if filename == INDEX_NAME:
        return "hot"
    return "topic:" + filename[len(INDEX_PREFIX):-3]


def filename_of(index_value: str) -> str:
    v = (index_value or "").strip()
    if v == "hot":
        return INDEX_NAME
    if v.startswith("topic:") and v[6:]:
        return f"{INDEX_PREFIX}{v[6:]}.md"
    return ""


def split_segments(line: str) -> list[dict]:
    """Split links into note segments. Keep a line without links as a single static segment."""
    body = line[2:] if line.startswith("- ") else line
    parts = [p for p in body.split(" · ")]
    if not all(_LINK.search(p) for p in parts):
        return [{"kind": "static", "text": line}]
    out = []
    for p in parts:
        m = _LINK.search(p)
        label, file = m.group(1), m.group(2)
        text = p[m.end():].strip()
        if text.startswith("—"):
            text = text[1:].strip()
        out.append({"kind": "note", "file": file, "label": label, "text": text})
    return out


def parse_index(text: str) -> dict:
    """Return the header lines and sections with their titles and segments."""
    header, sections, cur = [], [], None
    for line in text.replace("\r\n", "\n").split("\n"):
        if line.startswith("##"):                 # Keep the level-one title in the file header.
            cur = {"title": line.rstrip(), "items": []}
            sections.append(cur)
            continue
        if cur is None:
            header.append(line.rstrip())
            continue
        if not line.strip():
            continue
        if _LINK.search(line) and (line.startswith("- ") or line.startswith("[")):
            cur["items"].extend(split_segments(line.rstrip()))
        else:
            cur["items"].append({"kind": "static", "text": line.rstrip()})
    while header and not header[-1].strip():
        header.pop()
    return {"header": header, "sections": sections}


# Note fields

def get_fields(text: str) -> dict:
    f = _pp.flat_fields(text)
    return {k: (f.get(k) or "").strip() for k in FIELDS + ("description", "type", "name")}


def _yaml_str(v: str) -> str:
    return json.dumps(str(v), ensure_ascii=False)


def set_fields(text: str, fields: dict) -> str:
    """Write fields under metadata and remove duplicate top-level keys.

    Add frontmatter if needed and preserve line endings.
    """
    original = text
    text = text.removeprefix("\ufeff")
    m = _FM_END.search(text)
    if not m:
        block = ["---", "metadata:"] + [f"  {k}: {_yaml_str(v)}" for k, v in fields.items()] + ["---", ""]
        return _pp.preserve_format("\n".join(block) + text, original)
    fm_lines = m.group(0).replace("\r\n", "\n").split("\n")
    body = text[m.end():]
    inner = fm_lines[1:-2]        # Exclude the delimiters and trailing blank line.
    out, in_meta, meta_at = [], False, None
    for ln in inner:
        stripped = ln.strip()
        indent = len(ln) - len(ln.lstrip(" "))
        if indent == 0:
            in_meta = stripped == "metadata:"
            if in_meta:
                meta_at = len(out)
            k = stripped.split(":", 1)[0].strip() if ":" in stripped else ""
            if not in_meta and k in fields:
                continue                                   # Drop the duplicate top-level field.
        elif in_meta and indent == 2 and ":" in stripped:
            k = stripped.split(":", 1)[0].strip()
            if k in fields:
                continue                                   # Replace this value below.
        out.append(ln)
    new_lines = [f"  {k}: {_yaml_str(v)}" for k, v in fields.items()]
    if meta_at is None:
        out.append("metadata:")
        out.extend(new_lines)
    else:
        # Place the fields first in metadata so they are easy to find.
        out[meta_at + 1:meta_at + 1] = new_lines
    return _pp.preserve_format("\n".join(["---"] + out + ["---", ""]) + body, original)


# Template

def template_path(path=None, root=None) -> Path:
    if path:
        return Path(path)
    return Path(root or _paths.memory_dir()) / TEMPLATE_NAME


def load_template(path=None, root=None) -> dict | None:
    p = template_path(path, root)
    if not p.is_file():
        return None
    template = json.loads(p.read_text(encoding="utf-8"))
    defaults = {**DEFAULT_SECTION, **template.get("default_section", {})}
    if INTAKE_INDEX not in template["files"]:
        template["files"][INTAKE_INDEX] = {
            "index": topic_of(INTAKE_INDEX),
            "header": ["# Memory intake"],
            "sections": [{"title": title, "items": []} for title in dict.fromkeys(defaults.values()) if title],
        }
    return template


def save_template(t: dict, path=None, root=None) -> None:
    p = template_path(path, root)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(t, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")


def index_files(root: Path) -> list[str]:
    names = [p.name for p in root.glob(f"{INDEX_PREFIX}*.[mM][dD]")]
    return ([INDEX_NAME] if (root / INDEX_NAME).is_file() else []) + sorted(names)


# Migration

def migrate(root=None, template_path=None, ledger_path=None, *, reason: str = "Migrated index markup") -> dict:
    root = Path(root or _paths.memory_dir())
    template = {"version": 1, "generated": time.strftime("%Y-%m-%d"), "files": {},
                "default_section": dict(DEFAULT_SECTION)}
    placed: dict[str, str] = {}
    stats = {"notes": 0, "duplicates": [], "missing": [], "files": 0}
    for fname in index_files(root):
        parsed = parse_index((root / fname).read_text(encoding="utf-8-sig"))
        idx_value = topic_of(fname)
        fsec = []
        for sec in parsed["sections"]:
            pos, static = 0, []
            for it in sec["items"]:
                if it["kind"] == "static":
                    static.append({"after": pos, "text": it["text"]})
                    continue
                note = root / it["file"]
                if not note.is_file():
                    stats["missing"].append(it["file"])
                    static.append({"after": pos, "text": _render_note(it["label"], it["file"], it["text"])})
                    continue
                if it["file"] in placed:
                    stats["duplicates"].append((it["file"], placed[it["file"]], fname))
                    if placed[it["file"]] != fname:        # Preserve other placements for owner review.
                        static.append({"after": pos, "text": _render_note(it["label"], it["file"], it["text"])})
                    continue                                # Drop duplicate links in the same file.
                pos += 1
                text = note.read_bytes().decode("utf-8")
                new = set_fields(text, {"index": idx_value, "section": sec["title"], "pos": str(pos),
                                        "label": it["label"], "hook": it["text"]})
                if new != text:
                    _ledger._ledger(ledger_path)      # Require a ledger before editing the note.
                    note.write_text(new, encoding="utf-8", newline="")
                    _ledger.seal(it["file"], "update", f"{reason}: {idx_value} / {sec['title']} / {pos}", names.NAME,
                                 root=root, ledger_path=ledger_path)
                placed[it["file"]] = fname
                stats["notes"] += 1
            fsec.append({"title": sec["title"], "static": static})
        template["files"][fname] = {"index": idx_value, "header": parsed["header"], "sections": fsec}
        stats["files"] += 1
    save_template(template, template_path, root)
    write_all(root, template, ledger_path, reason=reason)
    stats["template"] = str(globals()["template_path"](template_path, root))
    return stats


DEFAULT_SECTION = _paths._S.index_sections


# Render

def _render_note(label: str, file: str, text: str) -> str:
    return f"- [{label}]({file})" + (f" — {text}" if text else "")


def _record_fields(root: Path, unparsed: dict[str, str] | None = None):
    for p in sorted(root.glob("*.[mM][dD]")):
        if p.name.startswith("MEMORY"):
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        try:
            fields = get_fields(text)
        except Exception as exc:
            if unparsed is None:
                raise
            unparsed[p.name] = type(exc).__name__
            continue
        yield p, fields


def collect(root: Path) -> dict:
    """Group note placements by index and section from the note headers."""
    return _group_notes(_record_fields(root))


def _group_notes(records) -> dict:
    out: dict = {}
    for p, f in records:
        if not f["index"] or not f["section"]:
            continue
        # A migrated label can stand on its own. Use description only when the note has no label.
        hook = f["hook"] or ("" if f["label"] else _hook_from(f["description"]))
        try:
            pos = int(f["pos"] or 0)
        except ValueError:
            pos = 0
        out.setdefault(f["index"], {}).setdefault(f["section"], []).append((pos, f["label"] or p.stem, p.name, hook))
    return out


def _hook_from(description: str) -> str:
    from .quarantine import hook_from       # Avoid a circular import.
    return hook_from(description)


def render_file(fname: str, spec: dict, notes: dict) -> str:
    lines = list(spec.get("header") or [])
    for sec in spec["sections"]:
        lines.append("")
        lines.append(sec["title"])
        rows = sorted(notes.get(sec["title"], []), key=lambda r: (r[0], r[2]))
        static = sorted(sec.get("static") or [], key=lambda s: s["after"])
        emitted = []
        for pos, label, file, hook in rows:
            # A static line stands before the first note with a later position, so it stays when its own neighbour moves away.
            while static and (static[0]["after"] == 0 or static[0]["after"] < pos):
                emitted.append(static.pop(0)["text"])
            emitted.append(_render_note(label, file, hook))
        emitted.extend(s["text"] for s in static)
        lines.extend(emitted)
    return "\n".join(lines).rstrip("\n") + "\n"


def render_all(root: Path, template: dict, *, records=None) -> dict:
    by_index = collect(root) if records is None else _group_notes(records)
    return {fname: render_file(fname, spec, by_index.get(spec["index"], {}))
            for fname, spec in template["files"].items()
            if _should_render(root, fname, spec, by_index)}


def _should_render(root: Path, fname: str, spec: dict, by_index: dict) -> bool:
    return (fname != INTAKE_INDEX or (root / fname).is_file() or bool(by_index.get(spec["index"]))
            or any(section.get("static") for section in spec["sections"]))


class IndexOrphans(Exception):
    """Report notes with no template placement before rendering drops their lines."""

    def __init__(self, rows: list[dict]):
        self.rows = rows
        super().__init__("; ".join(f"{r['file']}: {r['reason']}" for r in rows))


def orphans(root: Path, template: dict) -> list[dict]:
    """Find notes whose index or section does not name a place in the template.

    Compare placements directly because rendered output omits these notes.
    Notes with neither field can still have hand-written static lines.
    """
    return _find_orphans(_record_fields(root), template)


def _find_orphans(records, template: dict) -> list[dict]:
    titles = {spec["index"]: {s["title"] for s in spec["sections"]} for spec in template["files"].values()}
    file_of = {spec["index"]: fname for fname, spec in template["files"].items()}
    rows = []
    for p, f in records:
        idx, sec = f["index"], f["section"]
        if not idx and not sec:
            continue
        if not idx:
            reason = "Missing index in frontmatter (section is set)"
        elif idx not in titles:
            reason = f"No template file for index: {idx}"
        elif not sec:
            reason = f"Missing section in frontmatter (index: {idx})"
        elif sec not in titles[idx]:
            reason = f"Section {sec!r} is missing from {file_of[idx]}"
        else:
            continue
        rows.append({"file": p.name, "index": idx, "section": sec, "reason": reason})
    return rows


def write_all(root: Path, template: dict, ledger_path=None, *, reason: str = "Rendered index",
              strict: bool = False) -> list[str]:
    """Explicit renders raise IndexOrphans before writing. Admission and retirement
    render after updating the note, so warn and finish those operations.
    """
    records = list(_record_fields(root))
    candidates = {p.name for p, fields in records if fields["index"] == "hot"}
    pending_hot = pending_hot_promotions(root, candidates, ledger_path)
    lost = _find_orphans(records, template)
    lost.extend({"file": name, "reason": "seal with owner approval before rendering into hot"}
                for name in sorted(pending_hot))
    if lost and strict:
        raise IndexOrphans(lost)
    if lost:
        print(f"{names.NAME}: OUTSIDE INDEX {len(lost)}. Render will omit these notes ({names.NAME} index check): "
              + "; ".join(f"{r['file']} ({r['reason']})" for r in lost), file=sys.stderr)
    changed = []
    records = [(p, fields) for p, fields in records if p.name not in pending_hot]
    for fname, text in render_all(root, template, records=records).items():
        p = root / fname
        old = p.read_bytes().decode("utf-8") if p.is_file() else None
        text = _pp.preserve_format(text, old or "")
        if old != text:
            _ledger._ledger(ledger_path)      # Require a ledger before editing the index.
            p.write_text(text, encoding="utf-8", newline="")
            _ledger.seal(fname, "update", reason, names.NAME, root=root, ledger_path=ledger_path)
            changed.append(fname)
    return changed


def check(root=None, template_path=None) -> dict:
    """Check the index against readable notes and list orphans and header errors separately."""
    root = Path(root or _paths.memory_dir())
    t = load_template(template_path, root)
    if t is None:
        return {"template": None, "drift_total": 0, "files": {}, "orphans": [], "orphans_total": 0}
    unparsed = {}
    records = list(_record_fields(root, unparsed))
    by_index = _group_notes(records)
    out, total = {}, 0
    for fname, spec in t["files"].items():
        if not _should_render(root, fname, spec, by_index):
            continue
        text = render_file(fname, spec, by_index.get(spec["index"], {}))
        p = root / fname
        cur = p.read_text(encoding="utf-8-sig") if p.is_file() else ""
        a, b = cur.split("\n"), text.split("\n")
        drift = 0
        for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
            if tag != "equal":
                drift += max(i2 - i1, j2 - j1)      # Count each replaced, inserted or deleted line once.
        units = utf16_units(text)
        out[fname] = {"drift": drift, "units": units, "pct": round(100 * units / INDEX_MAX_UNITS)}
        total += drift
    lost = _find_orphans(records, t)
    return {"template": str(globals()["template_path"](template_path, root)), "drift_total": total, "files": out,
            "orphans": lost, "orphans_total": len(lost), "unparsed_headers": unparsed}


# Place new notes

def place(root: Path, name: str, type_: str, template: dict | None, *, index_name: str = INDEX_NAME) -> dict:
    """Choose the index's type section or first section, and next position without writing."""
    template = template or {}
    section = template.get("default_section", DEFAULT_SECTION).get(type_) or DEFAULT_SECTION["reference"]
    spec = template.get("files", {}).get(index_name, {"sections": []})
    titles = [s["title"] for s in spec["sections"]]
    if titles and section not in titles:
        section = titles[0]
    bucket = spec.get("index", topic_of(index_name))
    rows = collect(root).get(bucket, {}).get(section, [])
    pos = max((r[0] for r in rows), default=0) + 1
    return {"index": bucket, "section": section, "pos": str(pos), "label": name}


def archive_replaced(root: Path, text: str, template: dict) -> str:
    """Move a replaced note to the last section of the archive index.

    A template without that index, or a note without a place, stays as it is.
    """
    spec = next((s for s in template["files"].values() if s.get("index") == ARCHIVE_INDEX and s["sections"]), None)
    if spec is None or get_fields(text)["index"] in ("", ARCHIVE_INDEX):
        return text
    section = spec["sections"][-1]["title"]
    pos = max((row[0] for row in collect(root).get(ARCHIVE_INDEX, {}).get(section, [])), default=0) + 1
    return set_fields(text, {"index": ARCHIVE_INDEX, "section": section, "pos": str(pos)})


def _auto_admitted(entries: list) -> set[str]:
    active = set()
    for link in entries:
        name, op = link["path"], link["op"]
        if not name or "/" in name or "\\" in name or not name.lower().endswith(".md"):
            continue
        if op == "admit" and _ledger.authority(link) == "auto":
            active.add(name)
        elif op in ("admit", "remove", "retire"):
            active.discard(name)
    return active


def _hot_links(data: bytes) -> set[str]:
    return {name for line in data.decode("utf-8-sig").splitlines() for name in pointer_names(line)}


def pointer_names(line: str):
    """Yield normalized note names for Markdown and wiki pointers."""
    for match in _INDEX_POINTER.finditer(line):
        wiki, markdown = match.groups()
        value = unquote((wiki or markdown).strip().removeprefix("<").removesuffix(">"))
        value = value.split("#", 1)[0]
        if wiki:
            value = value.split("|", 1)[0].strip()
        value = os.path.normcase(value).replace(os.sep, "/").removeprefix("./")
        value = value.removeprefix("_pending/").removeprefix("./")
        if wiki and not value.lower().endswith(".md"):
            value += ".md"
        if "/" not in value and value.lower().endswith(".md"):
            yield value


def _hot_bytes(root: Path) -> bytes:
    try:
        return (root / INDEX_NAME).read_bytes()
    except FileNotFoundError:
        return b""


def _listed_hot(root: Path) -> set[str]:
    return _hot_links(_hot_bytes(root))


def _sealed_hot(root: Path, recorded: dict) -> set[str]:
    data = _hot_bytes(root)
    if hashlib.sha256(data).hexdigest() != recorded.get(INDEX_NAME):
        return set()
    return _hot_links(data)


def template_lost(root: Path, entries: list) -> bool:
    """Tell a root whose template disappeared from a root that never had one.

    The gate logs `update` when it renders a topic index. A topic file made by hand has no such link.
    An older version wrote MEMORY-auto.md without a template too, so that file proves nothing.
    """
    return load_template(root=root) is None and any(
        link["op"] == "update" and link["path"].startswith(INDEX_PREFIX) and link["path"] != INTAKE_INDEX
        and (root / link["path"]).is_file() for link in entries)


def _has_hot_tier(root: Path, entries: list) -> bool:
    return load_template(root=root) is not None or template_lost(root, entries)


def promotes_hot(root: Path, rel: str, text: str, ledger_path=None) -> bool:
    """Require owner confirmation for moving an auto admission into the hot index."""
    if get_fields(text)["index"] != "hot":
        return False
    entries = _ledger._read(ledger_path)
    return (_has_hot_tier(root, entries) and rel in _auto_admitted(entries)
            and os.path.normcase(rel) not in _sealed_hot(root, _ledger._state(entries)))


def pending_hot_promotions(root: Path, candidates: set[str], ledger_path=None) -> set[str]:
    if not candidates:
        return set()
    entries = _ledger._read(ledger_path)
    approved = _ledger._state(entries)
    prior = _sealed_hot(root, approved)
    protected = candidates & _auto_admitted(entries)
    return {rel for rel in protected if os.path.normcase(rel) not in prior
            and _ledger._sha_file(root / rel) != approved.get(rel)}


def unapproved_hot_links(root: Path, data: bytes, entries: list, recorded: dict) -> set[str]:
    """Do not let a hand-added pointer become the recorded hot placement of an auto note.

    A root without a template has one index and no hot tier: the gate itself lists auto notes there.
    """
    if not _has_hot_tier(root, entries):
        return set()
    if hashlib.sha256(data).hexdigest() == recorded.get(INDEX_NAME):
        return set()
    listed = _hot_links(data)
    unapproved = set()
    for rel in _auto_admitted(entries):
        if os.path.normcase(rel) not in listed:
            continue
        note = root / rel
        if note.is_file():
            content = note.read_bytes()
            if (hashlib.sha256(content).hexdigest() == recorded.get(rel)
                    and get_fields(content.decode("utf-8-sig"))["index"] == "hot"):
                continue
        unapproved.add(rel)
    return unapproved


# ---------------------------------------------------------------- half-life

def _forget_records(root: Path, unparsed: set[str] | None):
    """List unreadable notes for the summary. Explicit expire reports the error to its caller."""
    for path in sorted(root.glob("*.[mM][dD]")):
        if path.name.startswith("MEMORY"):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            passport, _ = _pp.parse(text)
            _pp.flat_fields(text)  # Check the same frontmatter fields as expire.
        except Exception:
            if unparsed is None:
                raise
            unparsed.add(path.name)
            continue
        yield path, text, passport


KEEP_DAYS = 90


def _keep_file(keep_path=None) -> Path:
    return Path(keep_path) if keep_path else _paths.expire_keep_file()


def keep_state(keep_path=None) -> dict:
    """Map each file to its last owner-approved keep timestamp. Ignore corrupt lines."""
    out: dict = {}
    try:
        lines = _keep_file(keep_path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return out
    for line in lines:
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if not (isinstance(r, dict) and r.get("op") == "keep" and r.get("name")
                and r.get("authority") in _ledger.OWNER_WORD):
            continue
        ts = _parse_ts(r.get("ts"))
        if ts:
            key = f"{r['name']}.md"
            out[key] = max(ts, out.get(key, 0))
    return out


def append_keep(name: str, reason: str, actor: str, extra=None, keep_path=None) -> dict:
    """Append an owner keep link to preserve a hot index entry."""
    row = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "op": "keep", "name": name,
           "reason": reason, "actor": actor}
    row.update({k: v for k, v in (extra or {}).items() if v is not None})
    p = _keep_file(keep_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    return row


def expire(root=None, ledger_path=None, *, days: int = EXPIRE_DAYS, gold=None, now: float | None = None,
           unparsed: set[str] | None = None, keep_path=None) -> list[dict]:
    """List unopened feedback entries older than days for owner review.

    Prefer admission time, then witness date and file times. Suppress entries
    the owner kept for KEEP_DAYS, then list them again if still eligible.
    """
    root = Path(root or _paths.memory_dir())
    now = time.time() if now is None else now
    kept = keep_state(keep_path)
    admitted = {}
    for e in _ledger._read(ledger_path):
        if e.get("op") == "admit" and e.get("path"):
            admitted.setdefault(e["path"], e.get("ts"))
    opens = _openings(gold)
    out = []
    for p, text, passport in _forget_records(root, unparsed):
        f = get_fields(text)
        hot_feedback = f["index"] == "hot" and f["type"] == "feedback"
        # Quarter-lifetime notes have their own age limit across types and sections.
        quarter = passport.lifetime == "quarter"
        if not (hot_feedback or quarter):
            continue
        # Prefer admission, witness and modified dates. Migration and render can reset mtime.
        ts = (_parse_ts(admitted.get(p.name)) or _witness_ts(passport.witness)
              or _parse_ts(_pp.flat_fields(text).get("modified")) or p.stat().st_mtime)
        age = (now - ts) / 86400
        if opens.get(p.name, 0):
            continue
        if p.name in kept and (now - kept[p.name]) / 86400 < KEEP_DAYS:
            continue
        reason ="quarter" if quarter and age >= QUARTER_DAYS else ("hot-feedback" if hot_feedback and age >= days else "")
        if reason:
            line = _render_note(f["label"] or p.stem, p.name, f["hook"] or _hook_from(f["description"]))
            out.append({"file": p.name, "age_days": int(age), "section": f["section"], "units": utf16_units(line),
                        "reason": reason})
    return out


QUARTER_DAYS = 90
GOLD_STALE_DAYS = 14
CONFIRM_STALE_DAYS = 180


def _openings(gold) -> dict:
    """Count opens per file. Skip synthetic rows, which would mask unopened notes.
    Count older rows without a source field.
    """
    opens: dict = {}
    if gold and Path(gold).is_file():
        for ln in Path(gold).read_text(encoding="utf-8").splitlines():
            try:
                row = json.loads(ln)
            except ValueError:
                continue
            if row.get("source") == "synth":
                continue
            for f in row.get("expected") or []:
                opens[f] = opens.get(f, 0) + 1
    return opens


def forget_summary(root=None, ledger_path=None, *, gold=None, now: float | None = None) -> dict:
    """Summarize forgetting during verification.

    Report a missing opens file as missing with no count. When disabled, report
    off. Count available opens in stale data and report that recent opens may
    be missing.
    """
    root = Path(root or _paths.memory_dir())
    now = time.time() if now is None else now
    gold = Path(gold) if gold else _paths.OPENS_GOLD
    out = {"count": None, "gold_state": "missing" if gold else "off", "gold_age_days": None, "stale_confirmed": []}
    unparsed: set[str] = set()
    if gold and gold.is_file():
        out["gold_age_days"] = int((now - gold.stat().st_mtime) / 86400)
        out["gold_state"] = "stale" if out["gold_age_days"] > GOLD_STALE_DAYS else "ok"
        out["count"] = len(expire(root=root, ledger_path=ledger_path, gold=gold, now=now, unparsed=unparsed))
    for p, _, passport in _forget_records(root, unparsed):
        conf = passport.confirmed
        try:
            ts = time.mktime(time.strptime(conf[:10], "%Y-%m-%d")) if conf else None
        except ValueError:
            ts = None
        if ts and (now - ts) / 86400 > CONFIRM_STALE_DAYS:
            out["stale_confirmed"].append(p.stem)
    out["unparsed"] = sorted(unparsed)
    return out


def _parse_ts(ts):
    if not ts:
        return None
    try:
        return time.mktime(time.strptime(str(ts)[:19], "%Y-%m-%dT%H:%M:%S"))
    except ValueError:
        try:
            return float(ts)
        except (TypeError, ValueError):
            return None


def _witness_ts(witness: str):
    m = re.match(r"(\d{4}-\d{2}-\d{2})", witness or "")
    if not m:
        return None
    try:
        return time.mktime(time.strptime(m.group(1), "%Y-%m-%d"))
    except ValueError:
        return None
