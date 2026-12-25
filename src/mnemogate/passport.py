"""Read and write the gate block in a memory note’s frontmatter."""
import re
from dataclasses import dataclass, field

ORIGINS = ("owner", "web", "neighbor-lab")
# A declared external origin takes precedence over the hook's agent identity.
EXTERNAL_ORIGINS = ("web", "neighbor-lab")
AGENT_PREFIX = "agent:"
STATUSES = ("claimed", "verified", "contradicted", "legacy")
LIFETIMES = ("session", "quarter", "permanent")

_FM = re.compile(r"\A\ufeff?---\r?\n(.*?)\r?\n---\r?\n", re.S)
_TOP_GATE_HEADER = re.compile(r"^gate:\s*$")
_METADATA_HEADER = re.compile(r"^metadata:\s*$")


@dataclass
class Passport:
    origin: str = "agent:unknown"
    status: str = "claimed"
    witness: str = ""
    supersedes: str = ""
    lifetime: str = "permanent"
    # Last confirmation has its own date, author and optional evidence. Empty means unconfirmed.
    confirmed: str = ""
    flags: list = field(default_factory=list)
    # Keep prior flags that this pass did not detect. Report them in the hook without writing them to the header.
    inherited: list = field(default_factory=list, compare=False, repr=False)
    # Report checks the detectors could not complete. Keep these results out of the header.
    unchecked: dict = field(default_factory=dict, compare=False, repr=False)


def is_owner(p: Passport) -> bool:
    return p.origin == "owner"


def _parse_flags(raw: str) -> list:
    raw = raw.strip().strip("[]")
    return [x.strip().strip("'\"") for x in raw.split(",") if x.strip()]


# Escape free-text witness and confirmation values as YAML double-quoted scalars.
# Raw backslashes can break YAML parsing. Preserve quotes and regex escapes in evidence.
_DQ_ESC = {"\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t"}
_DQ_UNESC = {"\\": "\\", '"': '"', "n": "\n", "r": "\r", "t": "\t", "/": "/"}
_YAML_DQ_ESC = {"0": "\0", "a": "\a", "b": "\b", "t": "\t", "n": "\n",
                "v": "\v", "f": "\f", "r": "\r", "e": "\x1b", " ": " ",
                '"': '"', "/": "/", "\\": "\\", "N": "\u0085", "_": "\u00a0",
                "L": "\u2028", "P": "\u2029"}


def _yaml_dq(s: str) -> str:
    """Encode backslashes, quotes and control characters for double-quoted YAML."""
    return '"' + "".join(_DQ_ESC.get(ch, ch) for ch in s or "") + '"'


def _unquote(v: str) -> str:
    """Decode YAML quotes and preserve unknown escapes in evidence.

    Keep trimming edge quotes in malformed or hand-written scalars for compatibility.
    """
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] == '"':
        raw, out, i = v[1:-1], [], 0
        while i < len(raw):
            if raw[i] != "\\" or i + 1 == len(raw):
                out.append(raw[i]); i += 1; continue
            code = raw[i + 1]
            if code in _YAML_DQ_ESC:
                out.append(_YAML_DQ_ESC[code]); i += 2; continue
            if code in "xuU":
                width = {"x": 2, "u": 4, "U": 8}[code]
                digits = raw[i + 2:i + 2 + width]
                if len(digits) == width and all(c in "0123456789abcdefABCDEF" for c in digits):
                    out.append(chr(int(digits, 16))); i += 2 + width; continue
            out.append(raw[i:i + 2]); i += 2
        return "".join(out)
    if len(v) >= 2 and v[0] == v[-1] == "'":
        return v[1:-1].replace("''", "'")
    return v.strip('"').strip("'")


def _resolve_flags_cont(cont: list) -> list:
    """Read flags from the following lines as an empty list or a YAML block list."""
    if not cont:
        return []
    if len(cont) == 1 and cont[0].startswith("["):
        return _parse_flags(cont[0])
    items = []
    for line in cont:
        if line.startswith("-"):
            items.append(line[1:].strip().strip("'\""))
    return items


def _line_indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _has_tab_indent(lines: list) -> bool:
    """Detect tabs in indentation before space-based parsing can pick the wrong range."""
    for line in lines:
        stripped = line.lstrip(" \t")
        ws = line[: len(line) - len(stripped)]
        if "\t" in ws:
            return True
    return False


def _child_range(lines: list, header_idx: int):
    """Return the half-open line range nested under lines[header_idx]."""
    header_indent = _line_indent(lines[header_idx])
    end = header_idx + 1
    j = header_idx + 1
    while j < len(lines):
        line = lines[j]
        if line.strip() == "":
            j += 1
            continue
        if _line_indent(line) <= header_indent:
            break
        end = j + 1
        j += 1
    return header_idx + 1, end


def _find_top_level(lines: list, pattern: "re.Pattern"):
    for i, line in enumerate(lines):
        if pattern.match(line):
            return i
    return None


def _find_direct_child(lines: list, start: int, end: int, key: str):
    """Find a direct child key at the minimum indentation in lines[start:end]."""
    candidates = [i for i in range(start, end) if lines[i].strip()]
    if not candidates:
        return None
    base = min(_line_indent(lines[i]) for i in candidates)
    pattern = re.compile(r"^ {%d}%s:\s*$" % (base, re.escape(key)))
    for i in candidates:
        if _line_indent(lines[i]) == base and pattern.match(lines[i]):
            return i
    return None


def _parse_gate_fields(lines: list, start: int, end: int) -> Passport:
    p = Passport()
    candidates = [i for i in range(start, end) if lines[i].strip()]
    if not candidates:
        return p
    base = min(_line_indent(lines[i]) for i in candidates)
    idxs = [i for i in candidates if _line_indent(lines[i]) == base]
    for pos, i in enumerate(idxs):
        line = lines[i].strip()
        if ":" not in line:
            continue
        k, _, v = line.partition(":")
        k = k.strip()
        v = _unquote(v)
        next_i = idxs[pos + 1] if pos + 1 < len(idxs) else end
        if k == "flags":
            if v:
                p.flags = _parse_flags(v)
            else:
                cont = [lines[j].strip() for j in range(i + 1, next_i) if lines[j].strip()]
                p.flags = _resolve_flags_cont(cont)
        elif k == "supersedes" and not v:
            # Keep list-valued supersedes visible as an invalid name. Dropping it could
            # let a replacement bypass owner approval.
            cont = [lines[j].strip() for j in range(i + 1, next_i) if lines[j].strip()]
            items = [c[1:].strip().strip("'\"") for c in cont if c.startswith("-")]
            if items:
                p.supersedes = items[0] if len(items) == 1 else "[" + ", ".join(items) + "]"
        elif hasattr(p, k):
            setattr(p, k, v)
    return p


def _find_metadata_gate(lines: list):
    """Return the top-level metadata index and its gate index, if present."""
    meta_idx = _find_top_level(lines, _METADATA_HEADER)
    if meta_idx is None:
        return None, None
    mstart, mend = _child_range(lines, meta_idx)
    gate_idx = _find_direct_child(lines, mstart, mend, "gate")
    return meta_idx, gate_idx


def parse(text: str):
    """Return the passport and remaining frontmatter. Use defaults for a missing gate.

    Prefer metadata.gate and accept top-level gate for older notes. Tabs in
    indentation make the gate location unreliable, so use passport defaults
    and parse the other frontmatter as usual.
    """
    m = _FM.search(text)
    rest = {}
    p = Passport()
    if not m:
        return p, rest
    raw_body = m.group(1)
    lines = raw_body.replace("\r\n", "\n").split("\n")

    if not _has_tab_indent(lines):
        meta_p = None
        _meta_idx, gate_idx = _find_metadata_gate(lines)
        if gate_idx is not None:
            gstart, gend = _child_range(lines, gate_idx)
            meta_p = _parse_gate_fields(lines, gstart, gend)

        top_p = None
        top_idx = _find_top_level(lines, _TOP_GATE_HEADER)
        if top_idx is not None:
            tstart, tend = _child_range(lines, top_idx)
            top_p = _parse_gate_fields(lines, tstart, tend)

        if meta_p is not None:
            p = meta_p
        elif top_p is not None:
            p = top_p

    for line in lines:
        if line.startswith((" ", "\t")) or ":" not in line:
            continue
        k, _, v = line.partition(":")
        if k.strip() == "gate":
            continue
        rest[k.strip()] = v.strip()
    return p, rest


def _gate_field_lines(p: Passport, indent: int) -> list:
    ind = " " * indent
    ind2 = " " * (indent + 2)
    lines = [f"{ind}gate:", f"{ind2}origin: {p.origin}", f"{ind2}status: {p.status}"]
    if p.witness:
        lines.append(f"{ind2}witness: {_yaml_dq(p.witness)}")
    if p.supersedes:
        lines.append(f"{ind2}supersedes: {p.supersedes}")
    if p.confirmed:
        lines.append(f"{ind2}confirmed: {_yaml_dq(p.confirmed)}")
    lines.append(f"{ind2}lifetime: {p.lifetime}")
    lines.append(f"{ind2}flags: [" + ", ".join(p.flags) + "]")
    return lines


def preserve_format(text: str, original: str) -> str:
    """Write with the original BOM and dominant line ending. Ties use LF."""
    crlf = original.count("\r\n")
    text = text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    if crlf > original.count("\n") - crlf:
        text = text.replace("\n", "\r\n")
    return ("\ufeff" if original.startswith("\ufeff") else "") + text


def render(text: str, p: Passport) -> str:
    """Write metadata.gate and remove any duplicate top-level gate.

    Preserve other keys, including children of metadata. Raise ValueError before
    editing if frontmatter indentation contains tabs. Keep the original
    frontmatter line endings.
    """
    m = _FM.search(text)
    if not m:
        block = ["metadata:"] + _gate_field_lines(p, 2)
        return preserve_format("---\n" + "\n".join(block) + "\n---\n\n" + text.removeprefix("\ufeff"), text)

    raw_body = m.group(1)
    lines = raw_body.replace("\r\n", "\n").split("\n")

    if _has_tab_indent(lines):
        raise ValueError("Frontmatter indentation contains tabs. The note is unchanged.")

    top_idx = _find_top_level(lines, _TOP_GATE_HEADER)
    if top_idx is not None:
        tstart, tend = _child_range(lines, top_idx)
        del lines[top_idx:tend]

    meta_idx, gate_idx = _find_metadata_gate(lines)
    new_block = _gate_field_lines(p, 2)
    if meta_idx is None:
        if lines and lines[-1].strip() == "":
            lines.pop()
        lines.append("metadata:")
        lines.extend(new_block)
    elif gate_idx is not None:
        gstart, gend = _child_range(lines, gate_idx)
        lines[gate_idx:gend] = new_block
    else:
        mstart, _mend = _child_range(lines, meta_idx)
        lines[mstart:mstart] = new_block

    new_body = "\n".join(lines)
    return preserve_format(text[:m.start(1)] + new_body + text[m.end(1):], text)


def detect_all(path, text: str, p: Passport):
    """Run all passport detectors and return the redacted text and passport for admission or sealing."""
    from . import detectors as d

    text, flags = d.redact_secrets(text)
    flags = list(flags)
    flags += d.injection(text)
    flags += d.outbound_instruction(text)
    flags += d.phi(path, text, d.declared_zones()[0])
    flags += d.identifier(text)
    flags += d.mixed_script(text)  # Advisory only
    flags += d.behavioral_unwitnessed(text, p)
    flags += d.viral_persona(text)
    # The note origin determines whether an unmarked owner claim blocks admission.
    # Mixed origin always blocks admission and applies only to owner notes.
    flags += d.owner_claim_unmarked(text)
    flags += d.mixed_origin(text, p)
    flags += d.future_date(text)
    p.unchecked = d.unchecked("outbound-instruction" in flags)
    p.inherited = sorted(set(p.flags) - set(flags))
    p.flags = sorted(set(p.flags) | set(flags))
    return text, p

# Long descriptions dilute matching against owner queries. Flag them without
# blocking admission, and report them in admission and verification output.
DESC_MAX = 260


def flat_fields(text: str) -> dict:
    """Flatten top-level fields and direct metadata children for markup readers.

    The harness can move unfamiliar keys into metadata. Read both locations and
    keep the last non-empty value. Exclude nested fields such as gate children.
    """
    m = _FM.search(text)
    out: dict = {}
    if not m:
        return out
    in_meta = False
    for line in m.group(1).replace("\r\n", "\n").split("\n"):
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            in_meta = _METADATA_HEADER.match(line.strip()) is not None
            if in_meta or ":" not in line:
                continue
            k, _, v = line.partition(":")
        elif in_meta and indent == 2 and ":" in line:
            k, _, v = line.strip().partition(":")
        else:
            continue
        k = k.strip()
        # Decode YAML for index and recall readers. Preserve unknown escapes in the value.
        v = _unquote(v)
        if k in ("gate", "metadata"):
            continue
        if v != "" or k not in out:
            out[k] = v
    return out
