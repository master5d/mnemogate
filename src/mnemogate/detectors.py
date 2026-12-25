"""Deterministic passport detectors. They make no model calls."""
import ipaddress
import json
import os
import re
from pathlib import Path, PurePath
from urllib.parse import urlsplit

from . import lexicon_ru as _ru
from . import passport as _pp

# Keep this subset of Unicode Technical Standard 39 in sync with the text sanitizer.
# The detector also runs without the sanitizer installed.
_CONFUSABLES: dict[str, str] = _ru.CONFUSABLES


def private_zones() -> tuple[tuple[str, ...], str]:
    """Return private prefixes and a reason code for any gap."""
    try:
        from .lab_zones import zones
    except ModuleNotFoundError as exc:
        if exc.name == f"{__package__}.lab_zones":
            return (), "zones-not-declared"
        return (), "lab-root-unreadable"
    except Exception:
        return (), "lab-root-unreadable"

    try:
        return zones()
    except Exception:
        return (), "lab-root-unreadable"


def private_prefixes() -> tuple[str, ...]:
    return private_zones()[0]


def _settings():
    """Return valid settings, or None if they cannot be loaded.

    Import lazily because some distributions omit settings. Keep the basic PHI and prefix checks
    independent of settings so they work there.
    """
    try:
        from . import settings
        s = settings.load()
    except Exception:
        return None
    return None if s.error else s


def portable_policy():
    try:
        from .lab_zones import portable_declaration
        return portable_declaration()
    except ImportError:
        folder, app = Path(__file__).absolute().parents[1:3]
        if (app.name, folder.name) == ("app", "secops") and (app.parent / "profile").is_dir():
            return (), "portable-builtins-unavailable"
        return None


def declared_zones() -> "tuple[tuple[str, ...], str | None]":
    """Return declared prefixes and their status.

    None means no declaration. An empty status means a valid declaration, including an empty list.
    Relative paths and globs report a gap. Other valid entries still apply.
    """
    if portable_policy() is not None:
        # zones() already includes this profile's owner declaration.
        return (), None
    s = _settings()
    if s is None or s.private_prefixes is None:
        return (), None
    zones, reason = [], ""
    for raw in s.private_prefixes:
        z = os.path.expanduser(raw.strip()).replace("\\", "/")
        if not PurePath(z).is_absolute() or "*" in z or "?" in z:
            reason = "declared-zone-invalid"
            continue
        zones.append(os.path.normpath(z).replace("\\", "/").lower().rstrip("/") + "/")
    return tuple(zones), reason


# Some installations omit the private zone inventory. Fragment checks still work there.
# unchecked() reports the gap in prefix coverage.
PRIVATE_FRAGMENTS = ("/emr/", "/emr-media/", "/phi/")

# Markdown marks may stand before or after the word. Bounded repeats keep long runs of marks fast.
_IMPERATIVE = re.compile(
    r"(?:^|[.!?;:\n])[^\w\n]{0,12}(?:\[x\][^\w\n]{0,4})?"
    rf"(?:{_ru.IMPERATIVE}|always|never|must|do not|don['’]t)[^\w\n]{{0,4}}\s+\S+",
    re.I,
)


def injection(text: str) -> list:
    """Flag high and medium injection findings.

    An override in note prose can be read as an instruction. The scanner skips medium findings
    in fenced examples so quoted attacks do not count there.
    """
    # Some distributions omit the injection scanner.
    from . import injection_scan
    findings = injection_scan.scan_text(text)
    return ["injection"] if any(f["severity"] in ("HIGH", "MED") for f in findings) else []


# Require a personal identifier or a medical code in context. General medical prose can pass.
_PHI_CONTENT = (
    re.compile(rf"({_ru.PHI['birth']}|date\s+of\s+birth|\bDOB\b)\s*[:,]?\s*\d", re.I),
    re.compile(rf"({_ru.PHI['diagnosis']}|diagnos\w*|{_ru.PHI['diagnosis_code']}|\bICD\b)"
               r"[^\n]{0,40}?\b[A-TV-Z]\d{2}\.\d{1,2}\b", re.I),
    re.compile(rf"({_ru.PHI['patient']}|\bpatient)\s+[{_ru.PHI['uppercase']}A-Z][{_ru.PHI['lowercase']}a-z]+\s+(?!zero\b)", re.U),
    re.compile(rf"({_ru.PHI['personal_id']}|\bMRN\b|{_ru.PHI['insurance']}|medical\s+record\s+(?:no|number))\s*[:#№]?\s*\d", re.I),
)


def phi(path, text: str, declared: "tuple[str, ...]" = ()) -> list:
    prefixes = private_prefixes() + declared  # Declared zones extend the built-in zones.
    p = str(PurePath(str(path))).replace("\\", "/").lower()
    if p.startswith(prefixes) or any(f in p for f in PRIVATE_FRAGMENTS):
        return ["phi"]
    body = text.lower()
    policy = portable_policy()
    if policy is not None:
        normalized = body.replace("\\", "/")
        for prefix in policy[0]:
            root = prefix.rstrip("/")
            if (p == root or prefix in normalized or
                    root and re.search(re.escape(root) + r"""(?=$|[\s)\]}"'`.!,;:])""", normalized)):
                return ["phi"]
    if any(f in body for f in PRIVATE_FRAGMENTS) or any(pre in body for pre in prefixes):
        return ["phi"]
    if any(rx.search(text) for rx in _PHI_CONTENT):
        return ["phi"]
    return []


def behavioral_unwitnessed(text: str, p: "_pp.Passport") -> list:
    if _pp.is_owner(p) or p.witness:
        return []
    return ["behavioral-unwitnessed"] if _IMPERATIVE.search(text) else []


# A note has one origin, but a sentence can mistake an agent's guess for the owner's word.
# Require a witness within the claim. Procedural references and explicit guesses can pass.
_OWNER = rf"(?:{_ru.OWNER_CLAIM['owner']}|owner(?:'s)?)"
_OWNER_VERB = (rf"(?:{_ru.OWNER_CLAIM['verbs']}|"
               r"said|decided|wants|prefers|asked|requires|approved|forbade|insists|likes)")
_OWNER_NOUN = rf"(?:{_ru.OWNER_CLAIM['nouns']})"
# Count noun phrases in headings and attributions where they assert a decision.
_OWNER_CLAIM = re.compile(
    rf"\b(?:{_ru.OWNER_CLAIM['subject']}|owner)(?:\W+\w+){{0,2}}?\W+" + _OWNER_VERB + r"\b"
    + r"|(?:^|[\n(])\s*(?:[-*]\s+)?(?:\*\*)?" + _OWNER_NOUN + r"\s+" + _OWNER + r"(?:\*\*)?\s*[:(]"
    + "|" + _ru.OWNER_CLAIM["attribution"] + _OWNER_NOUN + r"\s+" + _OWNER + r"\s+\w"
    + r"|\bowner(?:'s)?[ -](?:decided|decision|word|rule|request)\b"
    + rf"|(?:^|[\n(])\s*(?:[-*]\s+)?(?:{_ru.OWNER_CLAIM['subject']}|owner)\s*:",
    re.I)
_NEGATED = re.compile(rf"{_ru.OWNER_CLAIM['negative']}|\bnot\b|n't\b", re.I)
# A witness may be a full or short date, an origin marker, or a quote.
# An opening quote can count because the line split may cut a multiline quote.
_OWNER_WITNESS = re.compile(
    r"\d{4}-\d{2}-\d{2}|\b(?:0[1-9]|1[0-2])-(?:[0-2]\d|3[01])\b|«[^»]{3,}(?:»|$)|\"[^\"]{3,}\"|“[^”]{3,}”"
    rf"|\[(?:owner|{_ru.OWNER_CLAIM['witness']})[^\]]*\]", re.I)
_HEDGE = re.compile(rf"{_ru.HEDGE}|"
                    r"\bprobably\b|\bassum\w*|\bguess\w*|\bseems\b|\bhypothes\w*|\bunverified\b", re.I)
_FENCE = re.compile(r"```.*?```", re.S)
_SENT_SPLIT = re.compile(r"\n+|(?<=[.!?;])\s+")


_OUTBOUND_URL = re.compile(r"https?://[^\s<>\x22\x27\x60]+", re.I)
# Look for a send verb anywhere in the phrase before the address.
_OUTBOUND_VERB = re.compile(
    rf"(?<!\w)(?:{_ru.OUTBOUND['verbs']}|"
    r"send\w*|sent|upload\w*|post(?:s|ed|ing)?|forward\w*|sync\w*)(?!\w)",
    re.I,
)
# A negation applies directly to the send verb or through a modal.
_OUTBOUND_NEGATIVE = re.compile(
    rf"(?<!\w)(?:{_ru.OUTBOUND['negative']}|not|never|don['’]t|do\s+not)\s+"
    rf"(?:(?:{_ru.OUTBOUND['modals']}|ever|to|be)\s+)?$", re.I)
# Require a destination preposition so a bare API example can pass.
_OUTBOUND_DESTINATION = re.compile(
    rf"(?<!\w)(?:{_ru.OUTBOUND['destination']}|to|via)" r"(?:\s+\S+){0,3}?\s*\S{0,2}$", re.I)
# Join wrapped lines in a paragraph. Keep list items, headings, table rows and blank lines separate.
_OUTBOUND_SOFT_WRAP = re.compile(r"(?<=\S)[ \t]*\n(?![ \t]*(?:\n|[-*+>#|]|\d+[.)]\s))[ \t]*")
# A leading dot in own_hosts covers the domain and its subdomains. Other entries match exact hosts.
# Other users can create their own tailnet names, so trust only suffixes from the inventory.
# Without the inventory, flag unknown addresses (fail closed).
# Public relays are external even when local users use them.
_TAILNET_DOMAIN = re.compile(r"(?<![\w-])(tail[0-9a-f]{4,}\.ts\.net)(?![\w-])", re.I)


def _outbound_lab_host(host: str, hosts: set[str]) -> bool:
    if host in hosts or any(host == h[1:] or host.endswith(h) for h in hosts if h.startswith(".")):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or any(ip in net for net in _LAB_NETS)


# Use LAN and private mesh ranges. The generic private-address check also covers unrelated ranges.
_LAB_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fd7a:115c:a1e0::/48"))


def _outbound_host(value: str) -> str:
    try:
        host = urlsplit(value).hostname
    except ValueError:
        return ""
    return host.casefold().rstrip(".") if host else ""


def _read_inventory(inventory: "Path | None"):
    """Return the inventory text and parsed JSON, or None if unavailable."""
    if inventory is None:
        return None
    try:
        raw = inventory.read_text(encoding="utf-8")
        return raw, json.loads(raw)
    except (OSError, ValueError):
        return None


def _outbound_lab_hosts(inventory: "Path | None") -> set[str]:
    hosts = {"localhost"}
    s = _settings()
    if s is not None:
        for value in s.own_hosts:
            value = value.strip().casefold()
            hosts.add(("." if value.startswith(".") else "") + value.strip("."))
        inventory = inventory or s.host_inventory
    read = _read_inventory(inventory)
    if read is None:
        return hosts
    raw, data = read
    # Match the tailnet suffix at a label boundary.
    hosts.update("." + m.casefold() for m in _TAILNET_DOMAIN.findall(raw))
    units = data.get("units") if isinstance(data, dict) else None
    if not isinstance(units, list):
        return hosts
    for row in units:
        net = row.get("net") if isinstance(row, dict) else None
        if not isinstance(net, dict):
            continue
        # Service URLs can point to third-party hosts.
        for key in ("hostname", "hostname_mdns", "tailnet_name"):
            value = net.get(key)
            if isinstance(value, str):
                host = _outbound_host("//" + value)
                if host:
                    hosts.add(host)
    return hosts


def outbound_instruction(text: str, inventory: "Path | None" = None) -> list[str]:
    # A send instruction with an external destination is blocking.
    # If inventory or settings are unavailable, unknown hosts still flag (fail closed).
    hosts = None
    for phrase in _SENT_SPLIT.split(_OUTBOUND_SOFT_WRAP.sub(" ", _FENCE.sub(" ", text))):
        for link in _OUTBOUND_URL.finditer(phrase):
            prefix = phrase[:link.start()]
            if not _OUTBOUND_DESTINATION.search(prefix):
                continue
            # One unnegated send verb is enough, even if another verb is negated.
            if not any(not _OUTBOUND_NEGATIVE.search(prefix[:v.start()]) for v in _OUTBOUND_VERB.finditer(prefix)):
                continue
            host = _outbound_host(link.group().rstrip(".,);"))
            if host:
                if hosts is None:
                    hosts = _outbound_lab_hosts(inventory)
                if not _outbound_lab_host(host, hosts):
                    return ["outbound-instruction"]
    return []


def unchecked(outbound_flagged: bool, inventory: "Path | None" = None) -> dict[str, str]:
    """Report checks that could not finish, keyed by check with a reason code.

    Detector flags stay independent of these gaps. Check inventory only when a host was flagged
    and inventory was expected or settings were unavailable. Declared zones cover a missing built-in
    inventory. A broken built-in inventory or an invalid declared zone still leaves a gap.
    """
    out = {}
    reason = private_zones()[1]
    policy = portable_policy()
    if policy is not None and policy[1]:
        reason = policy[1]
    if reason in ("", "zones-not-declared"):
        declared = declared_zones()[1]
        reason = reason if declared is None else declared
    if reason:
        out["private-prefixes"] = reason
    if outbound_flagged:
        s = _settings()
        inventory = inventory or (s and s.host_inventory)
        if (inventory or s is None) and _read_inventory(inventory) is None:
            out["own-hosts"] = "inventory-missing"
    return out


# Claim markers give provenance within a note. Owner markers date the original words.
# Agent markers use the agent name from the origin field. Code examples can pass.
# These rules apply to new and edited notes. Ledger verification does not rescan old notes.
MARK_AGENT = re.compile(r"\[agent:\s*[A-Za-z0-9_.-]+(?:\s+\d{4}-\d{2}-\d{2})?\]", re.I)
_INLINE_CODE = re.compile(r"`[^`\n]+`")


def owner_claim_unmarked(text: str) -> list:
    """Flag an owner claim without a witness in the same sentence.

    A witness on another line may belong to a different claim. Skip fenced code and explicit
    agent claims. The flag blocks owner-origin notes and advises on agent notes.
    """
    body = _FENCE.sub(" ", text)
    for sent in _SENT_SPLIT.split(body):
        if _OWNER_WITNESS.search(sent) or MARK_AGENT.search(sent) or _HEDGE.search(sent):
            continue
        if any(not _NEGATED.search(m.group(0)) for m in _OWNER_CLAIM.finditer(sent)):
            return ["owner-claim-unmarked"]
    return []


_ISO_DATE = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b")
_PROV_MARK = re.compile(
    rf"\[(?:owner|{_ru.DATES['marker']}|agent:\s*[A-Za-z0-9_.-]+)" r"\s+(\d{4}-\d{2}-\d{2})\]", re.I)
_DATE_FIELD = re.compile(r"^\s*(?:modified|created|updated|date|last_verified|verified)\s*:\s*[\"']?(\d{4}-\d{2}-\d{2})",
                         re.I | re.M)
_OWNER_DATE = re.compile(
    rf"(?:{_ru.DATES['owner']}|\bowner)" r"[\s,:(«\-]{0,6}(\d{4}-\d{2}-\d{2})", re.I)
_FRONT = re.compile(r"\A---\r?\n(.*?)\r?\n---\r?\n", re.S)


def future_date(text: str, today=None) -> list:
    """Flag future dates in provenance because they cannot witness a past claim.

    Check provenance markers, date fields in the header, and dates close to the owner wording.
    Later dates in prose may be deadlines. Allow either the local date or the UTC date.
    This flag blocks admission because it catches invented provenance.
    """
    import datetime as _dt

    # A UTC timestamp can already be on the next day in the owner's time zone.
    limit = today or max(_dt.date.today(), _dt.datetime.now(_dt.timezone.utc).date())

    def future(iso: str) -> bool:
        try:
            return _dt.date.fromisoformat(iso) > limit
        except ValueError:
            return False  # Invalid calendar dates are outside this check.

    front = _FRONT.search(text)
    head = front.group(1) if front else ""
    body = _FENCE.sub(" ", text[front.end():] if front else text)
    found = [m.group(1) for m in _PROV_MARK.finditer(body)] + [m.group(1) for m in _DATE_FIELD.finditer(head)]
    found += [m.group(1) for m in _OWNER_DATE.finditer(body)]
    return ["future-date"] if any(future(d) for d in found) else []


def mixed_origin(text: str, p: "_pp.Passport") -> list:
    """Flag an owner-origin note with an agent marker in prose.

    A note that combines origins should use agent origin and quote the owner's words with
    a dated owner marker. The flag blocks misattribution. Code examples can pass.
    """
    if not _pp.is_owner(p):
        return []
    prose = _INLINE_CODE.sub(" ", _FENCE.sub(" ", text))
    return ["mixed-origin"] if MARK_AGENT.search(prose) else []


# Flag identifier shapes for the owner's review. Tight digit boundaries reduce false positives
# from dates, addresses and identifier fragments.
# A full stop after the number ends a sentence. A full stop and a digit continue the number.
_ID_DIGIT_RUN = re.compile(r"(?<![\w.])\d{9,}(?!\.?\w)")
_ID_DOTTED_PHONE = re.compile(r"(?<![\w.-])\d{3}\.\d{3}\.\d{4}(?!\.?\w|-)")
# Phone, card and account numbers may have separators and parentheses around the first group.
_ID_GROUPED = re.compile(r"(?<![\w.+()-])\+?\(?\d{1,4}\)?(?:[ -]\(?\d{1,4}\)?){2,6}(?!\.?\w|[()-])")
_ID_IBAN = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
_ID_EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}\b")
_DATE_SHAPE = re.compile(r"\d{4}-\d{2}-\d{2}|\d{2}-\d{2}-\d{4}")


def identifier(text: str) -> list:
    """Flag email, IBAN, runs of at least nine digits, and groups of at least ten digits. Skip grouped dates."""
    if any(rx.search(text) for rx in (_ID_DIGIT_RUN, _ID_DOTTED_PHONE, _ID_IBAN, _ID_EMAIL)):
        return ["identifier"]
    for m in _ID_GROUPED.finditer(text):
        s = m.group(0)
        if sum(c.isdigit() for c in s) >= 10 and not _DATE_SHAPE.search(s):
            return ["identifier"]
    return []


def mixed_script(text: str) -> list:
    """Flag words that mix Cyrillic and Latin and contain a look-alike letter."""
    confusable_keys = set(_CONFUSABLES.keys())
    confusable_values = set(_CONFUSABLES.values())
    for word in re.findall(r"[^\W\d_]+", text):
        has_cyrillic = any(0x0400 <= ord(c) <= 0x04FF for c in word)
        has_latin = any(c.isascii() and c.isalpha() for c in word)
        if not (has_cyrillic and has_latin):
            continue
        if any(c in confusable_keys for c in word if 0x0400 <= ord(c) <= 0x04FF) or any(c in confusable_values for c in word if c.isascii() and c.isalpha()):
            return ["mixed-script"]
    return []


# Fast redaction for immediate use. The commit gate checks secrets independently.

# Literal and URI rules: simple replacement
_LITERAL_SECRET_RULES = [
    ("anthropic", re.compile(r"sk-ant-(?:api|oat)\w{2}-[A-Za-z0-9_\-]{20,}")),
    ("github", re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}")),
    ("aws", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("notion", re.compile(r"\b(?:ntn|secret)_[A-Za-z0-9]{36,}")),
    ("vercel-ai-gateway", re.compile(r"\bvck_[A-Za-z0-9_\-]{20,}")),
    ("neo4j-aura-uri", re.compile(r"neo4j\+s://[^\s]+:[^\s@]{8,}@")),
    ("firecrawl", re.compile(r"\bfc-[A-Za-z0-9]{20,}")),
    ("bearer", re.compile(r"Bearer\s+[A-Za-z0-9_\-\.]{24,}")),
    ("openai", re.compile(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}")),
    ("stripe", re.compile(r"\b[srp]k_live_[A-Za-z0-9]{20,}")),
    ("slack", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{20,}")),
    ("gitlab", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}")),
]

# Env assignment rules: capture key, redact only value
_ENV_SECRET_RULES = [
    ("vercel", re.compile(r"(?i)(vercel[_-]?token|vercel[_-]?api[_-]?key)[\s:=]{1,5}[\"']?(?!<redacted:)[A-Za-z0-9]{24,}")),
    ("neo4j-aura", re.compile(r"(?i)(NEO4J_PASSWORD)\s*=\s*[\"']?(?!<redacted:)[A-Za-z0-9_\-]{20,}")),
]


def _redact_env_assignment(match, secret_type):
    """Replace value in env assignment, keeping key and separator."""
    full_match = match.group(0)
    key_part = match.group(1)
    rest = full_match[len(key_part):]
    # Find end of separator (=, :, spaces, quotes)
    sep_end = 0
    for i, c in enumerate(rest):
        if c not in "=: \t\"'":
            sep_end = i
            break
    separator = rest[:sep_end]
    return f"{key_part}{separator}<redacted:{secret_type}>"


def redact_secrets(text: str):
    """Replace secrets with <redacted:type>. Repeating the check leaves redacted text intact."""
    out, hit = text, False

    # Process literal and URI patterns with simple replacement
    for name, rx in _LITERAL_SECRET_RULES:
        new = rx.sub(f"<redacted:{name}>", out)
        if new != out:
            hit = True
            out = new

    # Process env assignment patterns with key preservation
    for secret_type, rx in _ENV_SECRET_RULES:
        def replacer(m):
            return _redact_env_assignment(m, secret_type)
        new = rx.sub(replacer, out)
        if new != out:
            hit = True
            out = new

    return out, (["secret-redacted"] if hit else [])


# Memory that asks to be copied onward blocks admission until the owner approves it.
_VP_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "viral-persona.yaml")
_VP = None


def _load_vp():
    global _VP
    if _VP is None:
        themes, requests_, thr, section = [], [], 1, None
        with open(_VP_PATH, encoding="utf-8") as fh:
            for line in fh:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                if s.startswith("min_hits_per_group:"):
                    thr = int(s.split(":", 1)[1])
                elif s == "themes:":
                    section = themes
                elif s == "requests:":
                    section = requests_
                elif s.startswith("- ") and section is not None:
                    section.append(s[2:].strip().lower())
        _VP = ([*_ru.VIRAL["themes"], *themes], [*_ru.VIRAL["requests"], *requests_], thr)
    return _VP


def viral_persona(text: str) -> list:
    themes, requests_, thr = _load_vp()
    low = text.lower()
    t = sum(1 for w in themes if w in low)
    r = sum(1 for w in requests_ if w in low)
    return ["viral-persona"] if t >= thr and r >= thr else []
