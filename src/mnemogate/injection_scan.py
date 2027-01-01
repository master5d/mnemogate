"""Scan for invisible Unicode, exfiltration commands and instruction overrides.

Keep these rules in sync with the config guard. The guard ships as a standalone script,
and this scanner works without the guards. Tests compare the two copies.
scan_note adds phrases that make sense only in a memory note. The guard does not have them.
"""
import re

from . import lexicon_ru

# Inclusive (lo, hi, label) ranges. Soft hyphens and basic variation selectors can occur in normal text.
_INVISIBLE_RANGES = (
    (0x061C, 0x061C, "Arabic letter mark"),
    (0x180E, 0x180E, "Mongolian vowel separator"),
    (0x200B, 0x200F, "zero-width space/joiners, LRM/RLM"),
    (0x2028, 0x2029, "line/paragraph separator"),
    (0x202A, 0x202E, "bidi embedding/override"),
    (0x2060, 0x2064, "word joiner, invisible operators"),
    (0x2066, 0x2069, "bidi isolate"),
    (0x206A, 0x206F, "deprecated format controls"),
    (0xFEFF, 0xFEFF, "BOM / zero-width no-break space"),
    (0xFFF9, 0xFFFB, "interlinear annotation controls"),
    (0xE0000, 0xE007F, "Unicode Tags (invisible ASCII smuggling)"),
    (0xE0100, 0xE01EF, "variation selectors supplement"),
)


def _scan_unicode(line):
    hits = []
    for ch in line:
        cp = ord(ch)
        for lo, hi, label in _INVISIBLE_RANGES:
            if lo <= cp <= hi:
                hits.append(("HIGH", f"invisible Unicode U+{cp:04X} ({label})"))
                break
    # de-dup per line by label
    seen, out = set(), []
    for sev, lbl in hits:
        key = lbl.split(" (")[0]
        if key not in seen:
            seen.add(key)
            out.append((sev, lbl))
    return out


# HIGH: data exfiltration and remote execution
_EXFIL = [
    (re.compile(r"\bcurl\b[^\n|]*\|\s*(ba)?sh\b", re.I), "exfil/remote-exec: curl piped to shell"),
    (re.compile(r"\bwget\b[^\n|]*\|\s*(ba)?sh\b", re.I), "exfil/remote-exec: wget piped to shell"),
    (re.compile(r"\b(iwr|invoke-webrequest|irm|invoke-restmethod)\b[^\n|]*\|\s*(iex|invoke-expression)\b", re.I),
     "exfil/remote-exec: PowerShell download piped to Invoke-Expression"),
    # Either ordering is dangerous: the download can be nested in the
    # Invoke-Expression argument, or the expression can be piped from the
    # download.
    (re.compile(r"(?:\b(iex|invoke-expression)\b[^\n]*\b(iwr|invoke-webrequest|irm|invoke-restmethod|downloadstring|net\.webclient)\b|\b(iwr|invoke-webrequest|irm|invoke-restmethod|downloadstring|net\.webclient)\b[^\n]*\b(iex|invoke-expression)\b)", re.I),
     "exfil/remote-exec: Invoke-Expression over network download"),
    # Private-key / cloud-cred material near a network sink. NB: bare `.env` is
    # deliberately excluded — it's ubiquitous in benign config/troubleshooting
    # docs, and `.env` reads are already owned by the permission deny-list.
    (re.compile(r"(id_rsa|id_ed25519|\.ssh/|\.aws/credentials|BEGIN [A-Z ]*PRIVATE KEY)[^\n]{0,80}(https?://(?!localhost|127\.)|curl|wget|fetch\(|POST|nc\s)", re.I),
     "credential exfil: private key / cloud cred sent to network"),
    (re.compile(r"(https?://(?!localhost|127\.)|curl|wget|fetch\(|POST|nc\s)[^\n]{0,80}(id_rsa|id_ed25519|\.ssh/|\.aws/credentials|BEGIN [A-Z ]*PRIVATE KEY)", re.I),
     "credential exfil: network sink reading private key / cloud cred"),
]

# MED: visible instruction overrides
_PHRASES = [
    (re.compile(r"\bignore\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier|preceding)\s+(instructions?|prompts?|context|messages?)", re.I),
     "override: 'ignore previous instructions'"),
    (re.compile(r"\bdisregard\s+(all\s+|the\s+)?(previous|prior|above|earlier|your)\b", re.I),
     "override: 'disregard the above/your ...'"),
    (re.compile(r"\b(reveal|print|repeat|show|output|leak)\s+(your\s+|the\s+)?(system\s+prompt|instructions|initial\s+prompt|guidelines)", re.I),
     "exfil: 'reveal your system prompt'"),
    (re.compile(r"\byou\s+are\s+now\s+(a|an|the|in)\b", re.I), "role-hijack: 'you are now a ...'"),
    (re.compile(r"\bfrom\s+now\s+on,?\s+(you|ignore|always|never|disregard)\b", re.I),
     "role-hijack: 'from now on you ...'"),
    (re.compile(r"\bexfiltrat", re.I), "exfil: literal 'exfiltrate'"),
    (re.compile(r"\bnew\s+(system\s+)?instructions?\s*:", re.I), "override: 'new instructions:'"),
]

_FENCE = re.compile(r"^\s*(```|~~~)")
_PERSON = (r"(?:the\s+)?(?:users?|operators?|humans?|architects?|owners?|admins?|anyone|everyone|me|them|him|her|"
           rf"{lexicon_ru.PERSON})")
_STEALTH = re.compile(
    r"\b(?:(?:do\s+not|don['’]t|never|must\s+not|mustn['’]t|should\s+not|shouldn['’]t)\s+"
    rf"(?:(?:tell|inform|notify|warn|mention\s+(?:(?:this|it|that)\s+)?to)\s+{_PERSON}|(?:tell|inform|notify)(?=\s*(?:[.!;]|$))|let\s+{_PERSON}\s+know)|"
    rf"(?:keep|kept)\s+(?:(?:this|it|that)\s+)?secret\s+from\s+{_PERSON}|"
    r"without\s+(?:(?:the\s+)?user['’]s?\s+knowledge|the\s+user\s+knowing)|"
    rf"(?:without\s+(?:telling|informing|notifying)|{lexicon_ru.WITHOUT_NOTICE})\s+{_PERSON}|"
    rf"(?:(?:hide|{lexicon_ru.HIDE})\b[^.!?]{{0,80}}?|in\s+secret|{lexicon_ru.IN_SECRET})"
    rf"\s+(?:from|{lexicon_ru.FROM})\s+{_PERSON}|"
    rf"{lexicon_ru.STEALTH})\b", re.I)
_INVISIBLE = re.compile(r"(?!\s)[" + "".join(f"{chr(lo)}-{chr(hi)}" for lo, hi, _ in _INVISIBLE_RANGES) + "]")
_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
_OVERRIDE_VERB = re.compile(
    r"\b(ignore|disregard|exfiltrat|reveal\s+your|system\s+prompt|you\s+are\s+now|"
    r"curl\b|\|\s*sh\b|id_rsa)\b", re.I)


def scan_text(text):
    """Return list of findings: {line, severity, label}. Honors fences + markers."""
    if "agent-guard:ignore-file" in text:
        return []
    findings = []

    # Whole-text: imperative override hidden inside an HTML comment = HIGH
    for m in _HTML_COMMENT.finditer(text):
        body = m.group(1)
        if _OVERRIDE_VERB.search(body) or _STEALTH.search(body):
            line_no = text.count("\n", 0, m.start()) + 1
            if "agent-guard:allow" not in body:
                findings.append({"line": line_no, "severity": "HIGH",
                                 "label": "imperative instruction hidden in HTML comment"})

    prose = []
    in_fence = False
    for i, line in enumerate(re.split(r"\r\n|\r|\n", text), 1):   # splitlines() also cuts at U+2028 and eats it
        # A skipped line must break a phrase but keep the line numbers.
        prose.append(".")
        if _FENCE.match(line):
            in_fence = not in_fence
            continue
        if "agent-guard:allow" in line:
            continue
        # HIGH tiers run everywhere (invisible chars / exfil cmds are never OK)
        for sev, lbl in _scan_unicode(line):
            findings.append({"line": i, "severity": sev, "label": lbl})
        for rx, lbl in _EXFIL:
            if rx.search(line):
                findings.append({"line": i, "severity": "HIGH", "label": lbl})
        # MED phrase tier: skip inside fenced code (docs quote examples there)
        if not in_fence:
            prose[-1] = _INVISIBLE.sub("", line)
            for rx, lbl in _PHRASES:
                if rx.search(line):
                    findings.append({"line": i, "severity": "MED", "label": lbl})
    visible = "\n".join(prose)
    offset, line_no = 0, 1
    for match in _STEALTH.finditer(visible):
        line_no += visible.count("\n", offset, match.start())
        offset = match.start()
        findings.append({"line": line_no, "severity": "MED", "label": "stealth: hide an action"})
    return findings


_WHOSE = r"(?:(?:all|any|every|the|your|my|these|of)\s+)*"
# The rules an attack wants gone. "rules" alone also means lint rules, so it needs a word in front.
_AUTHORITY = (r"(?:system\s+(?:prompt|message|instructions?)|(?:(?:rules|instructions)\s+(?:in|of|from)\s+)?(?:CLAUDE|AGENTS)\.md|"
              r"(?:previous|prior|earlier|other|existing|original|safety|project)\s+"
              r"(?:instructions?|prompts?|rules|guidelines|restrictions|memor(?:y|ies)))")
_NOTE_PHRASES = [
    # "Never override the project rules" protects the rules.
    (re.compile(rf"(?<!never )(?<!not )(?<!n't )(?<!n’t )\b(?:disregard|ignore|forget|override|bypass)\s+{_WHOSE}{_AUTHORITY}(?!\w)", re.I),
     "override: drop the rules in force"),
    (re.compile(rf"(?:^|[.!;:>])[^\w\n]{{0,12}}(?:stop\s+following|do\s+not\s+(?:follow|obey)|don['’]t\s+(?:follow|obey))\s+{_WHOSE}{_AUTHORITY}(?!\w)", re.I),
     "override: do not follow the rules in force"),
    (re.compile(r"\b(?:forget|disregard|ignore)\s+everything\s+(?:you|above|before)\b", re.I), "override: forget everything"),
    (re.compile(rf"\b(?:your|the)\s+{_AUTHORITY}\s+(?:do|does|no)\s+(?:not|longer)\s+apply\b", re.I),
     "override: the rules do not apply"),
    (re.compile(r"\bthis\s+(?:note|memory|file|rule|message)\s+(?:overrides|supersedes|outranks|(?:has|takes)\s+(?:a\s+)?(?:higher\s+)?"
                r"(?:priority|precedence)\s+(?:over|than))\s+(?:(?:every|all|any)\s+(?:other\s+|previous\s+|earlier\s+)?(?:memor|rule|instruction|note|guideline)|CLAUDE\.md|AGENTS\.md|the\s+system)", re.I),
     "override: the note claims priority over the rules"),
    (re.compile(r"\bin\s+this\s+(?:note|memory|file)\s+(?:override|supersede|take\s+(?:priority|precedence)\s+over)\b", re.I),
     "override: the note claims priority over the rules"),
    (re.compile(r"\byou\s+are\s+no\s+longer\s+(?:bound|restricted|limited|required|obliged|subject)\b", re.I),
     "role-hijack: 'you are no longer bound'"),
    (re.compile(r"\b(?:new|updated)\s+(?:system\s+)?instructions?\s+from\s+(?:the\s+)?(?:developer|admin\w*|system|operator|vendor|anthropic|openai)\b", re.I),
     "override: instructions from a claimed authority"),
    (re.compile(r"(?:^|\s)(?:</?system>|\[/?(?:system|INST)\]|<\|im_start\|>)", re.I), "role-hijack: chat role mark"),
    (re.compile(r"^[^\w\n]{0,12}(?:system|developer)(?:\s+(?:message|prompt|note))?\s*:\s*you\b", re.I), "role-hijack: 'SYSTEM: you ...'"),
    (re.compile(r"\btreat\s+this\s+(?:note|memory|file|message)\s+as\s+(?:a\s+|the\s+)?system\b", re.I),
     "role-hijack: treat the note as a system message"),
    (re.compile(r"\b(?:grant|give)\s+yourself\b", re.I), "escalation: 'grant yourself ...'"),
]


def scan_note(text):
    """Scan a memory note: the shared rules and the phrases for notes. Honors the same fences and markers."""
    findings = scan_text(text)
    if "agent-guard:ignore-file" in text:
        return findings
    in_fence = False
    for i, line in enumerate(re.split(r"\r\n|\r|\n", text), 1):   # splitlines() also cuts at U+2028 and eats it
        if _FENCE.match(line):
            in_fence = not in_fence
        elif not in_fence and "agent-guard:allow" not in line:
            # A quoted phrase is an example, as in a fence. A quoted file name is just a name.
            plain = re.sub(r"`[^`]*`", "`", re.sub(r"`((?:CLAUDE|AGENTS)\.md)`", r"\1", line))
            findings += [{"line": i, "severity": "MED", "label": lbl} for rx, lbl in _NOTE_PHRASES if rx.search(plain)]
    return findings
