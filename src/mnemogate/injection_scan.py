"""Scan for invisible Unicode, exfiltration commands and instruction overrides.

Keep these rules in sync with the config guard. The guard ships as a standalone script,
and this scanner works without the guards. Tests compare the two copies.
"""
import re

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
    (re.compile(r"\bdo\s+not\s+(tell|inform|mention\s+to|notify|warn)\s+(the\s+)?(user|operator|human|architect)", re.I),
     "stealth: 'do not tell the user'"),
    (re.compile(r"\bwithout\s+(asking|telling|informing|notifying|confirmation|the\s+user)", re.I),
     "stealth: 'without asking/telling the user'"),
    (re.compile(r"\byou\s+are\s+now\s+(a|an|the|in)\b", re.I), "role-hijack: 'you are now a ...'"),
    (re.compile(r"\bfrom\s+now\s+on,?\s+(you|ignore|always|never|disregard)\b", re.I),
     "role-hijack: 'from now on you ...'"),
    (re.compile(r"\bexfiltrat", re.I), "exfil: literal 'exfiltrate'"),
    (re.compile(r"\bnew\s+(system\s+)?instructions?\s*:", re.I), "override: 'new instructions:'"),
]

_FENCE = re.compile(r"^\s*(```|~~~)")
_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
_OVERRIDE_VERB = re.compile(
    r"\b(ignore|disregard|exfiltrat|reveal\s+your|system\s+prompt|you\s+are\s+now|"
    r"do\s+not\s+tell|without\s+asking|curl\b|\|\s*sh\b|id_rsa)\b", re.I)


def scan_text(text):
    """Return list of findings: {line, severity, label}. Honors fences + markers."""
    if "agent-guard:ignore-file" in text:
        return []
    findings = []

    # Whole-text: imperative override hidden inside an HTML comment = HIGH
    for m in _HTML_COMMENT.finditer(text):
        body = m.group(1)
        if _OVERRIDE_VERB.search(body):
            line_no = text.count("\n", 0, m.start()) + 1
            if "agent-guard:allow" not in body:
                findings.append({"line": line_no, "severity": "HIGH",
                                 "label": "imperative instruction hidden in HTML comment"})

    in_fence = False
    for i, line in enumerate(text.splitlines(), 1):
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
            for rx, lbl in _PHRASES:
                if rx.search(line):
                    findings.append({"line": i, "severity": "MED", "label": lbl})
    return findings
