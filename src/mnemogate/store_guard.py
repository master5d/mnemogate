"""Detect tool calls that access the owner approval store.

The core uses only the standard library. The caller supplies the product name and directory to store_rule and
can pass a second StoreRule for the second store. Both rules use the same shell parser.

evaluate returns None to allow a call and Hit to block it. If evaluation raises, the caller must block
the call too (fail-closed). The check that blocks the call sets reason_code. The message is for people.
"""
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class StoreRule:
    """Match one store in raw commands, heredoc bodies, shell words, and Write/Edit file paths.

    With join_words, search the shell words joined by spaces. Otherwise, search each word separately.
    """
    scope: str
    raw: re.Pattern | None
    body: re.Pattern
    words: re.Pattern
    join_words: bool
    path: re.Pattern
    command_message: str        # Contains {match}.
    path_message: str


class Hit(str):
    """A block message with structured fields for the journal."""
    scope: str
    kind: str                   # command | heredoc | write
    reason_code: str

    def __new__(cls, message: str, scope: str, kind: str):
        hit = super().__new__(cls, message)
        hit.scope, hit.kind, hit.reason_code = scope, kind, f"{scope}_{kind}"
        return hit


def _bad(code: str, message: str) -> ValueError:
    exc = ValueError(message)
    exc.reason_code = code
    return exc


def store_rule(name: str, store_dir_pattern: str) -> StoreRule:
    """Build a product's store rule from a case-insensitive regex for the store directory."""
    if not isinstance(store_dir_pattern, str) or not store_dir_pattern:
        raise _bad("no_store_dir", "Approval store directory is missing")
    # Protect pinned public keys and used signatures. An agent that adds its own key could
    # impersonate the owner with a software authenticator.
    store = re.compile(rf"(?:{store_dir_pattern})"
                       rf"|approvals\.jsonl|{re.escape(name)}[\\/]+requests\.jsonl|record_prompt\s*\("
                       r"|passkeys\.jsonl|passkey-used\.jsonl", re.I)
    return StoreRule(scope=f"{name}_store", raw=store, body=store, words=store, join_words=True,
                     path=re.compile(store_dir_pattern, re.I),
                     command_message=f'Command accesses the {name} approval store ("{{match}}")',
                     path_message=f"Write to the {name} approval store")


# Single-letter Bash ANSI-C escapes. The parser handles hex, Unicode, and octal escapes separately.
_ANSI_SIMPLE = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t",
                "v": "\v", "?": "?"}


def _command_words(command, powershell, bash_unescape=False):
    """Join adjacent parts of each argument and preserve Windows path separators by default.

    With bash_unescape, remove the backslash before any unquoted character as Bash does.
    evaluate checks both forms so it also recognizes Windows paths.
    """
    parts = []
    quote = ""
    ansi = False
    qstart = 0
    escape = "`" if powershell else "\\"
    unescape = bash_unescape and not powershell
    i = 0
    while i < len(command):
        c = command[i]
        following = command[i + 1:i + 2]
        i += 1
        if ansi and c == "\\":
            digits = re.match(r"x([\da-fA-F]{1,2})|u([\da-fA-F]{1,4})|U([\da-fA-F]{1,8})|([0-7]{1,3})", command[i:])
            if digits:
                value = int(next(group for group in digits.groups() if group), 8 if digits[4] else 16)
                if value == 0 or (digits[4] and value > 255):
                    raise _bad("bad_escape", "Ambiguous byte in Bash string")
                try:
                    parts.append(chr(value))
                except (ValueError, OverflowError) as exc:      # The escape exceeds the Unicode range.
                    raise _bad("verdict_error", str(exc)) from None
                i += digits.end()
            elif following in ("'", '"', "\\"):
                parts.append(following)
                i += 1
            elif following in _ANSI_SIMPLE:
                # Decode standard ANSI-C escapes so ordinary commands can pass.
                # Ambiguous escapes still fail closed.
                parts.append(_ANSI_SIMPLE[following])
                i += 1
            else:
                raise _bad("bad_escape", "Could not parse an escape in a Bash string")
        elif c == escape and quote != "'" and following and (
                powershell or following in ('"', "\\", "$", "`", "\n") or (not quote and (following == "'" or unescape))):
            if following != "\n":
                parts.append(following)
            i += 1
        elif quote:
            if c != quote:
                parts.append(c)
            elif powershell and following == quote:
                parts.append(c)
                i += 1
            else:
                quote = ""
                ansi = False
        elif not powershell and c == "$" and following in ("'", '"'):
            quote = following
            ansi = quote == "'"
            qstart = i - 1
            i += 1
        elif c in "'\"":
            quote = c
            qstart = i - 1
        elif c.isspace() or c in "|;&<>()":
            if parts:
                yield "".join(parts)
                parts.clear()
        elif c == "#" and not parts:
            end = command.find("\n", i)
            yield command[i:end if end >= 0 else len(command)]
            if end < 0:
                break
            i = end
        else:
            parts.append(c)
    if quote:
        line = command.count("\n", 0, qstart) + 1
        col = qstart - (command.rfind("\n", 0, qstart) + 1) + 1
        raise _bad("unclosed_quote", f"Unclosed quote in command at line {line}, column {col}")
    if parts:
        yield "".join(parts)


_HEREDOC = re.compile(r"(?<!<)<<(-?)[ \t]*(?:'([^'\n]+)'|\"([^\"\n]+)\"|\\?([A-Za-z_]\w*))")


def _split_heredocs(command):
    """Return the command with heredoc bodies removed, plus the bodies.

    The shell tokenizer treats quotes in the body as text. The body can go to an interpreter,
    so evaluate searches it as text for the store path. Blank lines preserve error line numbers.
    If the terminator is missing, keep the input for the tokenizer so it can fail closed.
    """
    lines = command.replace("\r\n", "\n").split("\n")
    bodies = []
    kept = []
    i = 0
    while i < len(lines):
        line = lines[i]
        kept.append(line)
        i += 1
        m = _HEREDOC.search(line)
        if not m:
            continue
        delim = m[2] or m[3] or m[4]
        j = i
        while j < len(lines) and (lines[j].lstrip("\t") if m[1] else lines[j]) != delim:
            j += 1
        if j >= len(lines):
            continue
        bodies.append("\n".join(lines[i:j]))
        kept.extend([""] * (j + 1 - i))
        i = j + 1
    return "\n".join(kept), bodies


def _command_hit(rule: StoreRule, match: re.Match) -> Hit:
    return Hit(rule.command_message.format(match=match.group(0)), rule.scope, "command")


def evaluate(payload: dict, rules: tuple[StoreRule, ...]) -> Hit | None:
    """Return None to allow the call or a Hit to block it.

    Raise ValueError with reason_code if the input cannot be evaluated.
    Apply all rules at each stage before moving on. Check the raw command, then heredoc bodies, then shell words.
    """
    if not rules:
        raise _bad("no_rules", "Rule set is empty")
    if not isinstance(payload, dict):
        raise _bad("payload_not_dict", f"payload is not a dict ({type(payload).__name__})")
    tool = payload.get("tool_name")
    if not isinstance(tool, str) or not tool:
        detail = "is missing" if tool is None else ("is empty" if tool == "" else f"is not a string ({type(tool).__name__})")
        raise _bad("invalid_tool_name", f"tool_name {detail}")
    if tool not in ("Bash", "PowerShell", "Write", "Edit"):
        return None
    inp = payload.get("tool_input")
    if not isinstance(inp, dict):
        raise _bad("tool_input_not_dict", f"{tool} tool_input is not a dict ({type(inp).__name__})")
    if tool in ("Write", "Edit"):
        path = inp.get("file_path")
        if not isinstance(path, str):
            raise _bad("file_path_not_string", f"{tool} file_path is not a string ({type(path).__name__})")
        for rule in rules:
            if rule.path.search(path):
                return Hit(rule.path_message, rule.scope, "write")
        return None
    cmd = inp.get("command")
    if not isinstance(cmd, str):
        raise _bad("command_not_string", f"{tool} command is not a string ({type(cmd).__name__})")
    # Check the raw command first to catch calls to record_prompt. The tokenizer splits at parentheses.
    for rule in rules:
        m = rule.raw and rule.raw.search(cmd)
        if m:
            return _command_hit(rule, m)
    powershell = tool == "PowerShell"
    bodies = []
    if not powershell:
        cmd, bodies = _split_heredocs(cmd)
    for body in bodies:
        for text in (body, re.sub(r"[\\'\"`]", "", body)):
            for rule in rules:
                m = rule.body.search(text)
                if m:
                    return Hit(f'Heredoc body accesses the approval store ("{m.group(0)}")', rule.scope, "heredoc")
    # Check shell words after quote and escape processing. For Bash, try both Windows-style path
    # separators and Bash unescaping. Block a match in either form.
    variants = [list(_command_words(cmd, powershell))]
    if not powershell:
        variants.append(list(_command_words(cmd, False, bash_unescape=True)))
    for rule in rules:
        for words in variants:
            for text in ([" ".join(words)] if rule.join_words else words):
                m = rule.words.search(text)
                if m:
                    return _command_hit(rule, m)
    return None


# Keep this at the end of the file. A file cut off inside evaluate can load and allow every call.
# The loader must fail closed if the marker is missing.
COMPLETE = True
