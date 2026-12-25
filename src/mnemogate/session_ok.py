"""Record owner approvals from session replies.

The input hook alone writes approvals.jsonl. Model replies, tool output and file
contents do not enter through it. Harness notifications share the channel, so
strip system blocks before parsing.

An agent with shell access can write to the approvals store. The pre-tool guard
fails closed on commands or writes that reference it. The ledger uses the
owner-session authority so reviewers can identify the channel.

A session request has a name, a short code and an expiry. An approval must be a
reply on its own. It can name multiple requests. An unnamed approval requires
exactly one open request. Negated approval counts as refusal, even in prose, and
can withdraw unused consent. Language settings select consent words only.
Approvals cannot predate the request. Requests can bind replies to the content
being admitted or sealed, or to the reason for a duplicate decision. When an
unfinished request for the same name covered other content, only the code of the
new request approves it. A refusal by name always counts.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import time
import unicodedata
from pathlib import Path

from . import settings
from .lexicon_ru import APPROVAL

def _portable_approvals_disabled() -> bool:
    # A seed has no enrolled owner session channel. Bind this decision to the
    # installed module, before consulting user settings or any approval store.
    # The parent folder decides too: a checkout in a folder named app is not a seed.
    folder, app = Path(__file__).absolute().parents[1:3]
    if (app.name, folder.name) != ("app", "secops"):
        return False
    manifest = app / "manifest.json"
    if not (manifest.exists() or (app.parent / "profile").exists()
            or (app / "core/harness/mobius").is_dir() or (app.parent / "bin").is_dir()):
        return False
    try:
        from .lab_zones import uses_lab_session_channel
        return not uses_lab_session_channel(app)
    except ImportError:
        # A detached or incomplete installed package cannot enroll itself.
        return True


_PORTABLE_DISABLED = _portable_approvals_disabled()
_SETTINGS = (settings.Settings(error="Owner session approvals are not enrolled in this portable profile.")
             if _PORTABLE_DISABLED else settings.load())
STORE = _SETTINGS.store  # None means settings failed to load or omitted the store.
REQUESTS = "requests.jsonl"
APPROVALS = "approvals.jsonl"
# Consume approval at admission so later edits cannot reuse it.
USED = "used.jsonl"
# Allow a working day for a reply to an open request.
TTL = 12 * 60 * 60
_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
# Keep packs closed so ordinary chat does not become an approval.
# Explicit refusals may stand alone. Soft refusals require a name or code.
PACKS = {
    "ru": APPROVAL["pack"].copy(),
    "en": {"yes": ("approve", "approved"), "no": ("reject",), "no_named": ()},
}
# Accept approval only in a dedicated reply. Conditions in free text can
# change its meaning. Refusal can still appear in prose.
_NEG = (*APPROVAL["negative"], "not", "never", "cannot", "refuse",
        *(verb + end for end in ("n't", "nt") for verb in (
            "do", "does", "did", "is", "are", "was", "were", "ai", "wo", "would", "ca", "could", "sha", "should",
            "has", "have", "had", "must", "might", "need")))
# Normalize apostrophes in contractions only. A backtick can also mark code.
_APOSTROPHE = re.compile(r"(?<=n)[`‘’ʼ´′](?=t\b)", re.I)
_YES_NAMED = PACKS["en"]["yes"]  # Common in code discussion, so require a name or code.
_WITHDRAW = APPROVAL["withdraw"]  # Withdrawal requires a name.
_FILL = (*APPROVAL["filler"], "stop", "do")  # Filler can accompany a bare refusal.
_KINDS = {
    **dict.fromkeys((*APPROVAL["lead"], "yes", "i"), "lead"),
    **dict.fromkeys((*APPROVAL["join"], "and"), "join"),
    **dict.fromkeys((*APPROVAL["noun"], "record", "records"), "noun"),
    **dict.fromkeys((*APPROVAL["all"], "all", "both"), "all"),
    **dict.fromkeys(APPROVAL["pack"]["no_named"], "soft"),
    APPROVAL["but"]: "but",
}
_NAMED = ("name", "alien")
_LISTED = (*_NAMED, "join", "noun", "num")
_INTO = APPROVAL["into"]
_GLUED = tuple(neg + word for neg in APPROVAL["glued_prefixes"] for word in PACKS["ru"]["yes"])
# A code or name that matches no request prevents bare approval. A refusal
# for that name must not apply to an open request.
_CODE = re.compile(r"(?=.*[2-9])[A-HJ-NP-Z2-9]{4}")
_NAME = re.compile(r"[A-Za-z][\w.:+-]*")
_TOKEN = re.compile(r"[^\s,;!?—–•«»\"“”„()\[\]{}`/|<>*]+|[^\s]|\s")
_END = frozenset(",.;!?\n")
_STOP = frozenset(".;!?")
_PHRASE = _STOP | {"\n"}
_QUOTE = frozenset("«\"“„`")
_PLAIN = frozenset(",.;:!«»\"“”„()`*—–-+•")  # Other marks make a reply more than a plain answer.
_ANSWER = re.compile(
    rf"{APPROVAL['answer_stems']}|approv|reject|refus|withdraw|revok|declin|{APPROVAL['prohibit']}"
    rf"|\bden(?:y|ied)\b|{APPROVAL['soft_answer']}|\bno\b", re.I)


def _all_packs(kind: str) -> tuple:
    return tuple(w for pack in PACKS.values() for w in pack[kind])


def vocabulary(languages=None) -> tuple[tuple, tuple, tuple]:
    """Return consent, refusal and named-refusal words. Filter only consent so negated consent
    stays a refusal. None uses settings. Empty or unknown language selections raise ValueError.
    """
    chosen = _SETTINGS.languages if languages is None else tuple(languages)
    if not chosen or any(lang not in PACKS for lang in chosen):
        raise ValueError(f"languages: choose from {sorted(PACKS)}. Got {list(chosen)}.")
    return tuple(w for lang in chosen for w in PACKS[lang]["yes"]), _all_packs("no"), _all_packs("no_named")


def approval_word(languages=None) -> str:
    """Use the first consent word from the first selected pack in owner hints."""
    return vocabulary(languages)[0][0]


def refusal_word(languages=None) -> str:
    """Refusal phrase for owner hints, in the language of approval_word."""
    word = approval_word(languages)
    return next(pack["no"][0] for pack in PACKS.values() if word in pack["yes"])


def bare_approval_counts(languages=None) -> bool:
    """Tell whether approval_word alone, without a name or code, approves the only open request."""
    return approval_word(languages) not in _YES_NAMED


def reply_key(row: dict) -> str:
    """Return the name that approves this request, or its code when the name does not count."""
    return row["code"] if row.get("code_only") else row["name"]


def code_hint(rows: list) -> str:
    """Tell which requests only their code approves. Empty when there are none."""
    return "".join(f" An earlier request for {r['name']} covered another text or reason. Show the owner the current one. "
                   f"Only the code approves it: “{approval_word()} {r['code']}”." for r in rows if r.get("code_only"))


def _session() -> str:
    """Read the requesting session ID from the environment set by the harness."""
    return os.environ.get("CLAUDE_CODE_SESSION_ID", "")


def _store(store) -> Path:
    if _PORTABLE_DISABLED:
        raise settings.SettingsError(_SETTINGS.error)
    if store:
        return Path(store)
    if STORE is None:  # Fail closed so the hook and reader cannot pick different stores.
        raise settings.SettingsError(_SETTINGS.error or "The approval store (store) is missing. Set it in settings and retry.")
    return STORE


def _read(path: Path) -> list:
    rows = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    continue
    except OSError:
        pass
    return rows


def _append(path: Path, row: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def open_request(name: str, *, store=None, now=None, session_id=None, bind=None) -> dict:
    """Open or reuse a live unanswered request. Return its name, code, timestamp and session ID.

    A reply, including a refusal, requires the next admission attempt to open a new request.
    The optional bind holds the hash of the note for admit and seal, or of the reason for other decisions.
    A different bind requires a new request, so a reply cannot approve later edits.
    The owner answers by name or code. If an unfinished request covered other content, only the code
    approves the new one (code_only). The bind stays internal.
    """
    now = time.time() if now is None else now
    sid = _session() if session_id is None else session_id
    bind = bind or None
    answered = {(a.get("name"), a.get("code")) for a in _read(_store(store) / APPROVALS)}
    live = [r for r in _read(_store(store) / REQUESTS)
            if r.get("name") == name and now - r.get("ts", 0) < TTL and r.get("session_id", "") == sid]
    # A reply reaches only the latest request for a name, so an earlier one cannot be shown again.
    if live and live[-1].get("bind") == bind and (name, live[-1].get("code")) not in answered:
        return live[-1]
    row = {"name": name, "code": "".join(secrets.choice(_ALPHABET) for _ in range(4)), "ts": now,
           "session_id": sid}
    if bind:
        row["bind"] = bind
    used = {(u.get("name"), u.get("code")) for u in _read(_store(store) / USED)}
    if any(r.get("bind") != bind and (name, r.get("code")) not in used for r in live):
        row["code_only"] = True
    _append(_store(store) / REQUESTS, row)
    return row


def pending(*, store=None, now=None, session_id=None) -> list:
    """Return the latest live unanswered request per name.
    A session ID limits the result to requests from that session.
    """
    now = time.time() if now is None else now
    answered = {(a.get("name"), a.get("code")) for a in _read(_store(store) / APPROVALS)}
    last = {}
    for r in _read(_store(store) / REQUESTS):
        if session_id is not None and r.get("session_id", "") != session_id:
            continue
        if now - r.get("ts", 0) < TTL:
            last[r.get("name")] = r
    return [r for r in last.values() if (r.get("name"), r.get("code")) not in answered]


# The harness uses the same input hook for system turns and human replies.
# Remove system blocks before parsing so background reports cannot decide owner requests.
_SYSTEM_BLOCKS = re.compile(
    r"<(task-notification|system-reminder)\b[^>]*>.*?</\1>"
    r"|<(task-notification|system-reminder)\b[^>]*>.*\Z",  # An unclosed block runs to the end.
    re.S | re.I)
_SYSTEM_LINE = re.compile(r"^.*\[SYSTEM NOTIFICATION[^\]]*\].*$(?:\n.*)*", re.M | re.I)


def human_text(prompt: str) -> str:
    """Strip system blocks and text from the system notification marker to the end.
    The harness puts that marker at the start of a system turn.
    """
    t = _SYSTEM_BLOCKS.sub(" ", prompt or "")
    t = _SYSTEM_LINE.sub(" ", t)
    return t.strip()


def _visible(text: str) -> str:
    """Remove invisible format characters that could hide a reply word."""
    return "".join(c for c in text or "" if unicodedata.category(c) != "Cf")


class _Reply:
    """Tokenize the reply. marks[i] precedes word i. The last mark follows all words.
    Treat negation followed by consent as one refusal.
    """

    def __init__(self, text: str, rows: list, consent: tuple):
        keys = {key.casefold() for r in rows for key in (r["name"], r["code"])}
        any_yes, refuse = _all_packs("yes"), _all_packs("no") + _WITHDRAW
        self.words, self.kinds, self.marks = [], [], [""]
        for token in _TOKEN.findall(_APOSTROPHE.sub("'", _visible(text))):
            found = [i for i, c in enumerate(token) if c.isalnum() or c == "_"]
            if not found:
                self.marks[-1] += token
                continue
            raw = token[found[0]:found[-1] + 1]
            raw = raw[:-3] if raw.casefold().endswith(".md") else raw
            word = raw.casefold()
            self.marks[-1] += token[:found[0]]
            if word in keys:
                kind = "name"
            elif _CODE.fullmatch(raw) or ("_" in raw and _NAME.fullmatch(raw)):
                kind = "alien"
            elif word in any_yes and self.kinds and self.words[-1] in _NEG and not _END & set(self.marks[-1]):
                self.kinds[-1] = "no"  # The consent word belongs to the refusal.
                self.words[-1] += " " + word
                self.marks[-1] = token[found[-1] + 1:]
                continue
            elif self.words and (self.words[-1], word) == _INTO:
                self.kinds[-1] = kind = "noun"
            elif word in refuse or word in _GLUED:
                kind = "no"
            else:
                kind = ("yes" if word in consent else "num" if word.isdigit() else _KINDS.get(word, "other"))
            self.words.append(word)
            self.kinds.append(kind)
            tail = token[found[-1] + 1:]
            if kind == "num" and tail.startswith("."):  # Treat the dot as part of a list marker.
                tail = ")" + tail[1:]
            self.marks.append(tail)

    def names(self, i: int, step: int, near=False) -> list:
        """Find names from word i, exclusive, to the next answer or phrase boundary.
        A line break can continue a list. With near=True, also stop at a comma.
        """
        out, plain = [], True
        while True:
            gap = set(self.marks[i + 1 if step > 0 else i])
            i += step
            if not 0 <= i < len(self.words) or self.kinds[i] in ("yes", "no"):
                return out
            if gap & _STOP and (out or not plain) or ("\n" in gap and not plain) or (near and "," in gap):
                return out
            if self.kinds[i] in _NAMED:
                out.append(self.words[i])
            plain = plain and self.kinds[i] not in ("other", "lead", "soft")

    def phrases(self) -> list:
        """Return the phrase bounds for each word. Cut at end marks and line breaks."""
        cuts = [i for i, mark in enumerate(self.marks) if 0 < i < len(self.words) and _PHRASE & set(mark)]
        return [span for span in zip([0, *cuts], [*cuts, len(self.words)]) for _ in range(*span)]

    def groups(self) -> list:
        """Pair answer positions with names. Names must consistently precede or follow answers.
        Use None for the names when the order is unclear.
        """
        spots = [i for i, k in enumerate(self.kinds) if k in ("yes", "no")]
        after, before = [self.names(i, 1) for i in spots], [self.names(i, -1) for i in spots]
        if spots and all(after) and not before[0]:
            return list(zip(spots, after))
        if spots and all(before) and not after[-1]:
            return list(zip(spots, before))
        return [(i, None) for i in spots]

    def pure(self) -> bool:
        """Check that the reply contains just answers, names and allowed list words or marks."""
        marks, kinds = "".join(self.marks), self.kinds + ["end"]
        if set("".join(marks.split())) - _PLAIN or ".." in marks or "```" in marks:
            return False
        return not any(k in ("other", "alien", "soft", "but", "all")
                       or (k == "lead" and kinds[i + 1] not in ("lead", "yes", "no", "name"))
                       or (k == "num" and (")" not in self.marks[i + 1] or kinds[i + 1] not in ("lead", "yes", "no", "name")))
                       or (k == "join" and (i == 0 or kinds[i + 1] == "end"))
                       # A dash between names on one line can signal an exclusion.
                       or (k == kinds[i + 1] == "name" and set("—–-") & set(self.marks[i + 1]) and "\n" not in self.marks[i + 1])
                       for i, k in enumerate(self.kinds))


def _approvals(reply: _Reply) -> tuple[set, bool]:
    """Return approved names and codes, and whether the reply is a bare approval."""
    if not reply.pure():
        return set(), False
    said = reply.kinds.count("name")
    if not said:
        bare = [w for w, k in zip(reply.words, reply.kinds) if k in ("yes", "no", "num")]
        return set(), len(bare) == 1 and "yes" in reply.kinds and bare[0] not in _YES_NAMED
    groups = reply.groups()
    if any(names is None for _, names in groups) or sum(len(names) for _, names in groups) != said:
        return set(), False
    return {n for i, names in groups if reply.kinds[i] == "yes" for n in names}, False


def _refusals(reply: _Reply) -> tuple[set, bool, bool]:
    """Return refused names and codes, whether the refusal is bare, and whether it covers all.
    Recognize refusal in prose, outside questions and quotations.
    """
    refused, bare, whole, pure = set(), False, False, reply.pure()
    size, spans, unnamed = len(reply.words), reply.phrases(), not {"name", "alien"} & set(reply.kinds)
    around = {}
    for i, names in reply.groups():
        if reply.kinds[i] != "no":
            continue
        left, right = spans[i]
        if "?" in reply.marks[right] or ">" in reply.marks[left] or (not pure and _QUOTE & set(reply.marks[i])):
            continue
        if names is None:  # If order is unclear, try both sides up to a comma, then the nearest name.
            names = (reply.names(i, 1, near=True) + reply.names(i, -1, near=True)
                     or reply.names(i, 1)[:1] or reply.names(i, -1)[:1])
        refused |= set(names)
        if unnamed and reply.words[i] not in _WITHDRAW:
            if left not in around:
                around[left] = {reply.kinds[j] for j in range(left, right) if reply.words[j] not in _FILL}
            if not around[left] - {"no", "lead", "soft", "join", "noun", "all"}:
                bare, whole = True, whole or "all" in around[left]
    listed = next((i for i, k in enumerate(reply.kinds) if k not in _LISTED), size)  # Initial list of names.
    for i, kind in enumerate(reply.kinds):  # A soft refusal needs a name and no other prose.
        if kind != "soft":
            continue
        left, right = i, i + 1
        while left > 0 and reply.kinds[left - 1] in _LISTED and (i <= listed or not (
                set(".;!" if left == i else ",.;!") & set(reply.marks[left])
                or (reply.kinds[left] in _NAMED and "\n" in reply.marks[left]))):
            left -= 1
        before = [reply.words[j] for j in range(left, i) if reply.kinds[j] in _NAMED]
        while not before and right < size and reply.kinds[right] in _LISTED:
            right += 1
        opens = left == 0 or reply.marks[left].strip() or "\n" in reply.marks[left] or (
            reply.kinds[left - 1] in ("yes", "no", "but"))
        if opens and (right == size or reply.marks[right].strip() or "\n" in reply.marks[right]):
            refused |= set(before or [reply.words[j] for j in range(i + 1, right) if reply.kinds[j] in _NAMED])
    return refused, bare, whole


def decide(prompt: str, open_rows: list, languages=None) -> list:
    """Return (request row, verdict) pairs for an owner reply without writing to the store."""
    reply = _Reply(human_text(prompt), open_rows, vocabulary(languages)[0])
    named, bare_yes = _approvals(reply)
    refused, bare_no, everything = _refusals(reply)
    if bare_no and (everything or len({r["name"] for r in open_rows}) == 1):
        return [(r, "no") for r in open_rows]
    if bare_yes and len(open_rows) == 1 and not open_rows[0].get("code_only"):
        return [(open_rows[0], "yes")]
    out = []
    for r in open_rows:
        keys = {r["name"].casefold(), r["code"].casefold()}
        if keys & refused:
            out.append((r, "no"))
        elif named & ({r["code"].casefold()} if r.get("code_only") else keys):
            out.append((r, "yes"))
    return out


def mentions_answer(prompt: str) -> bool:
    """Detect answer-like words so the hook can report a reply it did not record."""
    return bool(_ANSWER.search(_visible(human_text(prompt))))


def says_approval(prompt: str, languages=None) -> bool:
    """Detect a phrase starting with unnegated consent.
    Common English code-discussion words count only in a reply that holds a name or code and no other text.
    """
    reply = _Reply(human_text(prompt), [], vocabulary(languages)[0])
    if {"yes", "alien"} <= set(reply.kinds) <= {"yes", "alien", "lead", "noun", "num", "join"}:
        return True
    return any(k == "yes" and reply.words[i] not in _YES_NAMED
               and (i == 0 or reply.marks[i].strip() or "\n" in reply.marks[i] or reply.kinds[i - 1] in ("lead", "num"))
               and not any(n in _NEG for n in reply.words[max(0, i - 3):i])
               for i, k in enumerate(reply.kinds))


def approved_unused(*, store=None, now=None, session_id="") -> list:
    """Return approved requests in this session that the owner can still withdraw."""
    now = time.time() if now is None else now
    used = {(u.get("name"), u.get("code")) for u in _read(_store(store) / USED)}
    latest = {(a.get("name"), a.get("code")): a.get("verdict") for a in _read(_store(store) / APPROVALS)}
    last = {}
    for r in _read(_store(store) / REQUESTS):
        key = (r.get("name"), r.get("code"))
        if (r.get("session_id", "") == session_id and now - r.get("ts", 0) < TTL and key not in used
                and latest.get(key) == "yes"):
            last[key] = r
    return list(last.values())


def answered(*, store=None, session_id="") -> set:
    """Return names and codes of requests that the owner already answered in this session."""
    return {a[key] for a in _read(_store(store) / APPROVALS)
            if a.get("session_id", "") == session_id for key in ("name", "code") if a.get(key)}


def record_prompt(prompt: str, *, session_id: str = "", store=None, now=None, languages=None) -> list:
    """Record answers and return (name, verdict) pairs. Only the input hook calls this."""
    now = time.time() if now is None else now
    out = []
    open_rows = pending(store=store, now=now, session_id=session_id)
    # A refusal can withdraw unused consent.
    everything = open_rows + approved_unused(store=store, now=now, session_id=session_id)
    answers = [(row, v) for row, v in decide(prompt, open_rows, languages) if v == "yes"]
    answers += [(row, v) for row, v in decide(prompt, everything, languages) if v == "no"]
    for row, verdict in answers:
        _append(_store(store) / APPROVALS, {
            "name": row["name"], "code": row["code"], "verdict": verdict, "ts": now,
            "session_id": session_id,
            "prompt_sha256": hashlib.sha256((prompt or "").encode("utf-8")).hexdigest()})
        if (row["name"], verdict) not in out:
            out.append((row["name"], verdict))
    return out


def consume(name: str, code: str, *, store=None, now=None) -> None:
    """Consume an approval after admission so the same code cannot admit another entry."""
    _append(_store(store) / USED, {"name": name, "code": code, "ts": time.time() if now is None else now})


def check(name: str, *, store=None, now=None, session_id=None, bind=None) -> dict:
    """Read the answer for the latest live request with this name, session and bind.
    Without a bind, check only unbound requests. Return ok, code and prompt_sha256.
    ok=None means the request is open, missing or already consumed.
    """
    now = time.time() if now is None else now
    sid = _session() if session_id is None else session_id
    bind = bind or None
    reqs = [r for r in _read(_store(store) / REQUESTS)
            if r.get("name") == name and now - r.get("ts", 0) < TTL and r.get("session_id", "") == sid
            and r.get("bind") == bind]
    if not reqs:
        return {"ok": None, "code": None, "prompt_sha256": None}
    req = reqs[-1]
    used = {(u.get("name"), u.get("code")) for u in _read(_store(store) / USED)}
    if (name, req["code"]) in used:
        return {"ok": None, "code": None, "prompt_sha256": None}
    for a in reversed(_read(_store(store) / APPROVALS)):
        if (a.get("name") == name and a.get("code") == req["code"]
                and a.get("ts", 0) >= req["ts"] and now - a.get("ts", 0) < TTL):
            return {"ok": a.get("verdict") == "yes", "code": req["code"],
                    "prompt_sha256": a.get("prompt_sha256")}
    return {"ok": None, "code": req["code"], "prompt_sha256": None}
