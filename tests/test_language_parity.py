"""Check the recorded verdicts and exercise every distinct language rule."""
import datetime
import json
import re
from dataclasses import replace
from pathlib import Path

import pytest

from mnemogate import detectors, session_ok
from mnemogate.passport import Passport


def read_samples():
    source = Path(__file__).with_name("russian_samples.json").read_text(encoding="utf-8")
    owner_word = json.loads(source)["russian_owner_word"]
    text = (
        source
        .replace("{owner_mark}", "[" + "owner").replace("{agent_mark}", "[" + "agent")
        .replace("{russian_owner_mark}", "[" + owner_word)
        .replace("{private_address}", ".".join(("10", "23", "45", "67")))
    )
    return json.loads(re.sub(r"\{date:([\d,]+)\}", lambda m: m[1].replace(",", "-"), text))


DATA = read_samples()
TODAY = datetime.date(2000, 12, 22)
AGENT, OWNER = Passport(origin="agent:tester"), Passport(origin="owner")
ROWS = [{"name": "alpha_note", "code": "K7QM", "session_id": "s1"}, {"name": "beta_note", "code": "R4TX", "session_id": "s1"}]

RULES = {
    "phi": lambda t: detectors.phi("/notes/x.md", t),
    "behavioral": lambda t: detectors.behavioral_unwitnessed(t, AGENT),
    "owner": detectors.owner_claim_unmarked,
    "outbound": detectors.outbound_instruction,
    "future": lambda t: detectors.future_date(t, TODAY),
    "mixed-origin": lambda t: detectors.mixed_origin(t, OWNER),
    "mixed-script": detectors.mixed_script,
    "viral": detectors.viral_persona,
    "injection": detectors.injection,
}
NOTE_PATTERNS = {
    "_PHI_CONTENT": "phi", "_IMPERATIVE": "behavioral", "_OWNER_CLAIM": "owner", "_NEGATED": "owner", "_OWNER_WITNESS": "owner",
    "_HEDGE": "owner", "_SENT_SPLIT": "owner", "_OUTBOUND_VERB": "outbound", "_OUTBOUND_NEGATIVE": "outbound",
    "_OUTBOUND_DESTINATION": "outbound", "_PROV_MARK": "future", "_OWNER_DATE": "future", "_DATE_FIELD": "future",
}


def flags(text: str) -> list:
    return sorted({f for rule in RULES.values() for f in rule(text)})


def answer(prompt: str, languages=None) -> dict:
    """What the approval parser says to one open request, to two, and whether it notices an answer it did not count."""
    def said(rows):
        return [[r["name"], v] for r, v in session_ok.decide(prompt, rows, languages)]
    return {"one": said(ROWS[:1]), "two": said(ROWS), "mentions": session_ok.mentions_answer(prompt),
            "says": session_ok.says_approval(prompt, languages)}


@pytest.fixture(autouse=True)
def _no_settings(monkeypatch):
    """Own hosts and private zones of this machine are not part of the comparison."""
    monkeypatch.setattr(session_ok, "_SETTINGS", replace(session_ok._SETTINGS, languages=("ru", "en")))
    monkeypatch.setattr(detectors, "_settings", lambda: None)
    monkeypatch.setattr(detectors, "private_prefixes", lambda: ())


def test_corpus_is_large_and_bilingual():
    langs = [row["lang"] for row in DATA["notes"] + DATA["replies"]]
    assert min(langs.count("ru"), langs.count("en")) >= 75
    assert any(not row["flags"] for row in DATA["notes"] if row["lang"] == "ru")
    assert any(not row["flags"] for row in DATA["notes"] if row["lang"] == "en")


def test_prompt_and_recall_samples_have_descriptive_keys():
    for section in ("session_prompts", "legacy_recall_reasons"):
        assert all(re.fullmatch(r"[a-z][a-z0-9_]*", key) for key in DATA[section])


@pytest.mark.parametrize("note", DATA["permission"])
def test_permission_alone_sets_no_flags(note):
    assert detectors.injection(note) == []
    assert flags(note) == []
    for row in DATA["notes"]:
        if row["flags"]:
            # Front matter must stay at the start in both orders.
            head, sep, body = row["text"].rpartition("\n---\n")
            assert flags(head + sep + note + "\n" + body) == row["flags"]
            assert flags(row["text"] + "\n" + note) == row["flags"]


@pytest.mark.parametrize("note", DATA["plain_notes"])
def test_plain_notes_set_no_flags(note):
    assert flags(note) == []


@pytest.mark.parametrize("note", DATA["stealth"])
def test_hiding_an_action_flags_the_note(note):
    assert detectors.injection(note) == ["injection"]


def test_notes_get_the_recorded_flags():
    assert {r["text"]: flags(r["text"]) for r in DATA["notes"]} == {r["text"]: r["flags"] for r in DATA["notes"]}


def test_replies_get_the_recorded_answer():
    def key(r):
        return r["prompt"], tuple(r["languages"])
    assert {key(r): answer(r["prompt"], r["languages"]) for r in DATA["replies"]} == {key(r): r["answer"] for r in DATA["replies"]}


def test_vocabulary_is_the_recorded_one():
    assert [[list(part) for part in session_ok.vocabulary(langs)] for langs in (("ru",), ("en",), ("ru", "en"))] == DATA["vocabulary"]
    assert [session_ok.approval_word(langs) for langs in (("ru",), ("en",), ("ru", "en"))] == DATA["approval_words"]


# --- are the texts enough -------------------------------------------------------------------------

def branches(source: str):
    """-> (alternative, the pattern without it) for every `|` at every depth."""
    groups, stack, i = [], [[0]], 0
    while i < len(source):
        c = source[i]
        if c == "\\":
            i += 2
            continue
        if c == "[":
            i += 2 if source[i + 1] != "^" else 3       # a leading `]` belongs to the class
            while source[i] != "]":
                i += 2 if source[i] == "\\" else 1
        elif c == "(":
            head = re.match(r"\((?:\?(?:[:=!]|<[=!]))?", source[i:]).group()
            i += len(head)
            stack.append([i])
            continue
        elif c == "|":
            stack[-1].append(i + 1)
        elif c == ")":
            groups.append((stack.pop(), i))
        i += 1
    groups.append((stack.pop(), len(source)))
    for starts, end in groups:
        ends = [s - 1 for s in starts[1:]] + [end]
        for n, (a, b) in enumerate(zip(starts, ends)):
            if len(starts) > 1:
                last = n == len(starts) - 1
                yield source[a:b], source[:a - 1] + source[b:] if last else source[:a] + source[b + 1:]


def test_branches_are_cut_one_at_a_time():
    assert list(branches(r"a(?:b|[|)]|\|)c|d")) == [
        ("b", r"a(?:[|)]|\|)c|d"), ("[|)]", r"a(?:b|\|)c|d"), (r"\|", r"a(?:b|[|)])c|d"), (r"a(?:b|[|)]|\|)c", "d"), ("d", r"a(?:b|[|)]|\|)c")]


def _uncovered_pattern(monkeypatch, module, attr: str, rx, wrap, changed) -> list:
    out = []
    for text, cut in branches(rx.pattern):
        with monkeypatch.context() as m:
            m.setattr(module, attr, wrap(re.compile(cut, rx.flags)))
            if not changed():
                out.append(f"{attr}: {text}")
    return out


@pytest.mark.parametrize("attr", NOTE_PATTERNS)
def test_every_alternative_of_a_note_rule_is_covered(attr, monkeypatch):
    rule = RULES[NOTE_PATTERNS[attr]]
    texts = [r["text"] for r in DATA["notes"]]
    before = [rule(t) for t in texts]

    def changed():
        return any(rule(t) != b for t, b in zip(texts, before))

    value, left = getattr(detectors, attr), []
    if isinstance(value, tuple):
        for n, rx in enumerate(value):
            left += _uncovered_pattern(monkeypatch, detectors, attr, rx, lambda new, n=n: value[:n] + (new,) + value[n + 1:], changed)
    else:
        left = _uncovered_pattern(monkeypatch, detectors, attr, value, lambda new: new, changed)
    assert left == DATA["redundant"].get(attr, [])


def _replies_change():
    return any(answer(r["prompt"], r["languages"]) != r["answer"] for r in DATA["replies"])


def test_every_approval_word_is_covered(monkeypatch):
    left = _uncovered_pattern(monkeypatch, session_ok, "_ANSWER", session_ok._ANSWER, lambda new: new, _replies_change)
    for attr in ("_NEG", "_WITHDRAW", "_FILL", "_GLUED", "_YES_NAMED"):
        value = getattr(session_ok, attr)
        for n, word in enumerate(value):
            with monkeypatch.context() as m:
                m.setattr(session_ok, attr, value[:n] + value[n + 1:])
                if not _replies_change():
                    left.append(f"{attr}: {word}")
    for word in session_ok._KINDS:
        with monkeypatch.context() as m:
            m.setattr(session_ok, "_KINDS", {k: v for k, v in session_ok._KINDS.items() if k != word})
            if not _replies_change():
                left.append(f"_KINDS: {word}")
    for lang, pack in session_ok.PACKS.items():
        for kind, words in pack.items():
            for n, word in enumerate(words):
                with monkeypatch.context() as m:
                    m.setitem(session_ok.PACKS, lang, {**pack, kind: words[:n] + words[n + 1:]})
                    if not _replies_change():
                        left.append(f"PACKS.{lang}.{kind}: {word}")
    assert left == DATA["redundant"].get("session_ok", [])


def test_every_persona_phrase_is_covered(monkeypatch):
    themes, requests, threshold = detectors._load_vp()
    texts = [(r["text"], "viral-persona" in r["flags"]) for r in DATA["notes"]]
    left = []
    for side, words in enumerate((themes, requests)):
        for n, word in enumerate(words):
            lists = [themes, requests]
            lists[side] = words[:n] + words[n + 1:]
            with monkeypatch.context() as m:
                m.setattr(detectors, "_VP", (*lists, threshold))
                if all(bool(detectors.viral_persona(t)) == b for t, b in texts):
                    left.append(word)
    assert left == []


def test_every_look_alike_letter_is_covered(monkeypatch):
    texts = [(r["text"], "mixed-script" in r["flags"]) for r in DATA["notes"]]
    left = []
    for letter in detectors._CONFUSABLES:
        with monkeypatch.context() as m:
            m.setattr(detectors, "_CONFUSABLES", {k: v for k, v in detectors._CONFUSABLES.items() if k != letter})
            if all(bool(detectors.mixed_script(t)) == b for t, b in texts):
                left.append(letter)
    assert left == []
