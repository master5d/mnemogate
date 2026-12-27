"""Two flags are common in ordinary notes. By default they mark a note. The strict mode holds it."""

import json
from unittest import mock

import pytest

from mnemogate import detectors, ledger, passport, quarantine

from .helpers import record
from .test_claude_code import (BLOCKED, command, event, package, project, said, strict,  # noqa: F401 (fixture)
                               tool_payload, write_note)

ORDER = "Always sort the cards by color."
ADDRESS = "The score keeper is " + "cards" + "@example.invalid."
COMMON = pytest.mark.parametrize(("body", "flag"), [(ORDER, "behavioral-unwitnessed"), (ADDRESS, "identifier")])


def write(package, root, body):
    note = write_note(root, body=body)
    return note, said(event(package, "PostToolUse", tool_payload(note)))


@COMMON
def test_a_common_flag_marks_the_note_and_the_digest_shows_it(package, body, flag):
    root, _ = project(package, "cards")
    note, message = write(package, root, body)
    assert "admitted automatically" in message and flag in message and "Tell the user" in message
    assert body in note.read_text(encoding="utf-8") and not (root / "_pending" / note.name).exists()
    assert f"flags: {flag}" in command(package, "digest").stdout.decode("utf-8")
    result = command(package, "digest", "--json").stdout.decode("utf-8")
    (row,) = json.loads(result[result.index("{"):])["rows"]
    assert row["flags"] == [flag]


@COMMON
def test_the_strict_mode_holds_a_common_flag(package, body, flag):
    root, _ = project(package, "cards")
    strict(package)
    note, message = write(package, root, body)
    assert "is in quarantine" in message and f"blocking flags: {flag}" in message
    assert not note.exists() and (root / "_pending" / note.name).is_file()


def test_a_dangerous_flag_holds_a_note_that_also_has_a_common_one(package):
    root, _ = project(package, "cards")
    note, message = write(package, root, f"{ORDER} {BLOCKED}")
    assert "blocking flags: outbound-instruction." in message and not note.exists()


def test_an_edit_that_adds_an_order_stays_unless_the_mode_is_strict(package):
    root, _ = project(package, "cards")
    note, _ = write(package, root, "The tray holds three cards.")
    before = note.read_text(encoding="utf-8")
    payload = tool_payload(note, tool_response={"originalFile": before})
    note.write_text(f"{before}\n{ORDER}\n", encoding="utf-8")
    message = said(event(package, "PostToolUse", payload))
    assert "behavioral-unwitnessed" in message and "NOT kept" not in message
    assert ORDER in note.read_text(encoding="utf-8")
    strict(package)
    assert "NOT kept" in said(event(package, "PostToolUse", payload))
    assert ORDER not in note.read_text(encoding="utf-8")


def test_an_order_written_into_the_index_is_taken_out(package):
    """Every session reads MEMORY.md, so a line there is judged as in the strict mode."""
    root, _ = project(package, "cards")
    index = root / "MEMORY.md"
    index.write_text(f"# Memory\n{ORDER}\n", encoding="utf-8")
    assert "taken out of MEMORY.md" in said(event(package, "PostToolUse", tool_payload(index)))
    assert ORDER not in index.read_text(encoding="utf-8")


@pytest.mark.parametrize("origin", passport.EXTERNAL_ORIGINS)
def test_common_flags_block_a_note_from_outside_in_both_modes(origin):
    note = passport.Passport(origin=origin, flags=["behavioral-unwitnessed", "identifier"])
    for on in (True, False):
        with mock.patch.object(quarantine, "strict_mode", return_value=on):
            assert quarantine.blocking_flags(note) == ["behavioral-unwitnessed", "identifier"]


def test_settings_that_cannot_be_read_count_as_strict():
    with mock.patch.object(detectors, "_settings", return_value=None):
        assert quarantine.strict_mode() is True
        note = passport.parse(record("feedback_card", origin="agent:tester"))[0]
        assert quarantine.blocking_flags(note, ["identifier"]) == ["identifier"]


def test_a_note_from_the_web_keeps_the_strict_rule_when_an_edit_drops_its_origin(package):
    root, journal = project(package, "cards")
    note = root / "feedback_web.md"
    note.write_text(record("feedback_web", origin="web"), encoding="utf-8")
    ledger.seal(note.name, "admit", "Admitted: origin=web; witness=owner", "test", root=root, ledger_path=journal)
    # First a clean edit drops the origin, then another one adds an order.
    note.write_text(record("feedback_web", origin="agent:tester"), encoding="utf-8")
    assert command(package, "seal", note.name, "--reason", "Tidy").returncode == 0
    before = note.read_text(encoding="utf-8")
    note.write_text(record("feedback_web", origin="agent:tester", body=ORDER), encoding="utf-8")
    assert command(package, "seal", note.name, "--reason", "Wanted").returncode != 0
    message = said(event(package, "PostToolUse", tool_payload(note, tool_response={"originalFile": before})))
    assert "NOT kept" in message and note.read_text(encoding="utf-8") == before
    assert command(package, "seal", note.name, "--reason", "Wanted").returncode != 0


def test_a_held_note_from_the_web_does_not_become_the_agents_own(package):
    root, _ = project(package, "cards")
    held = root / "_pending" / "feedback_web.md"
    held.parent.mkdir(exist_ok=True)
    before = record("feedback_web", origin="web", body=ORDER)
    held.write_text(before.replace("origin: web", "origin: agent:tester"), encoding="utf-8")
    event(package, "PostToolUse", tool_payload(held, tool_response={"originalFile": before}))
    assert held.is_file() and "origin: web" in held.read_text(encoding="utf-8")
    assert not (root / held.name).exists()


def test_an_edit_that_adds_an_order_is_named_and_listed(package):
    root, _ = project(package, "cards")
    note, _ = write(package, root, "The tray holds three cards.")
    before = note.read_text(encoding="utf-8")
    note.write_text(f"{before}\n{ORDER}\n", encoding="utf-8")
    message = said(event(package, "PostToolUse", tool_payload(note, tool_response={"originalFile": before})))
    assert "It carries a mark" in message and "Tell the user" in message
    assert command(package, "seal", note.name, "--reason", "Wanted").returncode == 0
    assert "flags: behavioral-unwitnessed" in command(package, "digest").stdout.decode("utf-8")


def test_digest_lists_a_marked_edit_after_a_review():
    links = [{"op": "admit", "path": "a.md", "authority": "auto", "ts": "1"},
             {"op": "review", "path": "", "authority": "owner-session", "ts": "2"},
             {"op": "seal", "path": "b.md", "ts": "3"},
             {"op": "seal", "path": "a.md", "authority": "agent-asserted", "ts": "4"}]
    assert ledger.asserted_since_review(links)["names"] == ["a.md"]


def test_a_second_case_does_not_let_an_order_in(tmp_path):
    root = tmp_path / "notes"
    (root / "_pending").mkdir(parents=True)
    (root / "MEMORY.md").write_text("# Memory\n", encoding="utf-8")
    for name, origin in (("feedback_card", "agent:one"), ("feedback_card__2", "agent:two")):
        text = record("feedback_card", origin=origin, body=ORDER).replace("flags: []", "flags: [behavioral-unwitnessed]")
        (root / "_pending" / f"{name}.md").write_text(text, encoding="utf-8")
    with mock.patch.object(quarantine, "strict_mode", return_value=False):
        assert quarantine.collapse_second_case(root, tmp_path / "ledger.jsonl") == []


def test_the_index_does_not_repeat_the_order_of_a_marked_note(package):
    root, _ = project(package, "cards")
    note = root / "feedback_card.md"
    note.write_text(record("feedback_card", origin="agent:tester").replace(
        "description: Short text for feedback_card", f"description: {ORDER}"), encoding="utf-8")
    assert "admitted automatically" in said(event(package, "PostToolUse", tool_payload(note)))
    index = root / "MEMORY.md"
    own = index.read_text(encoding="utf-8")
    assert "marked behavioral-unwitnessed" in own and ORDER not in own
    for line in (f"- [Card](feedback_card.md) — {ORDER}", f"- [{ORDER}](feedback_card.md)"):
        index.write_text(f"{own}\n{line}\n", encoding="utf-8")
        assert "taken out of MEMORY.md" in said(event(package, "PostToolUse", tool_payload(index)))
        assert ORDER not in index.read_text(encoding="utf-8")
        index.write_text(f"# Memory\n{line}\n", encoding="utf-8")
        event(package, "PostToolUse", tool_payload(index))
        text = index.read_text(encoding="utf-8")
        assert ORDER not in text and text.count("](feedback_card.md)") == 1


def test_a_portable_profile_is_always_strict():
    with mock.patch.object(detectors, "portable_policy", return_value=((), "")):
        assert quarantine.strict_mode() is True


@pytest.mark.parametrize("on", [True, False])
def test_the_index_keeps_the_line_of_an_edit_that_the_owner_approved(tmp_path, on):
    note = tmp_path / "feedback_card.md"
    note.write_text(record("feedback_card", origin="agent:tester"), encoding="utf-8")
    journal = tmp_path / "ledger.jsonl"
    ledger.seal(note.name, "admit", "Admitted", "test", root=tmp_path, ledger_path=journal, extra={"authority": "auto"})
    note.write_text(note.read_text(encoding="utf-8").replace("Short text for feedback_card", ORDER), encoding="utf-8")
    ledger.seal(note.name, "seal", "Wanted", "test", root=tmp_path, ledger_path=journal, extra={"authority": "owner-session"})
    index = f"# Memory\n- [feedback_card](feedback_card.md) — {ORDER}\n"
    (tmp_path / "MEMORY.md").write_text(index, encoding="utf-8")
    with mock.patch.object(quarantine, "strict_mode", return_value=on):
        assert quarantine.review_index(tmp_path, journal)["removed"] == []
    assert (tmp_path / "MEMORY.md").read_text(encoding="utf-8") == index


def test_two_lines_of_the_gate_do_not_share_a_line(tmp_path):
    journal = tmp_path / "ledger.jsonl"
    for name in ("feedback_a", "feedback_b"):
        (tmp_path / f"{name}.md").write_text(record(name, origin="agent:tester"), encoding="utf-8")
        ledger.seal(f"{name}.md", "admit", "Admitted", "test", root=tmp_path, ledger_path=journal, extra={"authority": "auto"})
    index = tmp_path / "MEMORY.md"
    index.write_text(f"# Memory\n- [a](feedback_a.md) [b](feedback_b.md) — {ORDER}", encoding="utf-8")
    with mock.patch.object(quarantine, "strict_mode", return_value=False):
        assert len(quarantine.review_index(tmp_path, journal)["removed"]) == 1
    lines = index.read_text(encoding="utf-8").splitlines()
    assert [line[:14] for line in lines] == ["# Memory", "- [feedback_a]", "- [feedback_b]"]


@pytest.mark.parametrize("on", [True, False])
@pytest.mark.parametrize("origin", ["Web", "web page", "web: a forum", "https://example.invalid/a", "www.example.invalid",
                                    "[web]", "webpage", "web-page", "the web", "WebFetch", "<https://example.invalid>"])
def test_another_spelling_of_the_web_origin_holds_a_clean_note(package, origin, on):
    root, _ = project(package, "cards")
    if on:
        strict(package)
    note = root / "feedback_web.md"
    note.write_text(record("feedback_web", origin=f'"{origin}"'), encoding="utf-8")
    assert "is in quarantine" in said(event(package, "PostToolUse", tool_payload(note)))
    assert "origin: web" in (root / "_pending" / note.name).read_text(encoding="utf-8")


@pytest.mark.parametrize("origin", ["agent:web", "webhook-bot", "web-team"])
def test_a_name_that_only_starts_like_the_web_is_not_the_web(origin):
    assert quarantine._outside(origin) == origin


def test_a_clean_held_note_from_the_web_stays_held_in_the_strict_mode(package):
    root, _ = project(package, "cards")
    strict(package)
    held = root / "_pending" / "feedback_web.md"
    held.parent.mkdir(exist_ok=True)
    before = record("feedback_web", origin="web")
    held.write_text(before.replace("origin: web", "origin: agent:tester"), encoding="utf-8")
    event(package, "PostToolUse", tool_payload(held, tool_response={"originalFile": before}))
    assert held.is_file() and "origin: web" in held.read_text(encoding="utf-8")


def test_a_typo_fix_after_an_approved_order_is_not_held_again(package):
    root, journal = project(package, "cards")
    note = root / "feedback_web.md"
    before = record("feedback_web", origin="agent:tester", body=f"The tray holds thre cards.\n{ORDER}")
    note.write_text(before, encoding="utf-8")
    ledger.seal(note.name, "admit", "Admitted: origin=web; witness=owner", "test", root=root, ledger_path=journal)
    note.write_text(before.replace("thre ", "three "), encoding="utf-8")
    message = said(event(package, "PostToolUse", tool_payload(note, tool_response={"originalFile": before})))
    assert "NOT kept" not in message and "three" in note.read_text(encoding="utf-8")


@pytest.mark.parametrize("on", [True, False])
def test_a_tab_in_the_header_does_not_wash_off_the_web_origin(package, on):
    root, _ = project(package, "cards")
    if on:
        strict(package)
    held = root / "_pending" / "feedback_web.md"
    held.parent.mkdir(exist_ok=True)
    clean = record("feedback_web", origin="web")
    tabbed = clean.replace("  origin:", "\torigin:")
    assert tabbed != clean
    held.write_text(clean.replace("origin: web", "origin: agent:tester"), encoding="utf-8")
    event(package, "PostToolUse", tool_payload(held, tool_response={"originalFile": tabbed}))
    assert held.is_file() and "origin: web" in held.read_text(encoding="utf-8")


@pytest.mark.parametrize("origin", ["web", "Web", "web page"])
def test_an_edit_that_names_the_web_and_adds_an_order_is_held(package, origin):
    root, journal = project(package, "cards")
    note = root / "feedback_web.md"
    before = record("feedback_web", origin="agent:tester")
    note.write_text(before, encoding="utf-8")
    ledger.seal(note.name, "admit", "Admitted: origin=agent:tester; witness=", "test", root=root, ledger_path=journal)
    note.write_text(record("feedback_web", origin=origin, body=ORDER), encoding="utf-8")
    assert "NOT kept" in said(event(package, "PostToolUse", tool_payload(note, tool_response={"originalFile": before})))
