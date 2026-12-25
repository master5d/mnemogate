"""Check session-bound approval, refusal and request lifetime."""
import json
import sys
import time
from pathlib import Path

import pytest

from mnemogate import claude_code, cli, ledger, quarantine, session_ok, settings

from .helpers import Copy

RUSSIAN = json.loads(Path(__file__).with_name("russian_samples.json").read_text(encoding="utf-8"))["session_prompts"]


@pytest.fixture(autouse=True)
def _one_session(monkeypatch):
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "s1")
    monkeypatch.setattr(session_ok, "_SETTINGS", settings.Settings(languages=("ru", "en")))


def test_single_open_request_bare_approval(tmp_path):
    session_ok.open_request("feedback_x", store=tmp_path, now=100)
    assert session_ok.record_prompt(session_id="s1", prompt=RUSSIAN["approve_the_record"], store=tmp_path, now=110) == [("feedback_x", "yes")]
    c = session_ok.check("feedback_x", store=tmp_path, now=120)
    assert c["ok"] is True and c["prompt_sha256"]


def test_no_open_request_records_nothing(tmp_path):
    assert session_ok.record_prompt(session_id="s1", prompt=RUSSIAN["approve"], store=tmp_path, now=100) == []
    session_ok.open_request("feedback_x", store=tmp_path, now=200)
    assert session_ok.check("feedback_x", store=tmp_path, now=210)["ok"] is None


def test_approval_before_request_does_not_count(tmp_path):
    session_ok.open_request("a", store=tmp_path, now=100)
    session_ok.record_prompt(session_id="s1", prompt=RUSSIAN["approve"], store=tmp_path, now=110)

    later = 100 + session_ok.TTL + 5
    session_ok.open_request("a", store=tmp_path, now=later)
    assert session_ok.check("a", store=tmp_path, now=later + 1)["ok"] is None


def test_two_open_requests_need_a_name(tmp_path):
    session_ok.open_request("rec_one", store=tmp_path, now=100)
    session_ok.open_request("rec_two", store=tmp_path, now=100)
    assert session_ok.record_prompt(session_id="s1", prompt=RUSSIAN["approve"], store=tmp_path, now=110) == []
    assert session_ok.record_prompt(session_id="s1", prompt=RUSSIAN["approve_second_request"], store=tmp_path, now=111) == [("rec_two", "yes")]
    assert session_ok.check("rec_one", store=tmp_path, now=112)["ok"] is None


def test_code_binds_too(tmp_path):
    r1 = session_ok.open_request("rec_one", store=tmp_path, now=100)
    session_ok.open_request("rec_two", store=tmp_path, now=100)
    assert session_ok.record_prompt(session_id="s1", prompt=RUSSIAN["casual_ok"] + " " + r1["code"], store=tmp_path, now=110) == []
    assert session_ok.record_prompt(session_id="s1", prompt=f"{session_ok.approval_word()} {r1['code'].lower()}", store=tmp_path, now=111) == [("rec_one", "yes")]


def test_refusal_is_recorded(tmp_path):
    session_ok.open_request("a", store=tmp_path, now=100)
    assert session_ok.record_prompt(session_id="s1", prompt=RUSSIAN["no_then_refuse"], store=tmp_path, now=110) == [("a", "no")]
    assert session_ok.check("a", store=tmp_path, now=111)["ok"] is False


def test_unrelated_prompt_is_ignored(tmp_path):
    session_ok.open_request("a", store=tmp_path, now=100)
    assert session_ok.record_prompt(session_id="s1", prompt="next wave", store=tmp_path, now=110) == []
    assert session_ok.record_prompt(session_id="s1", prompt=RUSSIAN["approve"], store=tmp_path, now=111) == [("a", "yes")]


@pytest.mark.parametrize("bare", [
    *RUSSIAN["bare_assent_variants"],
    RUSSIAN["casual_ok"],
    '+',
    'OK',
    'ok',
    'yes',
])
def test_bare_yes_is_not_an_approval(tmp_path, bare):
    session_ok.open_request("a", store=tmp_path, now=100)
    assert session_ok.record_prompt(session_id="s1", prompt=bare, store=tmp_path, now=110) == []
    assert session_ok.check("a", store=tmp_path, now=111)["ok"] is None


def test_expired_request_is_not_pending(tmp_path):
    session_ok.open_request("a", store=tmp_path, now=100)
    assert session_ok.record_prompt(session_id="s1", prompt=RUSSIAN["approve"], store=tmp_path, now=100 + session_ok.TTL + 1) == []


ROW = {"name": "feedback_x", "code": "AB2C"}
X, Y, REVIEW = ROW, {"name": "feedback_y", "code": "QR7T"}, {"name": "review", "code": "WX45"}
ACK = {"name": "ack:rec_a+rec_b", "code": "MN67"}
DOT = {"name": "feedback_x.v2", "code": "KK22"}


@pytest.mark.parametrize("prompt", [
    *RUSSIAN["approves_one_request"],
    RUSSIAN["approve_name"],
    RUSSIAN["approve"],
    'approve "feedback_x"',
    'approve feedback_x',
    'feedback_x approved',
])
def test_the_form_of_consent_counts(prompt):
    assert session_ok.decide(prompt, [X]) == [(X, "yes")]


@pytest.mark.parametrize("prompt", [
    *RUSSIAN["not_an_answer"],
    RUSSIAN["approve_name_later"],
    RUSSIAN["approve_name_as_question"],
    RUSSIAN["approve_other_name"],
    RUSSIAN["approve_review"],
    'After CI, approve feedback_x',
    'add a reject button to the dialog',
    'approve feedback_x after fix',
    'approve feedback_x, once tests pass',
    'approve feedback_x. Actually no',
    'approve the feedback_y one, not sure about feedback_x',
    'approve',
    'did you approve feedback_x',
    'fix the approve button in feedback_x',
    'fix the approve button',
    'nobody approved feedback_x',
    'stop, feedback_x approved by mistake',
    'the PR is approved',
    'who told you to go and approve feedback_x',
    'why is feedback_x not approved?',
])
def test_anything_else_records_nothing(prompt):
    assert session_ok.decide(prompt, [X]) == []


@pytest.mark.parametrize("prompt", [
    *RUSSIAN["refuses_one_request"],
    RUSSIAN["refuse_by_name"],
    RUSSIAN["no_then_refuse"],
    *(f"{w}{a}t approve feedback_x" for w in ("don", "can", "DON")
      for a in ["'", "`", *"\u2018\u2019\u02bc\u00b4\u2032"]),
    'cant approve feedback_x',
    'do not approve feedback_x',
    'dont approve feedback_x',
    "isn't approved feedback_x",
    'not approved',
    'reject feedback_x',
    "won't approve feedback_x",
])
def test_refusal(prompt):
    assert session_ok.decide(prompt, [X]) == [(X, "no")]


@pytest.mark.parametrize("prompt, x, y", [
    *RUSSIAN["two_request_verdicts"],
    (RUSSIAN["refuse"], None, None),
    (RUSSIAN["approve_name"], 'yes', None),
    (RUSSIAN["approve"], None, None),
    ('approve feedback_x and feedback_y', 'yes', 'yes'),
    ('approve feedback_x but not feedback_y', None, None),
])
def test_two_open_requests_are_judged_apart(prompt, x, y):
    assert session_ok.decide(prompt, [X, Y]) == [(row, v) for row, v in ((X, x), (Y, y)) if v]


def test_names_of_other_shapes():
    assert session_ok.decide(RUSSIAN["approve_review"], [REVIEW, X]) == [(REVIEW, "yes")]
    assert session_ok.decide(RUSSIAN["approve_codes_and_review"], [REVIEW, X]) == [(REVIEW, "yes"), (X, "yes")]
    assert session_ok.decide(f"{session_ok.approval_word()} {ACK['name']}.", [ACK, X]) == [(ACK, "yes")]
    assert session_ok.decide(RUSSIAN["approve_dotted_name"], [DOT, X]) == [(DOT, "yes")]
    for prompt in ("the review approved the PR", "one more review and then approve the PR", RUSSIAN["approve_plan_after_review"]):
        assert session_ok.decide(prompt, [REVIEW]) == []


@pytest.mark.parametrize("piece", [
    *RUSSIAN["long_reply_fragments"],
    '!',
    '-',
    '1 ',
    'a_',
    'feedback_x ',
    'reject ',
])
def test_a_long_reply_is_parsed_at_once(piece):
    started = time.perf_counter()
    for prompt in (piece * 5000 + RUSSIAN["approve_name"], RUSSIAN["approve_name_with_trailing_space"] + piece * 5000):
        session_ok.decide(prompt, [X, Y])
        session_ok.says_approval(prompt)
        session_ok.mentions_answer(prompt)
    assert time.perf_counter() - started < 5


def test_english_only_ignores_russian_yes():
    assert session_ok.decide(RUSSIAN["approve_name"], [ROW], ("en",)) == []
    assert session_ok.decide("approve feedback_x", [ROW], ("en",)) == [(ROW, "yes")]
    assert session_ok.decide("approve feedback_x", [ROW], ("ru",)) == []


@pytest.mark.parametrize("prompt, languages", [
    (RUSSIAN["refuse"], ("en",)), (RUSSIAN["withhold_admission"], ("en",)), (RUSSIAN["refuse_by_name"], ("en",)),
    ("reject", ("ru",)), ("don't approve feedback_x", ("ru",))])
def test_refusals_survive_any_selection(prompt, languages):
    assert session_ok.decide(prompt, [ROW], languages) == [(ROW, "no")]


@pytest.mark.parametrize("languages", [(), ("de",), ("ru", "de"), "en", (RUSSIAN["approve"],)])
def test_unknown_or_empty_pack_records_nothing(tmp_path, languages):
    for call in (lambda: session_ok.vocabulary(languages), lambda: session_ok.approval_word(languages),
                 lambda: session_ok.record_prompt(RUSSIAN["approve"], session_id="s1", store=tmp_path, languages=languages)):
        with pytest.raises(ValueError):
            call()
    session_ok.open_request("feedback_x", store=tmp_path)
    with pytest.raises(ValueError):
        session_ok.record_prompt(RUSSIAN["approve"], session_id="s1", store=tmp_path, languages=languages)
    assert not (tmp_path / session_ok.APPROVALS).exists()


def test_hint_word():
    assert session_ok.approval_word() == RUSSIAN["approve"]
    assert session_ok.approval_word(("en",)) == "approve"


def _run_hook(tmp_path, prompt, capsys):
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(session_ok, "STORE", tmp_path)
        payload = json.dumps({"prompt": prompt, "session_id": "s1"}).encode("utf-8")
        rc = claude_code.run("user-prompt-submit", payload)
    return rc, capsys.readouterr().out


def test_an_expired_approval_is_not_unused(tmp_path):
    session_ok.open_request("feedback_x", store=tmp_path, now=100)
    session_ok.record_prompt(RUSSIAN["approve"], session_id="s1", store=tmp_path, now=101)
    assert [r["name"] for r in session_ok.approved_unused(store=tmp_path, session_id="s1", now=102)] == ["feedback_x"]
    assert session_ok.approved_unused(store=tmp_path, session_id="s1", now=100 + session_ok.TTL) == []


def test_answered_lists_names_and_codes_of_this_session(tmp_path):
    row = session_ok.open_request("feedback_x", store=tmp_path, now=100)
    session_ok.open_request("feedback_y", store=tmp_path, now=100)
    assert session_ok.answered(store=tmp_path, session_id="s1") == set()
    session_ok.record_prompt(f"{RUSSIAN['approve']} feedback_x", session_id="s1", store=tmp_path, now=101)
    assert session_ok.answered(store=tmp_path, session_id="s1") == {"feedback_x", row["code"]}
    assert session_ok.answered(store=tmp_path, session_id="s2") == set()


def test_quarantine_admit_uses_channel_authority(tmp_path, monkeypatch):
    root = tmp_path / "memory"
    (root / "_pending").mkdir(parents=True)
    (root / "MEMORY.md").write_text("# Memory Index\n", encoding="utf-8")
    (root / "_pending" / "feedback_x.md").write_text(
        "---\nname: feedback_x\ndescription: d\nmetadata:\n  type: feedback\n  gate:\n"
        "    origin: agent:claude-code\n    status: unverified\n    lifetime: permanent\n    flags: []\n---\n\nThe tray holds cards.\n",
        encoding="utf-8")
    led = tmp_path / "ledger.jsonl"
    calls = []

    def confirm(summary):
        calls.append(summary["name"])
        return {"ok": True, "authority": "owner-session", "confirm_msg": "abc", "confirm_req": "K7Q2"}

    r = quarantine.admit("feedback_x", root=root, ledger_path=led, owner_word=True, confirm=confirm)
    assert r["admitted"], r
    assert calls == ["feedback_x"]
    last = [json.loads(l) for l in led.read_text(encoding="utf-8").splitlines() if l.strip()][-1]
    assert ledger.authority(last) == "owner-session"

    assert ledger.asserted_since_review(ledger._read(led))["count"] == 0


def test_cli_session_flow_pending_then_admitted(tmp_path, monkeypatch, capsys):
    import argparse
    store = tmp_path / "store"
    monkeypatch.setattr(session_ok, "STORE", store)
    root = tmp_path / "memory"
    (root / "_pending").mkdir(parents=True)
    (root / "MEMORY.md").write_text("# Memory Index\n", encoding="utf-8")
    (root / "_pending" / "feedback_y.md").write_text(
        "---\nname: feedback_y\ndescription: d\nmetadata:\n  type: feedback\n  gate:\n"
        "    origin: agent:claude-code\n    status: unverified\n    lifetime: permanent\n    flags: []\n---\n\nThe tray holds cards.\n",
        encoding="utf-8")
    args = argparse.Namespace(batch=False, all_owner=False, name="feedback_y", witness="", session=True,
                              confirm_timeout=1, root=str(root), ledger=str(tmp_path / "led.jsonl"))
    assert cli.cmd_admit(args) == 3
    assert RUSSIAN["approve_other_name"] in capsys.readouterr().out
    assert (root / "_pending" / "feedback_y.md").exists()
    rc, out = _run_hook(store, RUSSIAN["approve"], capsys)
    assert "feedback_y — approved" in out
    assert cli.cmd_admit(args) == 0
    assert (root / "feedback_y.md").exists() and not (root / "_pending" / "feedback_y.md").exists()
    assert "owner-session" in capsys.readouterr().out


def test_ttl_covers_a_slow_answer(tmp_path):
    session_ok.open_request("a", store=tmp_path, now=100)
    assert session_ok.record_prompt(session_id="s1", prompt=RUSSIAN["approve"], store=tmp_path, now=100 + 46 * 60) == [("a", "yes")]


def test_prompt_from_another_session_does_not_answer(tmp_path):
    session_ok.open_request("a", store=tmp_path, now=100, session_id="mine")
    assert session_ok.record_prompt(session_id="other", prompt=RUSSIAN["approve"], store=tmp_path, now=110) == []
    assert session_ok.record_prompt(session_id="other", prompt=RUSSIAN["refuse"], store=tmp_path, now=111) == []
    assert session_ok.record_prompt(session_id="mine", prompt=RUSSIAN["approve"], store=tmp_path, now=112) == [("a", "yes")]


def test_bare_no_does_not_refuse(tmp_path):
    r = session_ok.open_request("a", store=tmp_path, now=100)
    assert session_ok.record_prompt(session_id="s1", prompt=RUSSIAN["refuse_unrelated_action"], store=tmp_path, now=110) == []
    assert session_ok.record_prompt(session_id="s1", prompt=RUSSIAN["bare_no"] + " " + r["code"], store=tmp_path, now=111) == [("a", "no")]


def test_refused_request_is_not_reused(tmp_path):
    r1 = session_ok.open_request("a", store=tmp_path, now=100)
    session_ok.record_prompt(session_id="s1", prompt=RUSSIAN["refuse"], store=tmp_path, now=110)
    r2 = session_ok.open_request("a", store=tmp_path, now=120)
    assert r2["code"] != r1["code"]
    assert session_ok.check("a", store=tmp_path, now=121)["ok"] is None


def test_approval_is_single_use(tmp_path):
    session_ok.open_request("a", store=tmp_path, now=100)
    session_ok.record_prompt(session_id="s1", prompt=RUSSIAN["approve"], store=tmp_path, now=110)
    c = session_ok.check("a", store=tmp_path, now=111)
    assert c["ok"] is True
    session_ok.consume("a", c["code"], store=tmp_path, now=112)
    assert session_ok.check("a", store=tmp_path, now=113)["ok"] is None
    assert session_ok.open_request("a", store=tmp_path, now=114)["code"] != c["code"]


def test_bind_separates_requests_of_one_name(tmp_path):
    r1 = session_ok.open_request("feedback_x", store=tmp_path, now=100, bind="sha-1")
    assert session_ok.record_prompt(session_id="s1", prompt=RUSSIAN["approve"], store=tmp_path, now=110) == [("feedback_x", "yes")]
    assert session_ok.check("feedback_x", store=tmp_path, now=120, bind="sha-1")["ok"] is True
    assert session_ok.check("feedback_x", store=tmp_path, now=120, bind="sha-2")["ok"] is None
    assert session_ok.check("feedback_x", store=tmp_path, now=120)["ok"] is None
    r2 = session_ok.open_request("feedback_x", store=tmp_path, now=130, bind="sha-2")
    assert r2["code"] != r1["code"] and r2["bind"] == "sha-2"

    assert session_ok.open_request("feedback_x", store=tmp_path, now=140, bind="sha-2")["code"] == r2["code"]
    assert "bind" not in session_ok.open_request("feedback_x", store=tmp_path, now=150)


def test_a_code_answers_only_the_request_that_showed_it(tmp_path):
    first = session_ok.open_request("feedback_x", store=tmp_path, now=100, bind="sha-1")
    session_ok.open_request("feedback_x", store=tmp_path, now=110, bind="sha-2")
    prompt = f"{session_ok.approval_word()} {first['code']}"
    assert session_ok.record_prompt(session_id="s1", prompt=prompt, store=tmp_path, now=120) == []
    assert [session_ok.check("feedback_x", store=tmp_path, now=130, bind=b)["ok"] for b in ("sha-1", "sha-2")] == [None, None]


def test_a_reply_reaches_the_request_shown_last_after_the_text_went_back(tmp_path):
    session_ok.open_request("feedback_x", store=tmp_path, now=100, bind="sha-1")
    session_ok.open_request("feedback_x", store=tmp_path, now=110, bind="sha-2")
    last = session_ok.open_request("feedback_x", store=tmp_path, now=120, bind="sha-1")
    prompt = f"{session_ok.approval_word()} {last['code']}"
    assert session_ok.record_prompt(session_id="s1", prompt=prompt, store=tmp_path, now=130) == [("feedback_x", "yes")]
    assert session_ok.check("feedback_x", store=tmp_path, now=140, bind="sha-1")["ok"] is True
    assert session_ok.check("feedback_x", store=tmp_path, now=140, bind="sha-2")["ok"] is None


@pytest.mark.parametrize("earlier", ["open", "approved", "refused"])
@pytest.mark.parametrize("languages", [("en",), ("ru",)])
def test_a_changed_text_needs_the_code(tmp_path, earlier, languages):
    word, no = session_ok.approval_word(languages), session_ok.refusal_word(languages)
    say = lambda text, now: session_ok.record_prompt(text, session_id="s1", store=tmp_path, now=now, languages=languages)
    session_ok.open_request("feedback_x", store=tmp_path, now=100, bind="sha-1")
    if earlier != "open":
        assert say(f"{word if earlier == 'approved' else no} feedback_x", 105)
    second = session_ok.open_request("feedback_x", store=tmp_path, now=110, bind="sha-2")
    for prompt in (word, f"{word} feedback_x", f"feedback_x {word}", f"{word} feedback_x.md"):
        assert say(prompt, 120) == [], prompt
    assert session_ok.check("feedback_x", store=tmp_path, now=121, bind="sha-2")["ok"] is None
    assert say(f"{word} {second['code'].lower()}", 130) == [("feedback_x", "yes")]
    assert session_ok.check("feedback_x", store=tmp_path, now=140, bind="sha-2")["ok"] is True


def test_a_name_still_refuses_a_changed_text(tmp_path):
    session_ok.open_request("feedback_x", store=tmp_path, now=100, bind="sha-1")
    session_ok.open_request("feedback_x", store=tmp_path, now=110, bind="sha-2")
    prompt = f"{session_ok.refusal_word()} feedback_x"
    assert session_ok.record_prompt(prompt, session_id="s1", store=tmp_path, now=120) == [("feedback_x", "no")]


def test_the_same_text_is_approved_by_name_after_a_refusal(tmp_path):
    say = lambda word, now: session_ok.record_prompt(f"{word} feedback_x", session_id="s1", store=tmp_path, now=now)
    session_ok.open_request("feedback_x", store=tmp_path, now=100, bind="sha-1")
    assert say(session_ok.refusal_word(), 110) == [("feedback_x", "no")]
    session_ok.open_request("feedback_x", store=tmp_path, now=120, bind="sha-1")
    assert say(session_ok.approval_word(), 130) == [("feedback_x", "yes")]


def test_a_finished_request_does_not_ask_for_the_code_later(tmp_path):
    first = session_ok.open_request("feedback_x", store=tmp_path, now=100, bind="sha-1")
    prompt = f"{session_ok.approval_word()} feedback_x"
    assert session_ok.record_prompt(prompt, session_id="s1", store=tmp_path, now=110)
    session_ok.consume("feedback_x", first["code"], store=tmp_path, now=120)
    session_ok.open_request("feedback_x", store=tmp_path, now=130, bind="sha-2")
    assert session_ok.record_prompt(prompt, session_id="s1", store=tmp_path, now=140) == [("feedback_x", "yes")]


def test_only_a_live_request_of_the_same_name_and_session_counts_as_earlier(tmp_path):
    session_ok.open_request("feedback_x", store=tmp_path, now=100, bind="sha-1")
    session_ok.open_request("feedback_x", store=tmp_path, now=100 + session_ok.TTL, bind="sha-0", session_id="other")
    session_ok.open_request("feedback_y", store=tmp_path, now=100 + session_ok.TTL, bind="sha-0")
    later = 101 + session_ok.TTL
    session_ok.open_request("feedback_x", store=tmp_path, now=later, bind="sha-2")
    prompt = f"{session_ok.approval_word()} feedback_x"
    assert session_ok.record_prompt(prompt, session_id="s1", store=tmp_path, now=later + 1) == [("feedback_x", "yes")]


NOTIFICATION = (
    "<system-reminder>\n[SYSTEM NOTIFICATION - NOT USER INPUT]\nThis is an automated background-task "
    "event, NOT a message from the user.\n<task-notification>\n<task-id>sample-task</task-id>\n"
    f"<status>completed</status>\n<result>The card tray: feedback_x — {RUSSIAN['approve']} as written; "
    f"feedback_y — {RUSSIAN['refusal_noun']}.</result>\n</task-notification>\n</system-reminder>")


def test_notification_with_approval_word_does_not_approve(tmp_path):
    session_ok.open_request("feedback_z", store=tmp_path, now=100)
    assert session_ok.record_prompt(NOTIFICATION, session_id="s1", store=tmp_path, now=110) == []
    assert session_ok.check("feedback_z", store=tmp_path, now=120)["ok"] is None


def test_notification_naming_a_record_with_refusal_does_not_reject(tmp_path):
    session_ok.open_request("feedback_y", store=tmp_path, now=100)
    assert session_ok.record_prompt(NOTIFICATION, session_id="s1", store=tmp_path, now=110) == []
    assert session_ok.check("feedback_y", store=tmp_path, now=120)["ok"] is None


def test_bare_system_notification_line_is_ignored(tmp_path):
    session_ok.open_request("feedback_z", store=tmp_path, now=100)
    p = RUSSIAN["notification_with_approval"]
    assert session_ok.record_prompt(p, session_id="s1", store=tmp_path, now=110) == []


def test_human_text_next_to_a_system_block_still_counts(tmp_path):
    session_ok.open_request("feedback_z", store=tmp_path, now=100)
    p = RUSSIAN["approve_with_reminder"]
    assert session_ok.record_prompt(p, session_id="s1", store=tmp_path, now=110) == [("feedback_z", "yes")]


def test_human_text_strips_only_system_blocks():
    assert session_ok.human_text(RUSSIAN["notification_between_words"]).split() == [RUSSIAN["greeting_before_notification"], RUSSIAN["word_after_notification"]]
    assert session_ok.human_text(NOTIFICATION).strip() == ""
    assert session_ok.human_text(RUSSIAN["approve_unlisted_name"]) == RUSSIAN["approve_unlisted_name"]


def test_says_approval_ignores_notifications():
    assert session_ok.says_approval(NOTIFICATION) is False
    assert session_ok.says_approval(RUSSIAN["approve"]) is True


@pytest.mark.parametrize("prompt, said", [
    ("approve feedback_card_tray", True),
    ("Yes, approve feedback_card_tray.", True),
    ("approve AB2C", True),
    ("approve", False),
    ("approve the pull request", False),
    ("approve the feedback_card_tray change after the tests", False),
    ("do not approve feedback_card_tray", False),
    ("reject feedback_card_tray", False),
])
def test_an_english_approval_counts_only_with_a_name_and_nothing_else(prompt, said):
    assert session_ok.says_approval(prompt, ("en",)) is said


def test_store_none_raises_instead_of_falling_back(monkeypatch, tmp_path):
    monkeypatch.setattr(session_ok, "STORE", None)
    for call in (lambda: session_ok._store(None), lambda: session_ok.open_request("a"),
                 lambda: session_ok.check("a"), lambda: session_ok.consume("a", "AB2C")):
        with pytest.raises(settings.SettingsError):
            call()
    assert session_ok._store(tmp_path) == tmp_path


def test_package_reads_the_selection_from_the_user_file(tmp_path):
    package = Copy(tmp_path, "mnemogate")
    code = "from mnemogate import session_ok; print(session_ok.approval_word())"
    assert package.run(sys.executable, "-S", "-X", "utf8", "-c", code, cwd=package.package.parent).strip() == "approve"
    config = json.loads(package.settings.read_text(encoding="utf-8"))
    package.settings.write_text(json.dumps({**config, "languages": ["ru"]}), encoding="utf-8")
    assert package.run(sys.executable, "-S", "-X", "utf8", "-c", code, cwd=package.package.parent).strip() == RUSSIAN["approve"]


def test_a_package_in_a_folder_named_app_still_takes_replies(tmp_path):
    """A container often keeps the code in /app, next to /bin."""
    copy = Copy(tmp_path / "app" / "src", "mnemogate")
    for name in ("bin", "profile"):
        (tmp_path / name).mkdir()
    (tmp_path / "app" / "manifest.json").write_text("{}", encoding="utf-8")
    copy.run(sys.executable, "-S", "-c", "from mnemogate import detectors, session_ok\n"
             "assert session_ok.pending(store='replies', session_id='s1') == [], 'replies'\n"
             "assert detectors.portable_policy() is None, 'zones'\n", cwd=copy.package.parent)
