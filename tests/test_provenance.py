"""Check evidence for owner claims and mixed-origin records."""
import json
import os
import unittest
from datetime import date
from pathlib import Path
from unittest import mock

from mnemogate import ledger, passport, quarantine
from .helpers import Copy, MemoryCase, approved, cli

WITNESS_DAY = date(2001, 2, 3).isoformat()
AGENT_DAY = date(2001, 2, 4).isoformat()


def marker(*fields):
    return "[" + " ".join(fields) + "]"


OWNER_MARK = marker("owner", WITNESS_DAY)
AGENT_MARK = marker("agent:tester")
DATED_AGENT_MARK = marker("agent:tester", AGENT_DAY)


CLAIM = "Owner decided: sort cards by suit."
MERGED = ("- " + OWNER_MARK + " Use the green tray.\n"
          f"- {AGENT_MARK} Hypothesis: the tray fits six decks.\n")


def note(name, origin, body, type_="feedback"):
    return (f"---\nname: {name}\ndescription: \"Short description for {name}\"\nmetadata:\n  type: {type_}\n  gate:\n"
            f"    origin: {origin}\n    status: claimed\n    lifetime: permanent\n    flags: []\n---\n\n{body}\n")


def detected(origin, body):
    text = note("feedback_x", origin, body)
    _, p = passport.detect_all("mem/feedback_x.md", text, passport.parse(text)[0])
    return p


class MixedOrigin(unittest.TestCase):
    def test_agent_marker_in_owner_record_blocks(self):
        for body in (f"{AGENT_MARK} Hypothesis: the tray fits six decks.",
                     f"The tray fits six decks {DATED_AGENT_MARK}.",
                     MERGED):
            with self.subTest(body=body):
                p = detected("owner", body)
                self.assertIn("mixed-origin", p.flags)
                self.assertIn("mixed-origin", quarantine.blocking_flags(p))

    def test_agent_marker_in_agent_record_is_clean(self):
        self.assertNotIn("mixed-origin", detected("agent:tester", MERGED).flags)

    def test_marker_syntax_in_code_or_placeholder_is_not_a_marker(self):
        for body in (f"Write an agent marker as `{AGENT_MARK}`.",
                     f"Example:\n```\n{AGENT_MARK} guess\n```\n",
                     f"Syntax: {marker('agent:<name>')} for agent claims and {marker('owner', 'YYYY-MM-DD')} for owner statements."):
            with self.subTest(body=body):
                self.assertNotIn("mixed-origin", detected("owner", body).flags)

    def test_owner_marker_alone_is_not_mixed(self):
        self.assertEqual(detected("owner", OWNER_MARK + " Place the red deck on top.").flags, [])


class OwnerClaimTier(unittest.TestCase):
    def test_unmarked_claim_blocks_in_owner_record(self):
        p = detected("owner", CLAIM)
        self.assertIn("owner-claim-unmarked", quarantine.blocking_flags(p))

    def test_unmarked_claim_is_advisory_in_agent_record(self):
        p = detected("agent:tester", CLAIM)
        self.assertIn("owner-claim-unmarked", p.flags)
        self.assertEqual(quarantine.blocking_flags(p), [])

    def test_marker_date_or_quote_in_the_same_sentence_clears(self):
        for body in (OWNER_MARK + " " + CLAIM,
                     f"Owner decided {WITNESS_DAY}: sort cards by suit.",
                     "Owner said: “sort cards by suit”."):
            with self.subTest(body=body):
                self.assertEqual(quarantine.blocking_flags(detected("owner", body)), [])

    def test_agent_marker_marks_the_claim_as_agents(self):
        self.assertNotIn("owner-claim-unmarked",
                         detected("agent:tester", f"{AGENT_MARK} Owner wants a green tray.").flags)

    def test_marker_of_a_neighbour_sentence_does_not_count(self):
        p = detected("owner", OWNER_MARK + " The tray is empty. Owner wants a green tray.")
        self.assertIn("owner-claim-unmarked", quarantine.blocking_flags(p))

    def test_blocking_set_is_explicit(self):
        self.assertIn("owner-claim-unmarked", quarantine.ALLOWED_FLAGS)
        self.assertIn("owner-claim-unmarked", quarantine.OWNER_BLOCKING)
        self.assertNotIn("mixed-origin", quarantine.ALLOWED_FLAGS)


class IntakeAndAdmit(MemoryCase):
    def setUp(self):
        super().setUp()
        env = mock.patch.dict(os.environ, {quarantine.AUTO_ENV: "1"})
        env.start()
        self.addCleanup(env.stop)

    def intake(self, name, origin, body):
        p = self.w(f"{name}.md", note(name, origin, body))
        return quarantine.intake(p, root=self.root, ledger_path=self.led)

    def test_owner_record_with_unmarked_claim_stays_in_quarantine(self):
        r = self.intake("feedback_own", "owner", CLAIM)
        self.assertFalse(r["auto"]["admitted"], r)
        self.assertIn("owner-claim-unmarked", r["auto"]["reason"])
        self.assertTrue(self.exists("_pending/feedback_own.md"))
        self.assertFalse(self.exists("feedback_own.md"))

    def test_owner_record_with_owner_marker_auto_admits(self):
        r = self.intake("feedback_own_marked", "owner", OWNER_MARK + " " + CLAIM)
        self.assertTrue(r["auto"]["admitted"], r)
        self.assertTrue(self.exists("feedback_own_marked.md"))

    def test_agent_record_with_correct_markers_auto_admits(self):
        body = (MERGED + f"- {DATED_AGENT_MARK} I assume the owner wants a green tray.\n")
        r = self.intake("feedback_agent_marked", "agent:tester", body)
        self.assertTrue(r["auto"]["admitted"], r)
        pp = passport.parse(self.read("feedback_agent_marked.md"))[0]
        self.assertEqual(quarantine.blocking_flags(pp), [])

    def test_agent_record_with_unmarked_claim_stays_in_quarantine(self):
        r = self.intake("feedback_agent_claim", "agent:tester", "Owner wants a green tray.")
        self.assertFalse(r["auto"]["admitted"], r)
        self.assertIn("owner-claim-unmarked", r["flags"])
        self.assertIn("without a witness", r["auto"]["reason"])
        self.assertFalse(self.exists("feedback_agent_claim.md"))

    def test_owner_record_with_agent_marker_is_mixed_origin(self):
        r = self.intake("feedback_merged", "owner", MERGED)
        self.assertFalse(r["auto"]["admitted"], r)
        self.assertIn("mixed-origin", r["flags"])
        self.assertIn("mixed-origin", r["auto"]["reason"])

    def test_same_merge_under_agent_origin_auto_admits(self):
        r = self.intake("feedback_merged_ok", "agent:tester", MERGED)
        self.assertTrue(r["auto"]["admitted"], r)

    def test_hook_payload_agent_demotes_owner_so_merge_is_not_mixed(self):
        p = self.w("feedback_sub.md", note("feedback_sub", "owner", MERGED))
        r = quarantine.intake(p, root=self.root, ledger_path=self.led, hook_agent="helper")
        self.assertNotIn("mixed-origin", r["flags"])
        self.assertTrue(r["auto"]["admitted"], r)

    def test_admit_all_owner_skips_blocking_owner_claim(self):
        with mock.patch.dict(os.environ, {quarantine.AUTO_ENV: "0"}):
            self.intake("feedback_batch", "owner", CLAIM)
        self.assertEqual(quarantine.admit_all_owner(root=self.root, ledger_path=self.led), [])
        self.assertTrue(self.exists("_pending/feedback_batch.md"))

    def test_owner_word_admit_goes_through_the_channel(self):
        with mock.patch.dict(os.environ, {quarantine.AUTO_ENV: "0"}):
            self.intake("feedback_word", "owner", CLAIM)
        r = quarantine.admit("feedback_word", root=self.root, ledger_path=self.led, owner_word=True, confirm=None)
        self.assertFalse(r["admitted"])
        self.assertIn("owner-claim-unmarked", r["reason"])
        r = quarantine.admit("feedback_word", root=self.root, ledger_path=self.led, owner_word=True, confirm=approved)
        self.assertTrue(r["admitted"], r)


class OldRecordsUntouched(MemoryCase):
    """Verify, admit, and seal preserve unchanged legacy notes."""

    def test_legacy_owner_record_is_left_alone(self):
        body = CLAIM + f"\n{AGENT_MARK} Hypothesis: the tray fits six decks.\n"
        p = self.w("feedback_legacy.md", note("feedback_legacy", "owner", body))
        ledger.seal(p, "seal", "legacy note", "test", root=self.root, ledger_path=self.led)
        before = self.read("feedback_legacy.md")
        with mock.patch.dict(os.environ, {quarantine.AUTO_ENV: "1"}):
            ledger.verify(root=self.root, ledger_path=self.led)
            other = self.w("feedback_other.md", note("feedback_other", "agent:tester", "Sort the cards."))
            self.assertTrue(quarantine.intake(other, root=self.root, ledger_path=self.led)["auto"]["admitted"])
        self.assertEqual(self.read("feedback_legacy.md"), before)
        r = quarantine.seal_edit("feedback_legacy.md", "no content change", root=self.root,
                                 ledger_path=self.led, confirm=None)
        self.assertTrue(r["sealed"], r)
        self.assertEqual(r["blocking"], [])
        self.assertEqual(self.read("feedback_legacy.md"), before)


class HookMessage(MemoryCase):
    def test_check_names_the_merge_rule(self):
        rec = self.w("feedback_hookmix.md", note("feedback_hookmix", "owner", MERGED))
        copy = Copy(Path(self.tmp) / "package", "mnemogate", root=Path(self.root), ledger=Path(self.led))
        r = cli(copy, "check", event={"tool_input": {"file_path": rec}}, code=0)
        msg = json.loads(r.stdout.strip().splitlines()[-1])["systemMessage"]
        self.assertIn("quarantine", msg)
        self.assertIn("mixed-origin", msg)
        self.assertIn("origin agent:<name>", msg)


if __name__ == "__main__":
    unittest.main()
