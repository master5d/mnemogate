"""Owner claims require a witness in the same sentence."""
import os
import unittest
from datetime import date
from unittest import mock

from mnemogate import detectors as d
from mnemogate import passport, quarantine

from .helpers import MemoryCase

FLAG = ["owner-claim-unmarked"]


class OwnerClaimUnmarked(unittest.TestCase):
    def test_bare_owner_preference_flagged(self):
        self.assertEqual(d.owner_claim_unmarked("The owner prefers square card sleeves."), FLAG)

    def test_owner_decision_noun_without_date_flagged(self):
        self.assertEqual(d.owner_claim_unmarked("- Owner decision: keep spare dice in the tray."), FLAG)

    def test_english_owner_decided_flagged(self):
        self.assertEqual(d.owner_claim_unmarked("The owner decided to use wooden tokens."), FLAG)

    def test_owner_colon_form_without_quote_flagged(self):
        self.assertEqual(d.owner_claim_unmarked("Owner: lay out the red cards first."), FLAG)

    def test_dated_decision_clean(self):
        self.assertEqual(d.owner_claim_unmarked(f"Owner decision {date(2000, 2, 3)}: keep the blank cards in the tray."), [])

    def test_quoted_owner_word_clean(self):
        self.assertEqual(d.owner_claim_unmarked("The owner said: «Use the small tray for tokens»."), [])

    def test_owner_marker_clean(self):
        claim = "The owner wants a blue tray."
        self.assertEqual(d.owner_claim_unmarked(claim), FLAG)
        for label in ("owner", "owner " + f"{date(2000, 2, 3)}"):
            self.assertEqual(d.owner_claim_unmarked(f"[{label}] {claim}"), [])

    def test_hedged_guess_about_owner_clean(self):
        self.assertEqual(d.owner_claim_unmarked("It seems the owner prefers wooden tokens."), [])

    def test_inside_code_fence_clean(self):
        self.assertEqual(d.owner_claim_unmarked("Example:\n```\nThe owner decided to use green cards.\n```\n"), [])

    def test_no_owner_mention_clean(self):
        self.assertEqual(d.owner_claim_unmarked("The tray holds two decks of cards."), [])

    def test_inferred_preference_headed_as_owner_flagged(self):
        self.assertEqual(d.owner_claim_unmarked(
            "- Owner rule (inferred from the layout): put the dice in the tray."), FLAG)

    def test_procedural_owner_call_clean(self):
        for body in ("Ask the owner about the other cards.", "Ask the owner before mixing the decks.",
                     "Only the owner can separate the decks.", "The owner does not require hand-cut dividers."):
            with self.subTest(body=body):
                self.assertEqual(d.owner_claim_unmarked(body), [])

    def test_date_in_other_sentence_does_not_witness(self):
        body = f"Owner decision {date(2000, 2, 3)}: use the shallow tray. The owner wants the red cards on top."
        self.assertEqual(d.owner_claim_unmarked(body), FLAG)


class WiredAsAdvisory(unittest.TestCase):
    def test_detect_all_sets_flag(self):
        text = ("---\nname: feedback_x\ndescription: \"x\"\nmetadata:\n  type: feedback\n  gate:\n"
                "    origin: agent:tester\n    flags: []\n---\n\nThe owner wants red cards on top.\n")
        _, p = passport.detect_all("mem/feedback_x.md", text, passport.parse(text)[0])
        self.assertIn("owner-claim-unmarked", p.flags)

    def test_flag_is_advisory_for_agent_records(self):
        self.assertIn("owner-claim-unmarked", quarantine.ALLOWED_FLAGS)
        agent = passport.Passport(origin="agent:tester", flags=["owner-claim-unmarked"])
        self.assertEqual(quarantine.blocking_flags(agent), [])


class SupersedesBlockList(unittest.TestCase):
    TEXT = ("---\nname: x\ndescription: \"x\"\nmetadata:\n  type: feedback\n  gate:\n    origin: agent:tester\n"
            "    status: claimed\n    lifetime: permanent\n    flags: []\n    supersedes:\n      - feedback_a\n"
            "      - feedback_b\n---\n\nA clean note.\n")

    def test_block_list_is_not_lost(self):
        self.assertTrue(passport.parse(self.TEXT)[0].supersedes)

    def test_block_list_is_not_a_valid_single_name(self):
        self.assertFalse(quarantine._valid_name(passport.parse(self.TEXT)[0].supersedes))


class SupersedesBlockListAdmit(MemoryCase):
    def test_auto_admit_refuses(self):
        with mock.patch.dict(os.environ, {quarantine.AUTO_ENV: "1"}):
            p = self.w("feedback_merged.md", SupersedesBlockList.TEXT.replace("name: x", "name: feedback_merged"))
            r = quarantine.intake(p, root=self.root, ledger_path=self.led)
        self.assertFalse(r["auto"]["admitted"], r)
        self.assertFalse(self.exists("feedback_merged.md"))


class SupersedesInMetadata(MemoryCase):

    def test_metadata_supersedes_stops_auto_admit(self):
        text = ("---\nname: feedback_merged2\ndescription: \"x\"\nmetadata:\n  type: feedback\n"
                "  supersedes: [feedback_a, feedback_b]\n  gate:\n    origin: agent:tester\n    status: claimed\n"
                "    lifetime: permanent\n    flags: []\n---\n\nA clean note.\n")
        with mock.patch.dict(os.environ, {quarantine.AUTO_ENV: "1"}):
            r = quarantine.intake(self.w("feedback_merged2.md", text), root=self.root, ledger_path=self.led)
        self.assertFalse(r["auto"]["admitted"], r)
        frontmatter = self.read("_pending/feedback_merged2.md").split("---")[1]
        self.assertIn("supersedes", frontmatter.split("gate:")[1])

    def test_declared_supersedes_forms(self):
        fm = "---\nname: x\nmetadata:\n  type: feedback\n{sup}  gate:\n    origin: owner\n---\n\nA clean note.\n"
        cases = {"  supersedes: feedback_a\n": "feedback_a",
                 "  supersedes: [feedback_a, feedback_b]\n": "[feedback_a, feedback_b]",
                 "  supersedes:\n    - feedback_a\n    - feedback_b\n": "[feedback_a, feedback_b]",
                 "  supersedes:\n  - feedback_a\n": "feedback_a",
                 "": ""}
        for sup, want in cases.items():
            with self.subTest(sup=sup):
                self.assertEqual(quarantine._declared_supersedes(fm.format(sup=sup)), want)
