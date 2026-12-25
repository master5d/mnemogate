"""Check confirmation, retirement and recall evidence in the ledger."""
import json
import os
import time
from pathlib import Path
from unittest import mock

from mnemogate import ledger, names, passport, quarantine
from .helpers import MemoryCase, approved, record

RUSSIAN = json.loads(Path(__file__).with_name("russian_samples.json").read_text(encoding="utf-8"))["legacy_recall_reasons"]


SAMPLE_DATE = "-".join(("2001", "02", "03"))


def today():
    return time.strftime("%Y-%m-%d")


class Base(MemoryCase):
    def intake(self, name, text):
        p = self.w(f"{name}.md", text)
        return quarantine.intake(p, root=self.root, ledger_path=self.led)


class Confirmed(Base):
    def test_passport_roundtrip_keeps_confirmed(self):
        pp = passport.Passport(origin="owner", confirmed=f"{SAMPLE_DATE} owner")
        body = passport.render(record("feedback_x"), pp)
        self.assertIn(f'confirmed: "{SAMPLE_DATE} owner"', body)
        self.assertEqual(passport.parse(body)[0].confirmed, f"{SAMPLE_DATE} owner")

    def test_auto_admit_is_not_a_confirmation(self):
        r = self.intake("feedback_a", record("feedback_a", origin="agent:claude-code"))
        self.assertTrue(r["auto"]["admitted"], r)
        self.assertNotIn("confirmed:", self.read("feedback_a.md"))

    def test_agent_cannot_declare_its_own_confirmation(self):
        r = self.intake("feedback_b", record("feedback_b", origin="agent:x",
                                          extra_gate=f'confirmed: "{SAMPLE_DATE} owner"'))
        self.assertTrue(r["auto"]["admitted"], r)
        self.assertNotIn("confirmed:", self.read("feedback_b.md"))

    def test_owner_session_admit_records_confirmation(self):
        with mock.patch.dict(os.environ, {quarantine.AUTO_ENV: "0"}):
            self.intake("feedback_c", record("feedback_c", origin="agent:x"))
        r = quarantine.admit("feedback_c", root=self.root, ledger_path=self.led,
                             witness=f"{today()} owner", owner_word=True, confirm=approved)
        self.assertTrue(r["admitted"], r)
        self.assertIn(f'confirmed: "{today()} owner"', self.read("feedback_c.md"))

    def test_agent_asserted_owner_admit_is_not_a_confirmation(self):
        with mock.patch.dict(os.environ, {quarantine.AUTO_ENV: "0"}):
            self.intake("feedback_d", record("feedback_d", origin="owner"))
        r = quarantine.admit("feedback_d", root=self.root, ledger_path=self.led,
                             witness=f"{today()} owner", owner_word=True)
        self.assertTrue(r["admitted"], r)
        self.assertEqual(r["authority"], "agent-asserted")
        self.assertNotIn("confirmed:", self.read("feedback_d.md"))

    def test_confirm_stamps_date_actor_evidence_and_seals(self):
        self.intake("feedback_e", record("feedback_e", origin="agent:x"))
        r = quarantine.confirm("feedback_e", "The tray contains five green cards",
                               actor="claude", root=self.root, ledger_path=self.led)
        self.assertTrue(r["confirmed"], r)
        body = self.read("feedback_e.md")
        self.assertIn(f'confirmed: "{today()} agent:claude: The tray contains five green cards"', body)
        last = ledger._read(self.led)[-1]
        self.assertEqual((last["op"], last["path"]), ("confirm", "feedback_e.md"))
        v = ledger.verify(root=self.root, ledger_path=self.led)
        self.assertEqual(v["changed"], [])

    def test_confirm_refuses_without_evidence_or_record(self):
        self.intake("feedback_f", record("feedback_f", origin="agent:x"))
        self.assertFalse(quarantine.confirm("feedback_f", "  ", root=self.root, ledger_path=self.led)["confirmed"])
        self.assertFalse(quarantine.confirm("feedback_nope", "x", root=self.root, ledger_path=self.led)["confirmed"])
        with self.assertRaises(ValueError):
            quarantine.confirm("../evil", "x", root=self.root, ledger_path=self.led)


class RetiredExclusion(Base):
    def admit_then_retire(self, name, origin="agent:x"):
        r = self.intake(name, record(name, origin=origin))
        self.assertTrue(r["auto"]["admitted"], r)
        quarantine.retire(name, "The card was miscounted", root=self.root, ledger_path=self.led)

    def test_retired_name_is_in_exclusions(self):
        self.admit_then_retire("feedback_g")
        self.assertIn("feedback_g", ledger.retired_names(ledger._read(self.led)))

    def test_retired_record_does_not_return_by_auto_admit(self):
        self.admit_then_retire("feedback_h")
        r = self.intake("feedback_h", record("feedback_h", origin="agent:y", body="Different text for the same card."))
        self.assertFalse(r["auto"]["admitted"], r)
        self.assertIn("is retired", r["auto"]["reason"])
        self.assertTrue(self.exists(os.path.join("_pending", "feedback_h.md")))
        self.assertFalse(self.exists("feedback_h.md"))

    def test_owner_origin_retired_record_also_stays(self):
        self.admit_then_retire("feedback_i", origin="owner")
        r = self.intake("feedback_i", record("feedback_i", origin="owner"))
        self.assertFalse(r["auto"]["admitted"], r)

    def test_console_admit_needs_owner_session(self):
        self.admit_then_retire("feedback_j", origin="owner")
        self.intake("feedback_j", record("feedback_j", origin="owner"))
        r = quarantine.admit("feedback_j", root=self.root, ledger_path=self.led,
                             witness=f"{today()} owner", owner_word=True)
        self.assertFalse(r["admitted"], r)
        self.assertIn("Restore retired note", r["reason"])
        r = quarantine.admit("feedback_j", root=self.root, ledger_path=self.led,
                             witness=f"{today()} owner", owner_word=True, confirm=approved)
        self.assertTrue(r["admitted"], r)
        self.assertNotIn("feedback_j", ledger.retired_names(ledger._read(self.led)))

    def test_negative_control_never_retired_name_is_admitted(self):
        r = self.intake("feedback_k", record("feedback_k", origin="agent:x"))
        self.assertTrue(r["auto"]["admitted"], r)
        self.assertNotIn("feedback_k", ledger.retired_names(ledger._read(self.led)))


class RecallProbe(Base):
    def setUp(self):
        super().setUp()
        r = self.intake("feedback_p", record("feedback_p", origin="agent:x"))
        self.assertTrue(r["auto"]["admitted"], r)


    def probe_link(self, reason, code=None):
        extra = {"authority": names.NAME}
        if code:
            extra["reason_code"] = code
        return ledger.seal("feedback_p.md", "probe", reason, names.NAME, root=self.root, ledger_path=self.led,
                           extra=extra)

    def recall(self):
        v = ledger.verify(root=self.root, ledger_path=self.led)
        self.assertTrue(v["chain_ok"])
        return v["recall"]

    def test_legacy_probe_reasons_map_to_codes(self):
        for reason, code in ((RUSSIAN["found_first_entry_by_query"], "probe.found"), (RUSSIAN["missed_query"], "probe.missed"),
                             ("xyz", "probe.unknown"), (RUSSIAN["found_without_entry_number"], "probe.unknown")):
            with self.subTest(reason):
                self.assertEqual(ledger.reason_code({"op": "probe", "reason": reason}), code)
        self.assertEqual(ledger.reason_code({"op": "retire", "reason": RUSSIAN["found_error"]}), "retire")

    def test_unknown_probe_text_counts_as_missed(self):
        self.probe_link("xyz")
        self.assertEqual(self.recall(), {"unprobed": [], "missed": ["feedback_p"]})

    def test_explicit_code_wins_over_text(self):
        self.probe_link("found #1", "probe.found")
        self.assertEqual(self.recall(), {"unprobed": [], "missed": []})
        self.probe_link(RUSSIAN["found_first_entry"], "probe.missed")
        self.assertEqual(self.recall(), {"unprobed": [], "missed": ["feedback_p"]})

    def test_coded_link_after_legacy_russian_links(self):
        self.probe_link(RUSSIAN["missed_query"])
        self.assertEqual(self.recall(), {"unprobed": [], "missed": ["feedback_p"]})
        self.probe_link("found #1", "probe.found")
        self.assertEqual(self.recall(), {"unprobed": [], "missed": []})
        self.probe_link(RUSSIAN["found_second_entry_by_query"])
        self.assertEqual(self.recall(), {"unprobed": [], "missed": []})
        self.probe_link("not found", "probe.missed")
        self.assertEqual(self.recall(), {"unprobed": [], "missed": ["feedback_p"]})

    def test_retired_record_drops_out_of_recall_counters(self):
        quarantine.retire("feedback_p", "Retired", root=self.root, ledger_path=self.led)
        v = ledger.verify(root=self.root, ledger_path=self.led)
        self.assertEqual(v["recall"], {"unprobed": [], "missed": []})
