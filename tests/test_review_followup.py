"""Check confirmation evidence, quoting and verification of changed notes."""
import io
import json
import os

from mnemogate import ledger, passport, quarantine
from .helpers import MemoryCase, record
from .test_review_fixes import Base

DATE = "-".join(("2001", "02", "03"))


def _quoted_field(text, key):
    header = text.split("---", 2)[1]
    (line,) = (line.strip() for line in header.splitlines() if line.startswith(f"    {key}: "))
    return json.loads(line.split(": ", 1)[1])


class ConfirmNeedsASeal(Base):
    def test_confirm_refuses_record_without_any_link(self):
        self.w("feedback_loose.md", record("feedback_loose", origin="agent:x"))
        self.assertEqual(ledger.verify(root=self.root, ledger_path=self.led)["unsealed"], ["feedback_loose.md"])
        r = quarantine.confirm("feedback_loose", "Counted the cards", root=self.root, ledger_path=self.led)
        self.assertFalse(r["confirmed"], r)
        self.assertIn("is unsealed", r["reason"])
        self.assertEqual(ledger.verify(root=self.root, ledger_path=self.led)["unsealed"], ["feedback_loose.md"])
        self.assertNotIn("confirmed:", self.read("feedback_loose.md"))
        self.assertNotEqual(ledger._read(self.led)[-1]["op"], "confirm")


class EvidenceIsLossless(Base):
    EV = "checked tray\\cards\\labels.txt via grep '\\bfoo\\b' and \"bar\""

    def test_confirm_round_trips_backslashes_and_quotes(self):
        self.admitted("feedback_ev")
        r = quarantine.confirm("feedback_ev", self.EV, root=self.root, ledger_path=self.led)
        self.assertTrue(r["confirmed"], r)
        body = self.read("feedback_ev.md")
        got = passport.parse(body)[0].confirmed
        self.assertTrue(got.endswith(": " + self.EV), got)
        self.assertEqual(r["value"], got)
        self.assertEqual(_quoted_field(body, "confirmed"), got)

    def test_witness_with_quotes_is_valid_yaml(self):
        pp = passport.Passport(origin="owner", witness=f'{DATE} owner ("yes", tray cards\\x)')
        body = passport.render(record("feedback_w"), pp)
        self.assertEqual(passport.parse(body)[0].witness, pp.witness)
        self.assertEqual(_quoted_field(body, "witness"), pp.witness)

    def test_unquote_shapes(self):
        u = passport._unquote
        self.assertEqual(u('"a \\"b\\" tray\\\\d"'), 'a "b" tray\\d')
        self.assertEqual(u("'it''s'"), "it's")
        self.assertEqual(u("plain"), "plain")
        self.assertEqual(u(f'"{DATE} owner"'), f"{DATE} owner")
        self.assertEqual(u('"grep \'foo\'"'), "grep 'foo'")
        self.assertEqual(u('"cards\\Unknown"'), "cards\\Unknown")
        self.assertEqual(u('"unterminated'), "unterminated")


class VerifySinglePass(MemoryCase):
    def test_changed_long_dangling_and_pending_in_one_verify(self):
        long_desc = "x" * (passport.DESC_MAX + 1)
        self.w("feedback_long.md", record("feedback_long").replace("Short text for feedback_long", long_desc))
        ledger.seal("feedback_long.md", "seal", "Admitted", "test", root=self.root, ledger_path=self.led)
        self.w("feedback_ref.md", record("feedback_ref", body="See [[reference_gone]]."))
        ledger.seal("feedback_ref.md", "seal", "Admitted", "test", root=self.root, ledger_path=self.led)
        with io.open(os.path.join(self.root, "feedback_ref.md"), "a", encoding="utf-8", newline="\n") as fh:
            fh.write("\nEdit without a link\n")
        self.w("reference_gone.md", record("reference_gone"))
        ledger.seal("reference_gone.md", "seal", "Admitted", "test", root=self.root, ledger_path=self.led)
        self.assertTrue(quarantine.retire("reference_gone", "Retired", root=self.root, ledger_path=self.led)["retired"])
        self.w(os.path.join("_pending", "feedback_s.md"),
               record("feedback_s", origin="web").replace("lifetime: permanent", "lifetime: session"))
        v = ledger.verify(root=self.root, ledger_path=self.led)
        self.assertEqual(v["changed"], ["feedback_ref.md"])
        self.assertEqual(v["long_descriptions"], 1)
        self.assertEqual(v["dangling"], {"feedback_ref.md": ["reference_gone"]})
        self.assertEqual(v["pending"], {"total": 1, "stale": 0, "session": 1})
        self.assertEqual((v["unsealed"], v["missing"]), ([], []))
