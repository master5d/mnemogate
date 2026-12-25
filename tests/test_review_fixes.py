"""Check that confirmation preserves ledger and frontmatter integrity."""
import io
import os

from mnemogate import ledger, passport, quarantine

from .helpers import MemoryCase, record


class Base(MemoryCase):
    def admitted(self, name, body="The tray holds cards."):
        p = self.w(f"{name}.md", record(name, origin="agent:x", body=body))
        r = quarantine.intake(p, root=self.root, ledger_path=self.led)
        self.assertTrue(r["auto"]["admitted"], r)

    def tamper(self, name):
        with io.open(os.path.join(self.root, f"{name}.md"), "a", encoding="utf-8", newline="\n") as fh:
            fh.write("\nAn unsealed edit\n")


class ConfirmDoesNotLaunder(Base):
    def test_confirm_refuses_over_unsealed_edit(self):
        self.admitted("feedback_b")
        self.tamper("feedback_b")
        r = quarantine.confirm("feedback_b", "Counted the cards", root=self.root, ledger_path=self.led)
        self.assertFalse(r["confirmed"])
        self.assertIn("seal", r["reason"])
        self.assertEqual(ledger.verify(root=self.root, ledger_path=self.led)["changed"], ["feedback_b.md"])

    def test_confirm_evidence_is_yaml_safe(self):
        self.admitted("feedback_c")
        ev = "checked deck\\cards\\labels.txt via grep 'foo'"
        r = quarantine.confirm("feedback_c", ev, root=self.root, ledger_path=self.led)
        self.assertTrue(r["confirmed"], r)
        body = self.read("feedback_c.md")
        line = [l for l in body.splitlines() if "confirmed:" in l][0]
        self.assertIn("deck\\\\cards", line)
        self.assertTrue(passport.parse(body)[0].confirmed.endswith(ev))
