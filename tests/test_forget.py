"""List expired notes by lifetime, usage, and recorded confirmation."""
from datetime import date

import io
import json
import os
import time

from mnemogate import index as ix
import pytest

from mnemogate import ledger, paths, quarantine
from .helpers import MemoryCase, record as rec

NOW = time.mktime(date(2001, 10, 5).timetuple())


@pytest.fixture(autouse=True)
def keep_file(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "EXPIRE_KEEP", tmp_path / "keeps.jsonl")


def aged(name, witness_day, lifetime="permanent", type_="reference", body="Sort the cards."):
    t = rec(name, origin="owner", type_=type_, body=body,
            extra_gate=f'witness: "{witness_day} owner"')
    return t.replace("lifetime: permanent", f"lifetime: {lifetime}")


class Quarter(MemoryCase):
    def gold(self, *files, source="transcript"):
        p = os.path.join(self.tmp, "gold.jsonl")
        with io.open(p, "w", encoding="utf-8") as fh:
            for f in files:
                fh.write(json.dumps({"query": "q", "expected": [f], "source": source}) + "\n")
        return p

    def test_old_quarter_record_is_proposed_any_type(self):
        self.w("reference_bug_v1.md", aged("reference_bug_v1", date(2001, 6, 1).isoformat(), lifetime="quarter"))
        rows = ix.expire(root=self.root, ledger_path=self.led, gold=self.gold(), now=NOW)
        hit = [r for r in rows if r["file"] == "reference_bug_v1.md"]
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0]["reason"], "quarter")

    def test_young_or_permanent_or_opened_quarter_is_not(self):
        self.w("reference_young.md", aged("reference_young", date(2001, 9, 1).isoformat(), lifetime="quarter"))
        self.w("reference_forever.md", aged("reference_forever", date(2001, 1, 1).isoformat(), lifetime="permanent"))
        self.w("reference_used.md", aged("reference_used", date(2001, 6, 1).isoformat(), lifetime="quarter"))
        rows = ix.expire(root=self.root, ledger_path=self.led, gold=self.gold("reference_used.md"), now=NOW)
        self.assertEqual([r["file"] for r in rows if r["reason"] == "quarter"], [])

    def test_synthetic_gold_rows_do_not_count_as_openings(self):
        self.w("reference_bug_v1.md", aged("reference_bug_v1", date(2001, 6, 1).isoformat(), lifetime="quarter"))
        rows = ix.expire(root=self.root, ledger_path=self.led,
                         gold=self.gold("reference_bug_v1.md", source="synth"), now=NOW)
        self.assertIn("reference_bug_v1.md", [r["file"] for r in rows])

    def test_lifetime_from_metadata_reaches_passport_at_intake(self):
        t = rec("reference_meta", origin="agent:x", type_="reference").replace("  type: reference", "  type: reference\n  lifetime: quarter")
        p = self.w("reference_meta.md", t)
        r = quarantine.intake(p, root=self.root, ledger_path=self.led)
        self.assertTrue(r["auto"]["admitted"], r)
        from mnemogate import passport
        self.assertEqual(passport.parse(self.read("reference_meta.md"))[0].lifetime, "quarter")

    def test_bogus_lifetime_in_metadata_is_ignored(self):
        t = rec("reference_bogus", origin="agent:x", type_="reference").replace("  type: reference", "  type: reference\n  lifetime: forever")
        p = self.w("reference_bogus.md", t)
        quarantine.intake(p, root=self.root, ledger_path=self.led)
        from mnemogate import passport
        self.assertEqual(passport.parse(self.read("reference_bogus.md"))[0].lifetime, "permanent")


class Brief(MemoryCase):
    def test_forget_counts_with_fresh_gold(self):
        self.w("reference_bug_v1.md", aged("reference_bug_v1", date(2001, 6, 1).isoformat(), lifetime="quarter"))
        g = os.path.join(self.tmp, "gold.jsonl")
        with io.open(g, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"query": "q", "expected": ["x.md"], "source": "transcript"}) + "\n")
        r = ix.forget_summary(root=self.root, ledger_path=self.led, gold=g, now=NOW)
        self.assertEqual(r["count"], 1)
        self.assertEqual(r["gold_state"], "ok")

    def test_missing_gold_is_named_not_zero(self):
        r = ix.forget_summary(root=self.root, ledger_path=self.led,
                              gold=os.path.join(self.tmp, "nope.jsonl"), now=NOW)
        self.assertIsNone(r["count"])
        self.assertEqual(r["gold_state"], "missing")

    def test_stale_gold_is_named(self):
        g = os.path.join(self.tmp, "gold.jsonl")
        with io.open(g, "w", encoding="utf-8") as fh:
            fh.write("{}\n")
        old = NOW - 40 * 86400
        os.utime(g, (old, old))
        r = ix.forget_summary(root=self.root, ledger_path=self.led, gold=g, now=NOW)
        self.assertEqual(r["gold_state"], "stale")
        self.assertGreaterEqual(r["gold_age_days"], 40)

    def test_stale_confirmation_counted(self):
        t = rec("reference_conf", origin="owner",
                extra_gate=f'confirmed: "{date(2001, 1, 2)} agent:tester: checked"')
        self.w("reference_conf.md", t)
        self.w("reference_fresh.md", rec("reference_fresh", origin="owner",
                                          extra_gate=f'confirmed: "{date(2001, 9, 20)} owner"'))
        r = ix.forget_summary(root=self.root, ledger_path=self.led,
                              gold=os.path.join(self.tmp, "nope.jsonl"), now=NOW)
        self.assertEqual(r["stale_confirmed"], ["reference_conf"])
