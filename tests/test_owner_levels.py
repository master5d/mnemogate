"""Admission authority levels and compatibility with older ledger links."""
import hashlib
import io
import json
import os
import tempfile
import unittest
from datetime import date
from pathlib import Path

import pytest

from mnemogate import ledger, quarantine
from .helpers import Copy, MemoryCase, cli, index_text, record


def _never(summary):
    raise AssertionError(f"Level A should not ask the owner: {summary}")


class Base(MemoryCase):
    def pend(self, name, **kw):
        return self.w(os.path.join("_pending", f"{name}.md"), record(name, **kw))

    def entries(self):
        return ledger._read(self.led)


class LevelA(Base):
    def test_all_owner_is_agent_asserted_and_counted(self):
        self.pend("feedback_a1")
        self.pend("feedback_a2")
        got = quarantine.admit_all_owner(root=self.root, ledger_path=self.led)
        self.assertEqual(got, ["feedback_a1", "feedback_a2"])
        admits = [e for e in self.entries() if e["op"] == "admit"]
        self.assertEqual({e["authority"] for e in admits}, {"agent-asserted"})
        v = ledger.verify(root=self.root, ledger_path=self.led)
        self.assertTrue(v["chain_ok"])
        self.assertEqual(v["asserted"]["count"], 2)
        self.assertEqual(v["asserted"]["last_review"], "")

    def test_point_admit_of_clean_owner_record_does_not_ask(self):
        self.pend("feedback_a3")
        r = quarantine.admit("feedback_a3", root=self.root, ledger_path=self.led,
                             owner_word=True, confirm=_never)
        self.assertTrue(r["admitted"], r)
        self.assertEqual(r["authority"], "agent-asserted")

    def test_the_request_carries_the_hash_of_the_note_that_was_read(self):
        path = self.pend("feedback_a4", origin="web")
        checked = Path(path).read_bytes()
        asked = []

        def ask(summary):
            asked.append(summary["bind"])
            Path(path).write_bytes(checked + b"A later line.\n")
            return {"ok": True, "authority": "owner-session"}

        r = quarantine.admit("feedback_a4", root=self.root, ledger_path=self.led, owner_word=True, confirm=ask)
        self.assertTrue(r["admitted"], r)
        self.assertEqual(asked, [hashlib.sha256(checked).hexdigest()])
        self.assertNotIn(b"A later line.", (Path(self.root) / "feedback_a4.md").read_bytes())

    def test_all_owner_leaves_supersedes_waiting(self):
        self.w("feedback_old.md", record("feedback_old"))
        ledger.seal("feedback_old.md", "seal", "Admitted", "test", root=self.root, ledger_path=self.led)
        self.pend("feedback_new", extra_gate="supersedes: feedback_old")
        waiting = []
        got = quarantine.admit_all_owner(root=self.root, ledger_path=self.led, waiting=waiting)
        self.assertEqual((got, waiting), ([], ["feedback_new"]))
        self.assertTrue(self.exists(os.path.join("_pending", "feedback_new.md")))
        self.assertNotIn("contradicted", io.open(os.path.join(self.root, "feedback_old.md"), encoding="utf-8").read())

    def test_second_case_is_labelled_second_case(self):
        self.pend("feedback_sc", origin="web")
        self.w(os.path.join("_pending", "feedback_sc__2.md"), record("feedback_sc", origin="agent:x"))
        self.assertEqual(quarantine.collapse_second_case(root=self.root, ledger_path=self.led), ["feedback_sc"])
        admit = [e for e in self.entries() if e["op"] == "admit"][-1]
        self.assertEqual(admit["authority"], "second-case")
        self.assertEqual(ledger.verify(root=self.root, ledger_path=self.led)["asserted"]["count"], 0)


class LevelB(Base):
    CASES = {
        "flags": dict(origin="owner", extra_gate="flags: [injection]"),
        "origin": dict(origin="web"),
        "supersedes": dict(origin="owner", extra_gate="supersedes: feedback_old"),
    }

    def setUp(self):
        super().setUp()
        self.w("feedback_old.md", record("feedback_old"))
        ledger.seal("feedback_old.md", "seal", "Admitted", "test", root=self.root, ledger_path=self.led)

    def test_without_channel_every_bypass_is_refused_and_nothing_written(self):
        for kind, kw in self.CASES.items():
            with self.subTest(kind=kind):
                name = f"feedback_b_{kind}"
                src = self.pend(name, **kw)
                before = (io.open(src, encoding="utf-8").read(), io.open(self.led, encoding="utf-8").read())
                r = quarantine.admit(name, root=self.root, ledger_path=self.led, owner_word=True)
                self.assertFalse(r["admitted"])
                self.assertIn("Owner confirmation", r["reason"])
                self.assertEqual(before, (io.open(src, encoding="utf-8").read(),
                                          io.open(self.led, encoding="utf-8").read()))
                self.assertFalse(self.exists(f"{name}.md"))

    def test_owner_refusal_is_refusal(self):
        self.pend("feedback_b_no", origin="web")
        r = quarantine.admit("feedback_b_no", root=self.root, ledger_path=self.led, owner_word=True,
                             confirm=lambda s: {"ok": False, "reason": "Confirmation timed out"})
        self.assertFalse(r["admitted"])
        self.assertIn("timed out", r["reason"])
        self.assertTrue(self.exists(os.path.join("_pending", "feedback_b_no.md")))

    def test_confirmed_is_owner_confirmed_with_message_id_in_chain(self):
        seen = []

        def yes(summary):
            seen.append(summary)
            return {"ok": True, "reason": "", "confirm_msg": 555, "confirm_req": 77}

        self.pend("feedback_b_ok", origin="web", extra_gate="supersedes: feedback_old")
        r = quarantine.admit("feedback_b_ok", root=self.root, ledger_path=self.led, owner_word=True, confirm=yes)
        self.assertTrue(r["admitted"], r)
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0]["origin"], "web")
        self.assertEqual(seen[0]["supersedes"], "feedback_old")
        self.assertTrue(any(x == "Accept a note from web" for x in seen[0]["reasons"]))
        admit = [e for e in self.entries() if e["op"] == "admit"][-1]
        self.assertEqual((admit["authority"], admit["confirm_msg"], admit["confirm_req"]),
                         ("owner-confirmed", 555, 77))
        self.assertIn("status: contradicted", io.open(os.path.join(self.root, "feedback_old.md"), encoding="utf-8").read())
        v = ledger.verify(root=self.root, ledger_path=self.led)
        self.assertTrue(v["chain_ok"])
        self.assertEqual(v["asserted"]["count"], 0)

    def test_phi_body_is_not_sent(self):
        seen = []
        self.pend("feedback_b_phi", origin="owner", extra_gate="flags: [phi]", body="diagnosis Z99.9")
        quarantine.admit("feedback_b_phi", root=self.root, ledger_path=self.led, owner_word=True,
                         confirm=lambda s: seen.append(s) or {"ok": False, "reason": "No"})
        self.assertNotIn("diagnosis", seen[0]["head"])


class LegacyChain(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory(prefix="legacy-chain-")
        self.tmp = self._td.name
        self.led = os.path.join(self.tmp, "l.jsonl")

    def tearDown(self):
        self._td.cleanup()

    def test_legacy_link_hash_unchanged_and_reads_as_legacy(self):
        e = {"seq": 1, "ts": f"{date(2000, 2, 3)}T00:00:00Z", "path": "a.md", "sha256": "x", "prev": "",
             "op": "admit", "reason": "r", "actor": "tester"}
        import hashlib
        old = hashlib.sha256(json.dumps({k: e[k] for k in ledger._FIELDS}, ensure_ascii=False,
                                        sort_keys=True).encode("utf-8")).hexdigest()
        self.assertEqual(ledger.link_hash(e), old)
        e["link_hash"] = old
        self.assertEqual(ledger.authority(e), "legacy")
        with io.open(self.led, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(e, ensure_ascii=False) + "\n")
        new = ledger.mark("review", "r", "owner", ledger_path=self.led,
                          extra={"authority": "owner-confirmed", "confirm_msg": 1, "confirm_req": 2})
        entries = ledger._read(self.led)
        self.assertTrue(ledger._chain_ok(entries, 0))
        self.assertEqual(new["prev"], old)
        self.assertEqual(ledger.asserted_since_review(entries[:1])["count"], 0)

    def test_authority_is_inside_the_hash(self):
        ledger.mark("review", "r", "owner", ledger_path=self.led, extra={"authority": "agent-asserted"})
        e = ledger._read(self.led)[0]
        e["authority"] = "owner-confirmed"
        self.assertFalse(ledger._chain_ok([e], 0))

    def test_unknown_extra_rejected(self):
        with self.assertRaises(ValueError):
            ledger.mark("review", "r", "owner", ledger_path=self.led, extra={"authority": "god"})
        with self.assertRaises(ValueError):
            ledger.mark("review", "r", "owner", ledger_path=self.led, extra={"who": 1})

    def test_only_owner_confirmed_review_resets_counter(self):
        def admit(n):
            return {"op": "admit", "path": f"{n}.md", "authority": "agent-asserted", "ts": "t"}
        forged = {"op": "review", "ts": "t1"}
        real = {"op": "review", "ts": "t2", "authority": "owner-confirmed"}
        self.assertEqual(ledger.asserted_since_review([admit("a"), forged, admit("b")])["count"], 2)
        a = ledger.asserted_since_review([admit("a"), real, admit("b")])
        self.assertEqual((a["count"], a["last_review"]), (1, "t2"))

    def test_merge_keeps_authority(self):
        base = ledger.mark("review", "base", "owner", ledger_path=self.led)
        ours = [base, ledger.mark("x", "ours", "o", ledger_path=self.led, extra={"authority": "agent-asserted"})]
        theirs_path = os.path.join(self.tmp, "t.jsonl")
        with io.open(theirs_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(base, ensure_ascii=False) + "\n")
        t = ledger.mark("y", "theirs", "o", ledger_path=theirs_path,
                        extra={"authority": "owner-confirmed", "confirm_msg": 9})
        r = ledger.merge_chains(ours, [base, t])
        self.assertTrue(ledger._chain_ok(r["entries"], 0))
        self.assertEqual(r["entries"][-1]["confirm_msg"], 9)


@pytest.mark.integration
class CliLevels(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="authority-")
        self.addCleanup(folder.cleanup)
        self.copy = Copy(Path(folder.name), "mnemogate")
        self.root = self.copy.root
        (self.root / "MEMORY.md").write_text(index_text(), encoding="utf-8")
        configuration = json.loads(self.copy.settings.read_text(encoding="utf-8"))
        configuration["store"] = str(self.copy.home / "approvals")
        self.copy.settings.write_text(json.dumps(configuration), encoding="utf-8")

    def cli(self, *args):
        return cli(self.copy, *args)

    def put(self, name, **kw):
        with io.open(os.path.join(self.root, "_pending", f"{name}.md"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(record(name, **kw))

    def test_brief_counts_and_bypass_refused(self):
        self.cli("genesis")
        self.put("feedback_c1")
        self.put("feedback_c2", origin="web")
        out = self.cli("admit", "--all-owner")
        self.assertIn("agent-asserted", out.stdout)
        brief = self.cli("verify", "--brief")
        self.assertIn("to review 1 (auto 0; no review yet)", brief.stdout)
        r = self.cli("admit", "feedback_c2")
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertIn("approve feedback_c2", r.stdout)
        self.assertTrue(os.path.exists(os.path.join(self.root, "_pending", "feedback_c2.md")))
        rv = self.cli("review")
        self.assertEqual(rv.returncode, 3, rv.stdout + rv.stderr)
        self.assertIn("approve review", rv.stdout)
        self.assertIn("to review 1", self.cli("verify", "--brief").stdout)

    def test_review_with_nothing_to_review(self):
        self.cli("genesis")
        r = self.cli("review")
        self.assertEqual(r.returncode, 0)
        self.assertIn("Nothing to mark.", r.stdout)
