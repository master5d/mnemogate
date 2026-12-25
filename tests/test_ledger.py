import io, json, os, shutil, tempfile, unittest
from datetime import date
from pathlib import Path
from mnemogate import ledger, names
from mnemogate.lexicon_ru import LEGACY_REASONS

REC = """---
name: feedback_x
description: Card sorting
gate:
  origin: owner
  status: claimed
  lifetime: permanent
  flags: []
metadata:
  type: feedback
---

Sort the cards.
"""


class LedgerBase(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory(prefix="ledger-")
        self.tmp = self._td.name
        self.root = os.path.join(self.tmp, "memory")
        os.makedirs(os.path.join(self.root, "_pending"))
        self.led = os.path.join(self.tmp, "card-ledger.jsonl")
        self.write("feedback_x.md", REC)
        self.write("MEMORY.md", "# Memory Index\n- [sort_cards](feedback_x.md) — Sort the cards\n")

    def tearDown(self):
        self._td.cleanup()

    def write(self, rel, text):
        p = os.path.join(self.root, rel)
        with io.open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        return p


class Genesis(LedgerBase):
    def test_genesis_seals_all_and_verify_is_clean(self):
        n = ledger.genesis(root=self.root, ledger_path=self.led)
        self.assertEqual(n, 2)
        r = ledger.verify(root=self.root, ledger_path=self.led)
        self.assertTrue(r["chain_ok"])
        self.assertEqual((r["changed"], r["missing"], r["unsealed"]), ([], [], []))
        self.assertEqual(ledger.known(ledger_path=self.led), {"feedback_x.md", "MEMORY.md"})

    def test_second_genesis_refused(self):
        ledger.genesis(root=self.root, ledger_path=self.led)
        with self.assertRaises(RuntimeError):
            ledger.genesis(root=self.root, ledger_path=self.led)


class SealPathSafety(LedgerBase):
    def test_seal_refuses_absolute_path_outside_root(self):
        outside = os.path.join(self.tmp, "evil.md")
        with io.open(outside, "w", encoding="utf-8") as fh:
            fh.write("secret\n")
        with self.assertRaises(ValueError):
            ledger.seal(outside, "seal", "x", "test", root=self.root, ledger_path=self.led)

    def test_seal_refuses_relative_traversal(self):
        before = io.open(self.led, encoding="utf-8").read() if os.path.exists(self.led) else ""
        with self.assertRaises(ValueError):
            ledger.seal("../x.md", "seal", "x", "test", root=self.root, ledger_path=self.led)
        after = io.open(self.led, encoding="utf-8").read() if os.path.exists(self.led) else ""
        self.assertEqual(before, after)

    def test_seal_refuses_missing_file(self):
        with self.assertRaises(ValueError):
            ledger.seal("nope.md", "seal", "x", "test", root=self.root, ledger_path=self.led)

    def test_seal_remove_op_allows_missing_file(self):
        e = ledger.seal("_pending/gone.md", "remove", "Removed an obsolete card", "test", root=self.root, ledger_path=self.led)
        self.assertEqual(e["op"], "remove")
        self.assertEqual(e["sha256"], "")


class Detection(LedgerBase):
    def setUp(self):
        super().setUp()
        ledger.genesis(root=self.root, ledger_path=self.led)

    def test_silent_edit_named(self):
        self.write("feedback_x.md", REC.replace("Sort the cards.", "The tray was replaced."))
        r = ledger.verify(root=self.root, ledger_path=self.led)
        self.assertEqual(r["changed"], ["feedback_x.md"])

    def test_deleted_file_named(self):
        os.remove(os.path.join(self.root, "feedback_x.md"))
        r = ledger.verify(root=self.root, ledger_path=self.led)
        self.assertEqual(r["missing"], ["feedback_x.md"])

    def test_new_file_unsealed(self):
        self.write("feedback_y.md", REC.replace("feedback_x", "feedback_y"))
        r = ledger.verify(root=self.root, ledger_path=self.led)
        self.assertEqual(r["unsealed"], ["feedback_y.md"])

    def test_seal_after_edit_clears_finding(self):
        self.write("feedback_x.md", REC.replace("Sort the cards.", "The blue tray was corrected."))
        ledger.seal(os.path.join(self.root, "feedback_x.md"), "update", "Correct the card count", "tester",
                    root=self.root, ledger_path=self.led)
        r = ledger.verify(root=self.root, ledger_path=self.led)
        self.assertEqual(r["changed"], [])

    def test_tampered_ledger_breaks_chain(self):
        lines = io.open(self.led, encoding="utf-8").read().splitlines()
        first = json.loads(lines[0])
        first["reason"] = "Changed without sealing"
        lines[0] = json.dumps(first, ensure_ascii=False)
        io.open(self.led, "w", encoding="utf-8", newline="\n").write("\n".join(lines) + "\n")
        r = ledger.verify(root=self.root, ledger_path=self.led)
        self.assertFalse(r["chain_ok"])

    def test_pending_counters(self):
        self.write(os.path.join("_pending", "feedback_z.md"), REC.replace("feedback_x", "feedback_z"))
        r = ledger.verify(root=self.root, ledger_path=self.led)
        self.assertEqual(r["pending"]["total"], 1)
        self.assertEqual(r["unsealed"], [])

    def test_index_lines_counted(self):
        r = ledger.verify(root=self.root, ledger_path=self.led)
        self.assertEqual(r["index_lines"], 2)

    def test_corrupt_ledger_line_does_not_raise(self):
        lines = io.open(self.led, encoding="utf-8").read().splitlines()
        lines.insert(1, "not valid json {{{")
        io.open(self.led, "w", encoding="utf-8", newline="\n").write("\n".join(lines) + "\n")
        r = ledger.verify(root=self.root, ledger_path=self.led)
        self.assertFalse(r["chain_ok"])
        self.assertEqual(r["bad_lines"], 1)


class Reanchor(LedgerBase):
    """Re-anchor a broken chain and retain an archive of the original."""

    def setUp(self):
        super().setUp()
        ledger.genesis(root=self.root, ledger_path=self.led)

    def _break(self):
        lines = io.open(self.led, encoding="utf-8").read().splitlines()
        lines.insert(1, "not valid json {{{")
        io.open(self.led, "w", encoding="utf-8", newline="\n").write("\n".join(lines) + "\n")

    def test_refused_when_chain_is_intact(self):
        with self.assertRaises(RuntimeError):
            ledger.reanchor("Unneeded repair", "owner", root=self.root, ledger_path=self.led)
        self.assertEqual(len(ledger._read(self.led)), 2)

    def test_requires_reason(self):
        self._break()
        with self.assertRaises(ValueError):
            ledger.reanchor("   ", "owner", root=self.root, ledger_path=self.led)

    def test_repairs_chain_and_archives_old_ledger(self):
        old = io.open(self.led, encoding="utf-8").read()
        self._break()
        broken = io.open(self.led, encoding="utf-8").read()
        self.write(os.path.join("_pending", "feedback_p.md"), REC.replace("feedback_x", "feedback_p"))
        r = ledger.reanchor("An edit broke the ledger chain", "owner", root=self.root, ledger_path=self.led)
        self.assertTrue(os.path.exists(r["archived"]))
        self.assertNotEqual(r["archived"], self.led)
        self.assertEqual(io.open(r["archived"], encoding="utf-8").read(), broken)
        self.assertEqual(r["sealed"], 2)


        entries = ledger._read(self.led)
        self.assertEqual(entries[0]["op"], "anchor")
        self.assertEqual(entries[0]["prev"], "")
        self.assertIn("An edit broke the ledger chain", entries[0]["reason"])
        self.assertIn(os.path.basename(r["archived"]), entries[0]["reason"])
        self.assertEqual([e["op"] for e in entries[1:]], ["reanchor", "reanchor"])
        v = ledger.verify(root=self.root, ledger_path=self.led)
        self.assertTrue(v["chain_ok"])
        self.assertEqual((v["changed"], v["missing"], v["unsealed"], v["bad_lines"]), ([], [], [], 0))
        self.assertEqual(v["pending"]["total"], 1)
        self.assertEqual(ledger.known(ledger_path=self.led), {"feedback_x.md", "MEMORY.md"})
        self.assertNotEqual(old, io.open(self.led, encoding="utf-8").read())
        self.assertFalse(os.path.exists(self.led + ".reanchor.tmp"))

    def test_verify_reports_anchor_after_reanchor(self):
        self._break()
        ledger.reanchor("An edit broke the ledger chain", "owner", root=self.root, ledger_path=self.led)
        entries = ledger._read(self.led)
        v = ledger.verify(root=self.root, ledger_path=self.led)
        self.assertEqual(v["anchor"], entries[0]["ts"])

        fresh_led = os.path.join(self.tmp, "fresh-ledger.jsonl")
        ledger.genesis(root=self.root, ledger_path=fresh_led)
        self.assertEqual(ledger.verify(root=self.root, ledger_path=fresh_led)["anchor"], "")

    def test_failed_reanchor_leaves_old_ledger_in_place(self):

        self._break()
        broken = io.open(self.led, encoding="utf-8").read()
        real = ledger.seal

        def boom(*a, **k):
            raise OSError("Disk write failed")

        ledger.seal = boom
        try:
            with self.assertRaises(OSError):
                ledger.reanchor("Interrupted write", "owner", root=self.root, ledger_path=self.led)
        finally:
            ledger.seal = real
        self.assertEqual(io.open(self.led, encoding="utf-8").read(), broken)
        self.assertFalse(os.path.exists(self.led + ".reanchor.tmp"))

        r = ledger.reanchor("Retry the repair", "owner", root=self.root, ledger_path=self.led)
        self.assertTrue(ledger.verify(root=self.root, ledger_path=self.led)["chain_ok"])
        self.assertEqual(r["sealed"], 2)


class Merge(LedgerBase):
    def setUp(self):
        super().setUp()
        ledger.genesis(root=self.root, ledger_path=self.led)
        self.theirs = os.path.join(self.tmp, "theirs.jsonl")
        shutil.copyfile(self.led, self.theirs)

    def _seal(self, rel, led):
        self.write(rel, rel)
        return ledger.seal(rel, "seal", rel, "owner", root=self.root, ledger_path=led)

    def test_merge_relinks_both_tails_and_deduplicates(self):
        a = self._seal("a.md", self.led)
        b = self._seal("b.md", self.theirs)
        c = self._seal("c.md", self.theirs)
        result = ledger.merge_chains(ledger._read(self.led), ledger._read(self.theirs))
        self.assertEqual((result["fork_seq"], result["ours_tail"], result["theirs_tail"]), (2, 1, 2))
        self.assertEqual(len(result["entries"]), 5)
        self.assertTrue(ledger._chain_ok(result["entries"], 0))
        self.assertEqual(result["entries"][-2]["path"], "b.md")
        self.assertEqual(result["entries"][-2]["prev"], a["link_hash"])
        self.assertEqual(result["entries"][-1]["path"], "c.md")
        self.assertEqual((result["entries"][-2]["sha256"], result["entries"][-1]["sha256"]),
                         (b["sha256"], c["sha256"]))

    def test_untangle_interleaved_branches(self):
        self._seal("a.md", self.led)
        self._seal("b.md", self.theirs)
        self._seal("c.md", self.theirs)
        ours = ledger._read(self.led)
        theirs = ledger._read(self.theirs)
        a, b = ledger.untangle(ours[:2] + [ours[2], theirs[2], theirs[3]])
        self.assertEqual({e["path"] for e in a[2:]}, {"a.md"})
        self.assertEqual({e["path"] for e in b[2:]}, {"b.md", "c.md"})

    def test_merge_archives_and_writes_merge_anchor(self):
        self._seal("a.md", self.led)
        self._seal("b.md", self.theirs)
        result = ledger.merge(theirs_path=self.theirs, actor="owner", ledger_path=self.led)
        entries = ledger._read(self.led)
        self.assertTrue(ledger.verify(root=self.root, ledger_path=self.led)["chain_ok"])
        self.assertEqual(entries[-1]["op"], "merge")
        self.assertTrue(os.path.exists(result["archived"]))
        with self.assertRaises(RuntimeError):
            ledger.merge(theirs_path=self.theirs, actor="owner", ledger_path=self.led)


if __name__ == "__main__":
    unittest.main()


class MergeGuards(LedgerBase):
    """Refuse to merge a broken chain and report a missing input."""

    def setUp(self):
        super().setUp()
        ledger.genesis(root=self.root, ledger_path=self.led)
        self.theirs = os.path.join(self.tmp, "theirs.jsonl")
        shutil.copyfile(self.led, self.theirs)

    def test_foreign_bad_line_is_reanchor_business_not_merge(self):
        with io.open(self.led, "a", encoding="utf-8", newline="\n") as fh:
            fh.write("{not json}\n")
        before = io.open(self.led, encoding="utf-8").read()
        with self.assertRaises(RuntimeError) as cm:
            ledger.merge(theirs_path=self.theirs, actor="owner", ledger_path=self.led)
        self.assertIn("The chain is intact.", str(cm.exception))
        self.assertEqual(io.open(self.led, encoding="utf-8").read(), before)

    def test_bad_line_with_real_fork_still_refuses_until_reanchor(self):
        self.write("b.md", "b")
        ledger.seal("b.md", "seal", "b", "owner", root=self.root, ledger_path=self.theirs)
        with io.open(self.led, "a", encoding="utf-8", newline="\n") as fh:
            fh.write("{not json}\n")
        with self.assertRaises(RuntimeError) as cm:
            ledger.merge(theirs_path=self.theirs, actor="owner", ledger_path=self.led)
        self.assertIn("reanchor", str(cm.exception))

    def test_missing_theirs_is_a_clear_error(self):
        with self.assertRaises(ValueError) as cm:
            ledger.merge(theirs_path=os.path.join(self.tmp, "nope.jsonl"), actor="owner", ledger_path=self.led)
        self.assertIn("theirs file is missing:", str(cm.exception))


BROKEN_DESC = REC.replace("description: Card sorting", 'description: "\\U0011ffff"')


class BrokenHeader(LedgerBase):
    """Report a malformed header and continue verifying other notes."""

    def setUp(self):
        super().setUp()
        self.write("bad.md", BROKEN_DESC)
        self.write("clean_a.md", REC)
        self.write("clean_b.md", REC.replace("origin: owner", "origin: unknown source"))
        ledger.genesis(root=self.root, ledger_path=self.led)

        from unittest import mock
        from mnemogate import paths
        patcher = mock.patch.object(paths, "OPENS_GOLD", Path(self.tmp) / "no-gold.jsonl")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_verify_names_record_whose_parse_fails_while_flat_fields_is_fine(self):
        os.remove(os.path.join(self.root, "bad.md"))
        self.write("bad_origin.md", REC.replace("origin: owner", 'origin: "\\U0011ffff"'))
        r = ledger.verify(root=self.root, ledger_path=self.led)
        self.assertEqual(r["unparsed_headers"], {"bad_origin.md": "ValueError"})
        self.assertNotIn("bad_origin.md", r["origins"])
        rc, out = self._cli("--brief")
        self.assertEqual(rc, 0)
        self.assertIn("bad_origin.md: cannot parse front matter: ValueError", out)

    def _cli(self, *args):
        import contextlib
        from mnemogate import cli
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main(["verify", "--root", self.root, "--ledger", self.led, *args])
        return rc, out.getvalue()

    def test_verify_names_broken_record_and_checks_the_rest(self):
        self.write("clean_a.md", REC + "Added a card\n")
        r = ledger.verify(root=self.root, ledger_path=self.led)
        self.assertEqual(r["unparsed_headers"], {"bad.md": "ValueError"})
        self.assertEqual(r["changed"], ["clean_a.md"])
        self.assertEqual(r["long_descriptions"], 0)

    def test_clean_memory_has_no_unparsed_headers(self):
        os.remove(os.path.join(self.root, "bad.md"))
        r = ledger.verify(root=self.root, ledger_path=self.led)
        self.assertEqual(r["unparsed_headers"], {})

    def test_brief_names_the_record_with_reason_and_keeps_rc_zero(self):
        rc, out = self._cli("--brief")
        self.assertEqual(rc, 0)
        self.assertIn("cannot parse front matter: ValueError", out)
        self.assertIn("bad.md", out)
        self.assertNotIn("verify failed", out)
        self.assertIn("chain ok", out)

    def test_brief_with_template_keeps_broken_header_and_neighbor_findings(self):
        from mnemogate import index
        index.save_template({"files": {"MEMORY.md": {"index": "hot", "sections": []}}}, root=self.root)
        self.write("clean_a.md", REC + "Added a card\n")
        rc, out = self._cli("--brief")
        self.assertEqual(rc, 0)
        self.assertIn("bad.md: cannot parse front matter: ValueError", out)
        self.assertIn("chain ok · changed without a link 1", out)
        self.assertIn("unknown origins 1", out)
        self.assertIn("INDEX DRIFT", out)

    def test_incomplete_verify_returns_failure(self):
        from mnemogate import index
        self.write(index.TEMPLATE_NAME, "{")
        rc, out = self._cli("--brief")
        self.assertIn("verify failed", out)
        self.assertNotEqual(rc, 0)

    def test_json_keeps_other_findings_and_origin_count(self):
        rc, out = self._cli()
        self.assertEqual(rc, 0)
        j = json.loads(out)
        self.assertEqual(j["unparsed_headers"], {"bad.md": "ValueError"})
        self.assertEqual(j["origin_outside_vocabulary"], {"clean_b.md": "unknown source"})
        self.assertNotIn("origins", j)

    def test_origin_counter_shares_the_single_walk_of_the_root(self):
        from unittest import mock
        walks = []
        real_glob, real_rglob = Path.glob, Path.rglob

        def glob(p, pattern, *a, **k):
            if str(p) == self.root and not str(pattern).startswith("**"):
                walks.append(("glob", pattern))
            return real_glob(p, pattern, *a, **k)

        def rglob(p, pattern, *a, **k):
            if str(p) == self.root:
                walks.append(("rglob", pattern))
            return real_rglob(p, pattern, *a, **k)

        with mock.patch.object(Path, "glob", glob), mock.patch.object(Path, "rglob", rglob):
            rc, out = self._cli()
        self.assertEqual(rc, 0)
        self.assertEqual(len(walks), 1, walks)
        self.assertEqual(json.loads(out)["origin_outside_vocabulary"], {"clean_b.md": "unknown source"})


class ReasonCode(LedgerBase):
    """Keep legacy reason compatibility when writing machine-readable codes."""

    OLD_LINK = {"seq": 11, "ts": date(2001, 2, 3).isoformat() + "T00:00:00Z", "path": "feedback_x.md", "sha256": "ab" * 32,
                "prev": "cd" * 32, "op": "probe", "reason": "Sort the café cards", "actor": "tester",
                "authority": "auto"}
    OLD_HASH = "e0bdd79dd01c849f80d3aa95051954b7fcdcee83837c81739b27233e9a1bf882"

    def setUp(self):
        super().setUp()
        ledger.genesis(root=self.root, ledger_path=self.led)

    def _probe(self, reason, code=None, led=None):
        extra = {"authority": names.NAME}
        if code is not None:
            extra["reason_code"] = code
        return ledger.seal("feedback_x.md", "probe", reason, names.NAME, root=self.root,
                           ledger_path=led or self.led, extra=extra)

    def test_old_links_keep_their_hash(self):
        self.assertEqual(ledger.link_hash(self.OLD_LINK), self.OLD_HASH)

    def test_legacy_probe_prefixes_and_new_english_link_share_a_chain(self):
        for reason, code in (
            (f"{LEGACY_REASONS['probe_found'][0]}: green cards", "probe.found"),
            (f"{LEGACY_REASONS['probe_missed'][0]}: green cards", "probe.missed"),
        ):
            old = self._probe(reason)
            self.assertNotIn("reason_code", old)
            self.assertEqual(ledger.reason_code(old), code)

        ledger_path = Path(self.led)
        old_bytes = ledger_path.read_bytes()
        before = ledger.verify(root=self.root, ledger_path=self.led)
        new = self._probe("not found for x", "probe.missed")
        after = ledger.verify(root=self.root, ledger_path=self.led)

        self.assertTrue(ledger_path.read_bytes().startswith(old_bytes))
        self.assertEqual(new["reason"], "not found for x")
        self.assertEqual(ledger.reason_code(new), "probe.missed")
        self.assertTrue(before["chain_ok"])
        self.assertTrue(after["chain_ok"])
        for key in ("changed", "missing", "unsealed", "bad_lines", "recall"):
            self.assertEqual(after[key], before[key], key)

    def test_reason_code_is_hashed(self):
        self._probe("found #1", "probe.found")
        entries = ledger._read(self.led)
        self.assertTrue(ledger._chain_ok(entries, 0))

        changed = [dict(e) for e in entries]
        changed[-1]["reason_code"] = "probe.missed"
        removed = [dict(e) for e in entries]
        del removed[-1]["reason_code"]
        injected = [dict(e) for e in entries]
        injected[0]["reason_code"] = "probe.found"
        for name, forged in (("changed", changed), ("removed", removed), ("injected", injected)):
            with self.subTest(name):
                self.assertFalse(ledger._chain_ok(forged, 0))

    def test_unknown_reason_code_is_refused_on_write(self):
        for code in ("probe.found", "probe.missed"):
            self.assertEqual(self._probe("Sort the cards", code)["reason_code"], code)
        before = io.open(self.led, encoding="utf-8").read()
        for code in ("x", "", None, ledger.PROBE_UNKNOWN):
            with self.subTest(code), self.assertRaises(ValueError):
                ledger.seal("feedback_x.md", "probe", "Sort the cards", names.NAME, root=self.root, ledger_path=self.led,
                            extra={"reason_code": code})
            with self.subTest(code), self.assertRaises(ValueError):
                ledger.mark("probe", "Sort the cards", names.NAME, ledger_path=self.led, extra={"reason_code": code})
        self.assertEqual(io.open(self.led, encoding="utf-8").read(), before)

    def test_merge_keeps_reason_code(self):
        theirs = os.path.join(self.tmp, "theirs.jsonl")
        shutil.copyfile(self.led, theirs)
        self._probe(f"{LEGACY_REASONS['probe_missed'][0]}: red cards")
        self._probe("found #1", "probe.found", led=theirs)
        entries = ledger.merge_chains(ledger._read(self.led), ledger._read(theirs))["entries"]
        self.assertTrue(ledger._chain_ok(entries, 0))
        self.assertNotIn("reason_code", entries[-2])
        self.assertEqual(entries[-1]["reason_code"], "probe.found")
