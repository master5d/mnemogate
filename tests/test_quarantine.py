"""Exercise quarantine and admission in a disposable memory folder."""

import io
import os
from datetime import date
from pathlib import Path
from unittest import mock

from mnemogate import index, ledger, quarantine

from .helpers import MemoryCase, approved, record


def metadata_record(name, hook="", symptom="", description=None):
    description = description if description is not None else f"Short text for {name}"
    extra = "".join(f'\n  {key}: "{value}"' for key, value in (("hook", hook), ("symptom", symptom)) if value)
    return f"""---
name: {name}
description: "{description}"
metadata:
  type: feedback{extra}
  gate:
    origin: owner
    status: claimed
    lifetime: permanent
    flags: []
---

A clean note.
"""


class Intake(MemoryCase):
    def test_new_file_moved_to_pending(self):
        with mock.patch.dict(os.environ, {quarantine.AUTO_ENV: "0"}):
            p = self.w("feedback_new.md", record("feedback_new", origin="agent:x"))
            r = quarantine.intake(p, root=self.root, ledger_path=self.led)
        self.assertEqual(r["action"], "quarantined")
        self.assertFalse(os.path.exists(p))
        self.assertTrue(self.exists(os.path.join("_pending", "feedback_new.md")))

    def test_index_edit_skipped(self):
        r = quarantine.intake(os.path.join(self.root, "MEMORY.md"), root=self.root, ledger_path=self.led)
        self.assertEqual(r["action"], "skipped")

    def test_secret_is_masked_in_a_new_note(self):
        key = "gh" + "p_" + "E" * 36
        p = self.w("feedback_key.md", record("feedback_key", body=f"key {key}"))
        quarantine.intake(p, root=self.root, ledger_path=self.led)
        saved = self.read("feedback_key.md")
        self.assertIn("<redacted:github>", saved)
        self.assertNotIn(key, saved)

    def test_admitted_record_edit_not_moved(self):
        p = self.w("feedback_old.md", record("feedback_old"))
        ledger.seal(p, "seal", "Admitted", "test", root=self.root, ledger_path=self.led)
        self.w("feedback_old.md", record("feedback_old", body="key " + "gh" + "p_" + "E" * 36))
        r = quarantine.intake(p, root=self.root, ledger_path=self.led)
        self.assertEqual(r["action"], "edited")
        self.assertTrue(os.path.exists(p))
        self.assertIn("<redacted:github>", self.read("feedback_old.md"))


class Admit(MemoryCase):
    def test_owner_record_admitted_with_index_line(self):
        self.w(os.path.join("_pending", "feedback_ok.md"), record("feedback_ok"))
        r = quarantine.admit("feedback_ok", root=self.root, ledger_path=self.led)
        self.assertTrue(r["admitted"], r)
        self.assertTrue(self.exists("feedback_ok.md"))
        idx = self.read("MEMORY.md")
        self.assertIn("- [feedback_ok](feedback_ok.md) — Short text for feedback_ok", idx)
        self.assertLess(idx.index("feedback_ok"), idx.index(index.DEFAULT_SECTION["project"]))
        self.assertIn(r["index_line"], idx.split(f"{index.DEFAULT_SECTION['feedback']}\n", 1)[1]
                      .split("\n## ", 1)[0])
        self.assertIn("status: verified", self.read("feedback_ok.md"))

    def test_pointer_uses_configured_heading_in_existing_index(self):
        heading = "## Custom Notes"
        existing = f"# Memory Index\n\n{heading}\n- [old](old.md) — the old card tray\n\n## Project\n"
        self.w("MEMORY.md", existing)
        self.w(os.path.join("_pending", "feedback_custom.md"), record("feedback_custom"))

        with mock.patch.dict(index.DEFAULT_SECTION, {"feedback": heading}):
            result = quarantine.admit("feedback_custom", root=self.root, ledger_path=self.led)

        self.assertTrue(result["admitted"], result)
        self.assertEqual(
            self.read("MEMORY.md"),
            existing.replace("\n\n## Project", f"\n{result['index_line']}\n\n## Project"),
        )

    def test_index_line_not_duplicated_when_author_already_wrote_one(self):
        """Keep the pointer the author already wrote."""
        hand = "- [feedback_ok](feedback_ok.md) — the pointer written by hand\n"
        idx0 = self.read("MEMORY.md").replace(
            f"{index.DEFAULT_SECTION['feedback']}\n",
            f"{index.DEFAULT_SECTION['feedback']}\n" + hand, 1)
        self.w("MEMORY.md", idx0)
        self.w(os.path.join("_pending", "feedback_ok.md"), record("feedback_ok"))
        r = quarantine.admit("feedback_ok", root=self.root, ledger_path=self.led)
        self.assertTrue(r["admitted"], r)
        self.assertFalse(r["index_line_inserted"], r)
        idx = self.read("MEMORY.md")
        self.assertEqual(idx.count("](feedback_ok.md)"), 1, f"duplicate index pointer:\n{idx}")
        self.assertIn("written by hand", idx)
        self.assertNotIn("Short text for feedback_ok", idx)

    def test_agent_record_not_auto_admitted(self):
        with mock.patch.dict(os.environ, {quarantine.AUTO_ENV: "0"}):
            self.w(os.path.join("feedback_ag.md"), record("feedback_ag", origin="agent:x"))
            quarantine.intake(os.path.join(self.root, "feedback_ag.md"), root=self.root,
                              ledger_path=self.led)
        self.assertEqual(quarantine.admit_all_owner(root=self.root, ledger_path=self.led), [])
        self.assertTrue(self.exists(os.path.join("_pending", "feedback_ag.md")))

    def test_point_admit_agent_needs_owner_witness(self):
        self.w(os.path.join("_pending", "feedback_ag.md"), record("feedback_ag", origin="agent:x"))
        self.assertFalse(quarantine.admit("feedback_ag", root=self.root, ledger_path=self.led)["admitted"])
        r = quarantine.admit("feedback_ag", root=self.root, ledger_path=self.led, witness=f"{date(2000, 2, 3)} owner")
        self.assertFalse(r["admitted"], r)
        self.assertIn("Console witness", r["reason"])
        self.assertTrue(self.exists(os.path.join("_pending", "feedback_ag.md")))
        r = quarantine.admit("feedback_ag", root=self.root, ledger_path=self.led, witness=f"{date(2000, 2, 3)} owner",
                              confirm=lambda s: {"ok": False, "reason": "Timed out"})
        self.assertFalse(r["admitted"], r)
        self.assertTrue(self.exists(os.path.join("_pending", "feedback_ag.md")))
        r = quarantine.admit("feedback_ag", root=self.root, ledger_path=self.led, witness=f"{date(2000, 2, 3)} owner",
                              confirm=approved)
        self.assertTrue(r["admitted"], r)
        self.assertEqual(r["authority"], "owner-confirmed")

    def test_neutral_console_witness_is_level_b_too(self):
        self.w(os.path.join("_pending", "feedback_nw.md"), record("feedback_nw", origin="web"))
        r = quarantine.admit("feedback_nw", root=self.root, ledger_path=self.led, witness="Checked the card tray")
        self.assertFalse(r["admitted"], r)
        self.assertIn("Console witness", r["reason"])

    def test_second_case_from_other_source_admitted(self):
        for filename, origin in (("feedback_ag.md", "agent:a"), ("feedback_ag__2.md", "agent:b")):
            self.w(os.path.join("_pending", filename),
                   record("feedback_ag", origin=origin, extra_gate="originSessionId: shared"))
        merged = quarantine.collapse_second_case(root=self.root, ledger_path=self.led)
        self.assertEqual(merged, ["feedback_ag"])
        text = self.read("feedback_ag.md")
        self.assertIn("status: verified", text)
        self.assertIn("second-run", text)
        self.assertIn("second-run: agent:a, agent:b", text)
        self.assertFalse(self.exists(os.path.join("_pending", "feedback_ag__2.md")))

    def test_refused_second_case_leaves_the_pending_text_alone(self):
        for suffix, origin in (("", "agent:research"), ("__2", "web")):
            self.w(os.path.join("_pending", f"feedback_back{suffix}.md"), record("feedback_back", origin=origin))
        before = self.read(os.path.join("_pending", "feedback_back.md"))
        with mock.patch.object(ledger, "retired_names", return_value={"feedback_back"}):
            for _ in range(2):
                self.assertEqual(quarantine.collapse_second_case(root=self.root, ledger_path=self.led), [])
        self.assertEqual(self.read(os.path.join("_pending", "feedback_back.md")), before)
        self.assertTrue(os.path.exists(os.path.join(self.root, "_pending", "feedback_back__2.md")))

    def test_second_case_ignores_session_id_of_same_agent(self):
        for filename, session in (("feedback_ag.md", "first"), ("feedback_ag__2.md", "second")):
            self.w(os.path.join("_pending", filename),
                   record("feedback_ag", origin="agent:a", extra_gate=f"originSessionId: {session}"))
        self.assertEqual(quarantine.collapse_second_case(root=self.root, ledger_path=self.led), [])
        for name in ("feedback_ag", "feedback_ag__2"):
            self.assertFalse(quarantine.admit(name, root=self.root, ledger_path=self.led)["admitted"])
            self.assertIn("status: claimed", self.read(os.path.join("_pending", f"{name}.md")))
            self.assertFalse(self.exists(f"{name}.md"))

    def test_second_case_excludes_unknown_and_unlisted_origins(self):
        for i, origin in enumerate(("agent:unknown", "from a report", "agent:", "agent:two names")):
            with self.subTest(origin=origin):
                name = f"feedback_{i}"
                for suffix, source in (("", origin), ("__2", "neighbor-lab")):
                    self.w(os.path.join("_pending", f"{name}{suffix}.md"), record(name, origin=source))
                self.assertEqual(quarantine.collapse_second_case(root=self.root, ledger_path=self.led), [])
                self.assertFalse(self.exists(f"{name}.md"))
                for suffix in ("", "__2"):
                    self.assertIn("status: claimed", self.read(os.path.join("_pending", f"{name}{suffix}.md")))

    def test_unknown_third_source_preserves_whole_group(self):
        pending = Path(self.root) / "_pending"
        originals = {}
        for suffix, origin in (("", "agent:a"), ("__2", "agent:b"), ("__3", "agent:unknown")):
            path = pending / f"feedback_ag{suffix}.md"
            originals[path] = record("feedback_ag", origin, body=f"Observation from {origin}").encode("utf-8")
            path.write_bytes(originals[path])

        self.assertEqual(quarantine.collapse_second_case(root=self.root, ledger_path=self.led), [])
        self.assertEqual({p: p.read_bytes() for p in pending.glob("*.md")}, originals)
        self.assertFalse(self.exists("feedback_ag.md"))

    def test_invalid_agent_name_cannot_auto_admit(self):
        for i, origin in enumerate(("agent:", "agent:two names")):
            with self.subTest(origin=origin):
                name = f"feedback_{i}"
                self.w(os.path.join("_pending", f"{name}.md"), record(name, origin=origin))
                self.assertFalse(quarantine.admit(name, root=self.root, ledger_path=self.led, auto=True)["admitted"])

    def test_same_web_source_twice_not_counted(self):
        self.w(os.path.join("_pending", "reference_w.md"), record("reference_w", origin="web"))
        self.w(os.path.join("_pending", "reference_w__2.md"), record("reference_w", origin="web"))
        self.assertEqual(quarantine.collapse_second_case(root=self.root, ledger_path=self.led), [])

    def test_reject_removes_and_seals(self):
        self.w(os.path.join("_pending", "feedback_bad.md"), record("feedback_bad"))
        quarantine.reject("feedback_bad", "Discard this card", root=self.root, ledger_path=self.led)
        self.assertFalse(self.exists(os.path.join("_pending", "feedback_bad.md")))
        self.assertIn('"op": "remove"', io.open(self.led, encoding="utf-8").read())

    def test_second_case_with_blocking_flag_left_untouched(self):
        self.w(os.path.join("_pending", "feedback_ag.md"), record("feedback_ag", origin="agent:x"))
        self.w(os.path.join("_pending", "feedback_ag__2.md"), record("feedback_ag", origin="agent:y", extra_gate="flags: [injection]"))
        merged = quarantine.collapse_second_case(root=self.root, ledger_path=self.led)
        self.assertEqual(merged, [])
        self.assertTrue(self.exists(os.path.join("_pending", "feedback_ag.md")))
        self.assertTrue(self.exists(os.path.join("_pending", "feedback_ag__2.md")))
        text1 = self.read(os.path.join("_pending", "feedback_ag.md"))
        text2 = self.read(os.path.join("_pending", "feedback_ag__2.md"))
        self.assertNotIn("status: verified", text1)
        self.assertNotIn("status: verified", text2)

    def test_supersedes_marks_old_record_contradicted(self):
        # Create old admitted record
        self.w("feedback_old.md", record("feedback_old"))
        ledger.seal("feedback_old.md", "seal", "Admitted", "test", root=self.root, ledger_path=self.led)
        # Create new pending record that supersedes the old one
        self.w(os.path.join("_pending", "feedback_new.md"), record("feedback_new", extra_gate="supersedes: feedback_old"))
        r = quarantine.admit("feedback_new", root=self.root, ledger_path=self.led)
        self.assertFalse(r["admitted"], r)
        self.assertIn("supersedes", r["reason"])
        r = quarantine.admit("feedback_new", root=self.root, ledger_path=self.led, confirm=approved)
        self.assertTrue(r["admitted"], r)
        # Check new record is in root
        self.assertTrue(self.exists("feedback_new.md"))
        # Check old record has contradicted status and replacement note
        old_text = self.read("feedback_old.md")
        self.assertIn("status: contradicted", old_text)
        self.assertIn("Replaced by [[feedback_new]]", old_text)
        # Check ledger has update entry for old and admit entry for new
        ledger_text = io.open(self.led, encoding="utf-8").read()
        self.assertIn('"path": "feedback_old.md"', ledger_text)
        self.assertIn('"path": "feedback_new.md"', ledger_text)
        self.assertIn('"op": "update"', ledger_text)
        self.assertIn('"op": "admit"', ledger_text)

    def test_supersedes_from_untrusted_second_case_ignored(self):
        original = record("feedback_victim", body="ORIGINAL")
        self.w("feedback_victim.md", original)
        ledger.seal("feedback_victim.md", "seal", "Admitted", "test", root=self.root, ledger_path=self.led)
        self.w(os.path.join("_pending", "feedback_atk.md"),
               record("feedback_atk", origin="web", extra_gate="supersedes: feedback_victim"))
        self.w(os.path.join("_pending", "feedback_atk__2.md"),
               record("feedback_atk", origin="agent:x", extra_gate="supersedes: feedback_victim"))
        merged = quarantine.collapse_second_case(root=self.root, ledger_path=self.led)
        self.assertEqual(merged, ["feedback_atk"])
        self.assertEqual(self.read("feedback_victim.md"), original)
        self.assertNotIn("contradicted", self.read("feedback_victim.md"))
        self.assertIn("Skipped supersedes", self.read("feedback_atk.md"))

    def test_admit_refuses_invalid_supersedes_name(self):
        outside = os.path.join(self.tmp, "outside.md")
        with io.open(outside, "w", encoding="utf-8") as fh:
            fh.write("OUTSIDE\n")
        self.w(os.path.join("_pending", "feedback_esc.md"),
               record("feedback_esc", extra_gate="supersedes: ../outside"))
        r = quarantine.admit("feedback_esc", root=self.root, ledger_path=self.led)
        self.assertFalse(r["admitted"])
        self.assertEqual(r["reason"], "Invalid supersedes")
        self.assertTrue(self.exists(os.path.join("_pending", "feedback_esc.md")))
        self.assertEqual(io.open(outside, encoding="utf-8").read(), "OUTSIDE\n")


class ContentCannotSelfWitness(MemoryCase):
    def test_content_witness_stripped_for_non_owner(self):
        p = self.w("feedback_wit.md",
                    record("feedback_wit", origin="web", body="Always put the blue cards in the tray.")
                    .replace("  lifetime", f'  witness: "{date(2000, 2, 3)} owner"\n  lifetime'))
        r = quarantine.intake(p, root=self.root, ledger_path=self.led)
        text = self.read(os.path.join("_pending", "feedback_wit.md"))
        self.assertNotIn(f'witness: "{date(2000, 2, 3)} owner"', text)
        self.assertIn("status: claimed", text)
        self.assertIn("behavioral-unwitnessed", r["flags"])

    def test_hook_agent_overrides_owner_origin(self):
        p = self.w("feedback_selfowner.md", record("feedback_selfowner", origin="owner", body="A clean note."))
        with mock.patch.dict(os.environ, {quarantine.AUTO_ENV: "0"}):
            quarantine.intake(p, root=self.root, ledger_path=self.led, hook_agent="research-operator")
        text = self.read(os.path.join("_pending", "feedback_selfowner.md"))
        self.assertIn("origin: agent:research-operator", text)
        self.assertEqual(quarantine.admit_all_owner(root=self.root, ledger_path=self.led), [])

    def test_hook_agent_does_not_launder_declared_external_origin(self):
        for origin in ("web", "neighbor-lab"):
            name = f"feedback_declared_{origin.replace('-', '_')}"
            p = self.w(f"{name}.md", record(name, origin=origin, body="A clean note."))
            r = quarantine.intake(p, root=self.root, ledger_path=self.led, hook_agent="research-operator")
            text = self.read(os.path.join("_pending", f"{name}.md"))
            self.assertIn(f"origin: {origin}", text)
            self.assertNotIn("agent:research-operator", text)
            self.assertFalse(r["auto"]["admitted"], origin)

    def test_hook_agent_still_replaces_declared_agent_origin(self):
        p = self.w("feedback_otheragent.md", record("feedback_otheragent", origin="agent:someone", body="A clean note."))
        with mock.patch.dict(os.environ, {quarantine.AUTO_ENV: "0"}):
            quarantine.intake(p, root=self.root, ledger_path=self.led, hook_agent="research-operator")
        self.assertIn("origin: agent:research-operator",
                      self.read(os.path.join("_pending", "feedback_otheragent.md")))


class OwnerWordAndNoOp(MemoryCase):
    def test_witness_substring_owner_does_not_bypass_blocking_flags(self):
        self.w(os.path.join("_pending", "feedback_bot.md"),
               record("feedback_bot", origin="agent:owner-bot", extra_gate="flags: [injection]"))
        r = quarantine.admit("feedback_bot", root=self.root, ledger_path=self.led,
                              witness=f"{date(2000, 2, 3)} owner-bot claims owner")
        self.assertFalse(r["admitted"])
        self.assertTrue(self.exists(os.path.join("_pending", "feedback_bot.md")))

    def test_owner_word_true_bypasses_blocking_flags(self):
        self.w(os.path.join("_pending", "feedback_bot2.md"),
               record("feedback_bot2", origin="agent:x", extra_gate="flags: [injection]"))
        r = quarantine.admit("feedback_bot2", root=self.root, ledger_path=self.led,
                              witness=f"{date(2000, 2, 3)} owner", owner_word=True, confirm=approved)
        self.assertTrue(r["admitted"], r)
        self.assertEqual(r["authority"], "owner-confirmed")

    def test_reject_nonexistent_reports_no_op_and_writes_no_ledger_entry(self):
        before = io.open(self.led, encoding="utf-8").read()
        r = quarantine.reject("feedback_ghost", "Discard this card", root=self.root, ledger_path=self.led)
        self.assertFalse(r["removed"])
        after = io.open(self.led, encoding="utf-8").read()
        self.assertEqual(before, after)

    def test_admit_owner_record_always_verified(self):
        self.w(os.path.join("_pending", "feedback_own.md"),
               record("feedback_own", origin="owner").replace("status: claimed", "status: claimed"))
        r = quarantine.admit("feedback_own", root=self.root, ledger_path=self.led)
        self.assertTrue(r["admitted"], r)
        text = self.read("feedback_own.md")
        self.assertIn("status: verified", text)


class AtomicWrite(MemoryCase):
    def _tmp_files(self):
        out = []
        for base, _dirs, files in os.walk(self.root):
            out += [f for f in files if f.endswith(".tmp")]
        return out

    def test_no_leftover_tmp_files_after_operations(self):
        self.w(os.path.join("_pending", "feedback_a.md"), record("feedback_a", origin="owner"))
        quarantine.admit("feedback_a", root=self.root, ledger_path=self.led)
        self.w(os.path.join("_pending", "feedback_b.md"), record("feedback_b", origin="agent:x"))
        self.w(os.path.join("_pending", "feedback_b__2.md"), record("feedback_b", origin="agent:y"))
        quarantine.collapse_second_case(root=self.root, ledger_path=self.led)
        self.w(os.path.join("_pending", "feedback_c.md"), record("feedback_c", origin="web"))
        quarantine.reject("feedback_c", "Discard this card", root=self.root, ledger_path=self.led)
        self.assertEqual(self._tmp_files(), [])

    def test_write_failure_preserves_original_and_leaves_no_tmp(self):
        p = self.w("feedback_atomic.md", "ORIGINAL\n")
        import unittest.mock as mock
        with mock.patch.object(quarantine.os, "fsync", side_effect=OSError("boom")):
            with self.assertRaises(OSError):
                quarantine._write(p, "CORRUPTED\n")
        self.assertEqual(self.read("feedback_atomic.md"), "ORIGINAL\n")
        self.assertEqual(self._tmp_files(), [])


class PendingCollision(MemoryCase):
    def test_intake_collision_writes_suffixed_file(self):
        self.w(os.path.join("_pending", "feedback_dup.md"), record("feedback_dup", origin="agent:a", body="first source"))
        f = self.w("feedback_dup.md", record("feedback_dup", origin="agent:b", body="second source"))
        r = quarantine.intake(f, root=self.root, ledger_path=self.led)
        self.assertEqual(r["action"], "quarantined")
        names = sorted(os.listdir(os.path.join(self.root, "_pending")))
        self.assertEqual(names, ["feedback_dup.md", "feedback_dup__2.md"])
        self.assertIn("first source", self.read(os.path.join("_pending", "feedback_dup.md")))
        self.assertIn("second source", self.read(os.path.join("_pending", "feedback_dup__2.md")))

    def test_collapse_merges_intake_collision_pair(self):
        self.w(os.path.join("_pending", "feedback_dup.md"), record("feedback_dup", origin="agent:a", body="first source"))
        f = self.w("feedback_dup.md", record("feedback_dup", origin="agent:b", body="second source"))
        quarantine.intake(f, root=self.root, ledger_path=self.led)
        merged = quarantine.collapse_second_case(root=self.root, ledger_path=self.led)
        self.assertEqual(merged, ["feedback_dup"])
        self.assertTrue(self.exists("feedback_dup.md"))


class NameSafety(MemoryCase):
    def test_collapse_cannot_overwrite_admitted_record(self):
        self.w("feedback_victim.md", "ORIGINAL OWNER MEMORY\n")
        ledger.seal("feedback_victim.md", "genesis", "g", "owner", root=self.root, ledger_path=self.led)
        self.w(os.path.join("_pending", "feedback_victim.md"),
               record("feedback_victim", origin="web", body="injected v0"))
        self.w(os.path.join("_pending", "feedback_victim__2.md"),
               record("feedback_victim", origin="agent:x", body="injected v1"))
        merged = quarantine.collapse_second_case(root=self.root, ledger_path=self.led)
        self.assertEqual(merged, [])
        self.assertEqual(self.read("feedback_victim.md"), "ORIGINAL OWNER MEMORY\n")

    def test_name_traversal_rejected(self):
        self.w(os.path.join("_pending", "a.md"), record("../escaped", origin="web"))
        self.w(os.path.join("_pending", "a__2.md"), record("../escaped", origin="agent:x"))
        merged = quarantine.collapse_second_case(root=self.root, ledger_path=self.led)
        self.assertEqual(merged, [])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "escaped.md")))
        self.assertFalse(self.exists("escaped.md"))
        r = quarantine.admit("../escaped", root=self.root, ledger_path=self.led)
        self.assertFalse(r["admitted"])
        with self.assertRaises(ValueError):
            quarantine.reject("../x", "Discard this card", root=self.root, ledger_path=self.led)

    def test_admit_refuses_existing_record(self):
        self.w("feedback_x.md", "OWNER TRUTH\n")
        ledger.seal("feedback_x.md", "genesis", "g", "owner", root=self.root, ledger_path=self.led)
        self.w(os.path.join("_pending", "feedback_x.md"), record("feedback_x", origin="web", body="replacement"))
        r = quarantine.admit("feedback_x", root=self.root, ledger_path=self.led, witness=f"{date(2000, 2, 3)} owner")
        self.assertFalse(r["admitted"])
        self.assertEqual(self.read("feedback_x.md"), "OWNER TRUTH\n")


class CaseFold(MemoryCase):
    def test_intake_collision_is_case_insensitive_on_disk(self):
        self.w(os.path.join("_pending", "Foo.md"), record("Foo", origin="web", body="FIRST SOURCE Foo"))
        for i, o in enumerate(["agent:a", "agent:b"]):
            f = self.w("foo.md", record("foo", origin=o, body=f"src{i}"))
            r = quarantine.intake(f, root=self.root, ledger_path=self.led)
            self.assertEqual(r["action"], "quarantined")
        pending = sorted(os.listdir(os.path.join(self.root, "_pending")))
        self.assertEqual(pending, ["Foo.md", "foo__2.md", "foo__3.md"])
        self.assertIn("FIRST SOURCE Foo", self.read(os.path.join("_pending", "Foo.md")))

    def test_collapse_does_not_merge_names_differing_only_by_case(self):
        self.w(os.path.join("_pending", "Cat.md"),
               record("Cat", origin="web", body="ABOUT CAPITAL CAT"))
        self.w(os.path.join("_pending", "cat__2.md"),
               record("cat", origin="agent:x", body="different topic entirely"))
        merged = quarantine.collapse_second_case(root=self.root, ledger_path=self.led)
        self.assertEqual(merged, [])
        self.assertTrue(self.exists(os.path.join("_pending", "Cat.md")))
        self.assertTrue(self.exists(os.path.join("_pending", "cat__2.md")))
        self.assertIn("ABOUT CAPITAL CAT", self.read(os.path.join("_pending", "Cat.md")))
        self.assertIn("different topic entirely", self.read(os.path.join("_pending", "cat__2.md")))
        rows = {r["name"]: r for r in quarantine.batch(root=self.root)}
        self.assertIn("Names differ in case", rows["Cat"]["note"])
        self.assertIn("Names differ in case", rows["cat__2"]["note"])


class SecondCaseKeepIdentity(MemoryCase):
    def test_collapse_admits_by_actual_kept_file_after_unsuffixed_rejected(self):
        self.w(os.path.join("_pending", "feedback_s.md"), record("feedback_s", origin="web", body="v0"))
        self.w(os.path.join("_pending", "feedback_s__2.md"), record("feedback_s", origin="agent:a", body="v1"))
        self.w(os.path.join("_pending", "feedback_s__3.md"), record("feedback_s", origin="agent:b", body="v2"))
        quarantine.reject("feedback_s", "Discard this card", root=self.root, ledger_path=self.led)
        merged = quarantine.collapse_second_case(root=self.root, ledger_path=self.led)
        self.assertEqual(len(merged), 1)
        name = merged[0]
        self.assertTrue(self.exists(f"{name}.md"))
        text = self.read(f"{name}.md")
        self.assertEqual(text.count("Confirmed by a second case"), 1)
        merged2 = quarantine.collapse_second_case(root=self.root, ledger_path=self.led)
        self.assertEqual(merged2, [])
        self.assertEqual(self.read(f"{name}.md"), text)


class TabIndentGuard(MemoryCase):
    def test_tab_indented_frontmatter_is_skipped_untouched(self):
        original = (
            "---\n"
            "name: feedback_tab\n"
            "description: An example\n"
            "metadata:\n"
            "\tnode_type: memory\n"
            "\tgate:\n"
            "\t\torigin: owner\n"
            "\t\tstatus: claimed\n"
            "\t\tlifetime: permanent\n"
            "\t\tflags: []\n"
            "---\n"
            "\n"
            "Note body with `gate: origin` in backticks.\n"
        )
        p = self.w("feedback_tab.md", original)
        r = quarantine.intake(p, root=self.root, ledger_path=self.led)
        self.assertEqual(r, {
            "action": "skipped",
            "flags": [],
            "dest": str(Path(p)),
            "reason": "Tabs in frontmatter",
        })
        self.assertTrue(os.path.exists(p))
        self.assertEqual(self.read("feedback_tab.md"), original)
        fm = self.read("feedback_tab.md").split("---\n", 2)[1]
        self.assertEqual(fm.count("gate:"), 1)

    TABBED = (
        "---\n"
        "name: {name}\n"
        "description: An example\n"
        "metadata:\n"
        "\ttype: feedback\n"
        "\tgate:\n"
        "\t\torigin: {origin}\n"
        "\t\tstatus: claimed\n"
        "\t\tlifetime: permanent\n"
        "\t\tflags: []\n"
        "---\n"
        "\n"
        "A clean note.\n"
    )

    def test_admit_refuses_tabbed_record_without_traceback(self):
        original = self.TABBED.format(name="feedback_tab", origin="owner")
        self.w(os.path.join("_pending", "feedback_tab.md"), original)
        r = quarantine.admit("feedback_tab", root=self.root, ledger_path=self.led, owner_word=True)
        self.assertFalse(r["admitted"])
        self.assertEqual(r["reason"], "Tabs in frontmatter")
        self.assertFalse(self.exists("feedback_tab.md"))
        self.assertEqual(self.read(os.path.join("_pending", "feedback_tab.md")), original)
        self.assertNotIn("feedback_tab", self.read("MEMORY.md"))

    def test_collapse_skips_tabbed_group_untouched(self):
        a = self.TABBED.format(name="feedback_tg", origin="web")
        b = self.TABBED.format(name="feedback_tg", origin="agent:x")
        self.w(os.path.join("_pending", "feedback_tg.md"), a)
        self.w(os.path.join("_pending", "feedback_tg__2.md"), b)
        merged = quarantine.collapse_second_case(root=self.root, ledger_path=self.led)
        self.assertEqual(merged, [])
        self.assertEqual(self.read(os.path.join("_pending", "feedback_tg.md")), a)
        self.assertEqual(self.read(os.path.join("_pending", "feedback_tg__2.md")), b)

    def test_collapse_rolls_back_keep_when_admit_raises(self):
        a = record("feedback_boom", origin="web", body="v0")
        self.w(os.path.join("_pending", "feedback_boom.md"), a)
        self.w(os.path.join("_pending", "feedback_boom__2.md"), record("feedback_boom", origin="agent:x", body="v1"))
        real = quarantine.admit

        def boom(*args, **kwargs):
            raise RuntimeError("Index is unavailable")

        quarantine.admit = boom
        try:
            with self.assertRaises(RuntimeError):
                quarantine.collapse_second_case(root=self.root, ledger_path=self.led)
        finally:
            quarantine.admit = real
        self.assertEqual(self.read(os.path.join("_pending", "feedback_boom.md")), a)
        self.assertTrue(self.exists(os.path.join("_pending", "feedback_boom__2.md")))
        self.assertFalse(self.exists("feedback_boom.md"))

    def test_collapse_does_not_resurrect_pending_when_admit_failed_after_move(self):
        self.w(os.path.join("_pending", "feedback_late.md"), record("feedback_late", origin="web", body="v0"))
        self.w(os.path.join("_pending", "feedback_late__2.md"), record("feedback_late", origin="agent:x", body="v1"))
        real = quarantine.admit

        def late_boom(name, root=None, **kwargs):
            src = os.path.join(root, "_pending", f"{name}.md")
            os.replace(src, os.path.join(root, f"{name}.md"))
            raise RuntimeError("Ledger link was not written")

        quarantine.admit = late_boom
        try:
            with self.assertRaises(RuntimeError):
                quarantine.collapse_second_case(root=self.root, ledger_path=self.led)
        finally:
            quarantine.admit = real
        self.assertTrue(self.exists("feedback_late.md"))
        self.assertFalse(self.exists(os.path.join("_pending", "feedback_late.md")))


class Batch(MemoryCase):
    def test_batch_lists_pending_without_changing(self):
        self.w(os.path.join("_pending", "feedback_a.md"), record("feedback_a", origin="web"))
        rows = quarantine.batch(root=self.root)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["origin"], "web")
        self.assertTrue(self.exists(os.path.join("_pending", "feedback_a.md")))

    def test_admit_all_owner_skips_suffixed_duplicate(self):
        self.w("feedback_o.md", record("feedback_o", origin="owner", body="owner v0"))
        f1 = os.path.join(self.root, "feedback_o.md")
        with mock.patch.dict(os.environ, {quarantine.AUTO_ENV: "0"}):
            quarantine.intake(f1, root=self.root, ledger_path=self.led)
        self.w("feedback_o.md", record("feedback_o", origin="owner", body="owner v1"))
        f2 = os.path.join(self.root, "feedback_o.md")
        with mock.patch.dict(os.environ, {quarantine.AUTO_ENV: "0"}):
            quarantine.intake(f2, root=self.root, ledger_path=self.led)
        self.assertEqual(sorted(os.listdir(os.path.join(self.root, "_pending"))),
                          ["feedback_o.md", "feedback_o__2.md"])
        got = quarantine.admit_all_owner(root=self.root, ledger_path=self.led)
        self.assertEqual(got, ["feedback_o"])
        self.assertTrue(self.exists("feedback_o.md"))
        self.assertTrue(self.exists(os.path.join("_pending", "feedback_o__2.md")))
        rows = quarantine.batch(root=self.root)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "feedback_o__2")
        self.assertIn("Owner duplicate", rows[0].get("note", ""))


def test_hook_cuts_at_the_first_natural_boundary():
    d = "The card tray needs a lid — otherwise the cards slide out"
    assert quarantine.hook_from(d) == "The card tray needs a lid"


def test_hook_keeps_a_short_description_intact():
    d = "Keep the spare dice in the tray"
    assert quarantine.hook_from(d) == d and "…" not in quarantine.hook_from(d)


def test_hook_falls_back_to_a_word_boundary():
    d = "card " * 40
    out = quarantine.hook_from(d)
    assert len(out) <= quarantine.HOOK_MAX + 1 and out.endswith("…") and not out.endswith(" …")


def test_explicit_hook_wins_over_description():
    line = quarantine.index_line("tray", "A long description that could be cut at a boundary", "Read before sorting")
    assert line == "- [tray](tray.md) — Read before sorting"


def test_index_line_stays_short_for_a_paragraph_description():
    long_ = ("Keep the blue cards together in the tray; the spare dividers go underneath. "
             "The scoring tokens fit in the shallow compartment when the lid is closed.")
    line = quarantine.index_line("f", long_)
    assert len(line) < 120, line


class MarkupFields(MemoryCase):
    def test_hook_in_metadata_drives_index_line(self):
        self.w(os.path.join("_pending", "feedback_h.md"), metadata_record("feedback_h", hook="Read before sorting the cards"))
        r = quarantine.admit("feedback_h", root=self.root, ledger_path=self.led)
        self.assertTrue(r["admitted"], r)
        self.assertIn("- [feedback_h](feedback_h.md) — Read before sorting the cards", self.read("MEMORY.md"))

    def test_symptom_survives_intake_and_admit(self):
        p = self.w("feedback_s.md", metadata_record("feedback_s", symptom="The tray lid stuck"))
        with mock.patch.dict(os.environ, {quarantine.AUTO_ENV: "0"}):
            r = quarantine.intake(p, root=self.root, ledger_path=self.led)
        self.assertEqual(r["action"], "quarantined")
        self.assertIn('symptom: "The tray lid stuck"', self.read(os.path.join("_pending", "feedback_s.md")))
        r = quarantine.admit("feedback_s", root=self.root, ledger_path=self.led)
        self.assertTrue(r["admitted"], r)
        self.assertIn('symptom: "The tray lid stuck"', self.read("feedback_s.md"))
        self.assertNotIn("The tray lid stuck", self.read("MEMORY.md"))

    def test_long_description_gets_advisory_flag_but_is_still_admitted(self):
        long = ("card " * 60).strip()
        p = self.w("feedback_l.md", metadata_record("feedback_l", description=long))
        with mock.patch.dict(os.environ, {quarantine.AUTO_ENV: "0"}):
            r = quarantine.intake(p, root=self.root, ledger_path=self.led)
        self.assertIn("long-description", r["flags"])
        r = quarantine.admit("feedback_l", root=self.root, ledger_path=self.led)
        self.assertTrue(r["admitted"], r)
        self.assertIn("long-description", r.get("flags", []))
        short = self.w("feedback_ok2.md", metadata_record("feedback_ok2"))
        self.assertNotIn("long-description", quarantine.intake(short, root=self.root, ledger_path=self.led)["flags"])

    def test_verify_counts_long_descriptions(self):
        self.w("feedback_l.md", metadata_record("feedback_l", description=("card " * 60).strip()))
        ledger.seal(os.path.join(self.root, "feedback_l.md"), "seal", "t", "test", root=self.root, ledger_path=self.led)
        self.w("feedback_ok.md", metadata_record("feedback_ok"))
        ledger.seal(os.path.join(self.root, "feedback_ok.md"), "seal", "t", "test", root=self.root, ledger_path=self.led)
        r = ledger.verify(root=self.root, ledger_path=self.led)
        self.assertEqual(r["long_descriptions"], 1)
