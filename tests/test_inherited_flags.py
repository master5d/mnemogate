"""Rechecking a note keeps inherited flags visible until they are resolved."""
import json
import os
import unittest
from pathlib import Path
from unittest import mock

from mnemogate import passport, quarantine, session_ok

from .helpers import Copy, MemoryCase, cli, index_text
CLEAN = "The game board fits in the box."
WITH_EMAIL = "Questions about the game go to " + "cards" + "@example.invalid."


def pending(name, flags, body, description="Example description", origin="agent:tester"):
    return (f"---\nname: {name}\ndescription: \"{description}\"\nmetadata:\n  type: feedback\n  gate:\n"
            f"    origin: {origin}\n    status: claimed\n    lifetime: permanent\n"
            f"    flags: [{', '.join(flags)}]\n---\n\n{body}\n")


class InheritedFlags(MemoryCase):
    def setUp(self):
        super().setUp()
        env = mock.patch.dict(os.environ, {quarantine.AUTO_ENV: "1"})
        env.start()
        self.addCleanup(env.stop)

    def check(self, name, text):
        p = self.w(f"_pending/{name}.md", text)
        return quarantine.intake(p, root=self.root, ledger_path=self.led)

    def test_header_flag_without_cause_in_text_is_reported_inherited(self):
        r = self.check("feedback_stale", pending("feedback_stale", ["identifier"], CLEAN))
        self.assertEqual(r["inherited"], ["identifier"])

    def test_semantics_unchanged_flag_stays_and_record_is_held(self):
        r = self.check("feedback_stale2", pending("feedback_stale2", ["identifier"], CLEAN))
        self.assertIn("identifier", r["flags"])
        self.assertFalse(r["auto"]["admitted"], r)
        self.assertTrue(self.exists("_pending/feedback_stale2.md"))
        self.assertIn("identifier", passport.parse(self.read("_pending/feedback_stale2.md"))[0].flags)

    def test_flag_still_found_in_text_is_not_inherited(self):
        r = self.check("feedback_live", pending("feedback_live", ["identifier"], WITH_EMAIL))
        self.assertEqual(r["inherited"], [])
        self.assertIn("identifier", r["flags"])

    def test_clean_header_recomputes_and_admits(self):
        r = self.check("feedback_fresh", pending("feedback_fresh", [], CLEAN))
        self.assertEqual(r["inherited"], [])
        self.assertTrue(r["auto"]["admitted"], r)

    def test_long_description_inherited_only_when_description_is_short_now(self):
        short = self.check("feedback_desc_short", pending("feedback_desc_short", ["long-description"], CLEAN))
        self.assertEqual(short["inherited"], ["long-description"])
        long_ = self.check("feedback_desc_long", pending("feedback_desc_long", ["long-description"], CLEAN,
                                                         description="x" * (quarantine.DESC_MAX + 1)))
        self.assertEqual(long_["inherited"], [])

    def test_passport_inherited_is_not_rendered_into_header(self):
        text = pending("feedback_render", ["identifier"], CLEAN)
        _, pp = passport.detect_all("mem/feedback_render.md", text, passport.parse(text)[0])
        self.assertEqual(pp.inherited, ["identifier"])
        self.assertNotIn("inherited", passport.render(text, pp))


class Hint(unittest.TestCase):
    def test_empty_when_nothing_inherited(self):
        self.assertEqual(quarantine.inherited_hint([]), "")
        self.assertEqual(quarantine.inherited_hint(None), "")

    def test_names_flags_and_both_ways_out(self):
        hint = quarantine.inherited_hint(["identifier"])
        self.assertIn("identifier", hint)
        self.assertIn("inherited from frontmatter", hint)
        self.assertIn("`flags: []`", hint)
        self.assertIn(session_ok.approval_word(), hint)

    def test_hint_uses_the_session_approval_word(self):
        with mock.patch.object(session_ok, "approval_word", return_value="approve"):
            hint = quarantine.inherited_hint(["identifier"])
        self.assertIn("approve <name>", hint)


class HookMessage(unittest.TestCase):
    def setUp(self):
        import tempfile

        folder = tempfile.TemporaryDirectory(prefix="inherited-flags-")
        self.addCleanup(folder.cleanup)
        self.copy = Copy(Path(folder.name), "mnemogate")
        (self.copy.root / "MEMORY.md").write_text(index_text(), encoding="utf-8")
        self.copy.env["MNEMOGATE_AUTO_ADMIT"] = "1"

    def run_check(self, rel, text):
        path = self.copy.root / rel
        path.write_text(text, encoding="utf-8")
        result = cli(self.copy, "check", code=0, event={"tool_input": {"file_path": str(path)}})
        return " ".join(json.loads(line)["systemMessage"] for line in result.stdout.splitlines() if line.strip())

    def test_message_explains_inherited_flag(self):
        msg = self.run_check("_pending/feedback_msg.md", pending("feedback_msg", ["identifier"], CLEAN))
        self.assertIn("inherited from frontmatter", msg)
        self.assertIn("identifier", msg)

    def test_message_silent_about_inheritance_for_clean_record(self):
        msg = self.run_check("_pending/feedback_msg_ok.md", pending("feedback_msg_ok", [], CLEAN))
        self.assertNotIn("inherited", msg)
