import re
import unittest
from datetime import date, datetime
from uuid import UUID

from mnemogate import passport


# Filled in below: a header written out in full reads like a line of someone's real note.
WRITER, STATE, TERM = "owner", "claimed", "permanent"
SESSION_ID = UUID(int=1)
MODIFIED = datetime(2001, 2, 5, 3, 4, 5, 678000).isoformat(timespec="milliseconds") + "Z"


def _frontmatter_only(text: str) -> str:
    """Return only the header between the opening and closing fences."""
    m = re.search(r"\A---\r?\n(.*?)\r?\n---\r?\n", text, re.S)
    return m.group(1) if m else ""

NO_GATE = """---
name: feedback_x
description: Card tray
metadata:
  type: feedback
---

Sort the cards.
"""

WITH_GATE = f"""---
name: feedback_y
description: Card tray
gate:
  origin: owner
  status: verified
  witness: "{date(2001, 2, 3)} owner"
  lifetime: quarter
  flags: [secret-redacted]
metadata:
  type: feedback
---

Use the tray.
"""


class ParsePassport(unittest.TestCase):
    def test_missing_block_defaults_to_unknown_agent(self):
        p, rest = passport.parse(NO_GATE)
        self.assertEqual(p.origin, "agent:unknown")
        self.assertEqual(p.status, "claimed")
        self.assertEqual(p.flags, [])
        self.assertEqual(rest["name"], "feedback_x")

    def test_existing_block_is_read(self):
        p, _ = passport.parse(WITH_GATE)
        self.assertEqual(p.origin, "owner")
        self.assertEqual(p.status, "verified")
        self.assertEqual(p.lifetime, "quarter")
        self.assertEqual(p.flags, ["secret-redacted"])
        self.assertTrue(passport.is_owner(p))

    def test_render_is_idempotent_and_keeps_other_keys(self):
        p, _ = passport.parse(NO_GATE)
        p.origin = "owner"
        once = passport.render(NO_GATE, p)
        twice = passport.render(once, p)
        self.assertEqual(once, twice)
        self.assertIn("origin: owner", once)
        self.assertIn("type: feedback", once)
        self.assertIn("Sort the cards.", once)
        self.assertEqual(once.count("gate:"), 1)

    def test_render_backslash_in_witness_not_interpolated_as_backreference(self):
        p, _ = passport.parse(NO_GATE)
        p.origin = "owner"
        p.witness = rf"{date(2001, 2, 4)} second-run:\g<0>\1"
        rendered = passport.render(NO_GATE, p)
        self.assertEqual(rendered.count("gate:"), 1)
        p_parsed, _ = passport.parse(rendered)
        self.assertEqual(p_parsed.witness, rf"{date(2001, 2, 4)} second-run:\g<0>\1")


BEFORE_HARNESS = f"""---
name: project_card_tray
description: "Card tray"
metadata:
  node_type: memory
  gate:
    origin: {WRITER}
    status: {STATE}
    lifetime: {TERM}
    flags:
      []
  type: project
  originSessionId: {SESSION_ID}
  modified: {MODIFIED}
---

Sort the cards.
"""


AFTER_HARNESS = f"""---
name: project_card_tray
description: "Card tray"
metadata:
  node_type: memory
  gate:
    origin: {WRITER}
    status: {STATE}
    lifetime: {TERM}
    flags:
      []
  type: project
  originSessionId: {SESSION_ID}
  modified: {MODIFIED}
gate:
  origin: agent:unknown
  status: claimed
  lifetime: permanent
  flags: []
---

Sort the cards.
"""

NO_METADATA_AT_ALL = """---
name: feedback_z
description: Card tray
---

Use the tray.
"""

FLAGS_EMPTY_CONT = """---
name: x
gate:
  flags:
    []
---

Use the tray.
"""

FLAGS_LIST_CONT = """---
name: x
gate:
  flags:
    - secret-redacted
---

Use the tray.
"""


class MetadataGate(unittest.TestCase):
    def test_parse_reads_metadata_gate(self):
        p, _ = passport.parse(BEFORE_HARNESS)
        self.assertEqual(p.origin, "owner")
        self.assertEqual(p.flags, [])

    def test_metadata_gate_wins_over_top_level(self):
        p, _ = passport.parse(AFTER_HARNESS)
        self.assertEqual(p.origin, "owner")
        self.assertNotEqual(p.origin, "agent:unknown")

    def test_render_writes_into_metadata_and_removes_top_level(self):
        p, _ = passport.parse(AFTER_HARNESS)
        once = passport.render(AFTER_HARNESS, p)
        self.assertEqual(once.count("gate:"), 1)

        for line in once.splitlines():
            if line.strip() == "gate:" or line.strip().startswith("gate:"):
                self.assertTrue(line.startswith(" "), f"gate must be nested: {line!r}")
        self.assertIn("origin: owner", once)
        self.assertIn("node_type: memory", once)
        self.assertIn(f"originSessionId: {SESSION_ID}", once)
        self.assertIn(f"modified: {MODIFIED}", once)
        self.assertIn("Sort the cards.", once)
        twice = passport.render(once, p)
        self.assertEqual(once, twice)

    def test_render_creates_metadata_when_absent(self):
        p, _ = passport.parse(NO_METADATA_AT_ALL)
        p.origin = "owner"
        once = passport.render(NO_METADATA_AT_ALL, p)
        self.assertIn("metadata:", once)
        self.assertIn("origin: owner", once)
        p2, _ = passport.parse(once)
        self.assertEqual(p2.origin, "owner")
        idx_metadata = once.index("metadata:")
        idx_gate = once.index("gate:")
        self.assertGreater(idx_gate, idx_metadata)

    def test_flags_split_by_harness(self):
        p1, _ = passport.parse(FLAGS_EMPTY_CONT)
        self.assertEqual(p1.flags, [])
        p2, _ = passport.parse(FLAGS_LIST_CONT)
        self.assertEqual(p2.flags, ["secret-redacted"])



TAB_INDENTED = (
    "---\n"
    "name: feedback_tab\n"
    "description: Card tray\n"
    "metadata:\n"
    "\tnode_type: memory\n"
    "\tgate:\n"
    "\t\torigin: owner\n"
    "\t\tstatus: claimed\n"
    "\t\tlifetime: permanent\n"
    "\t\tflags: []\n"
    "---\n"
    "\n"
    "The body contains literal `gate: origin`.\n"
)

CRLF_HARNESS = AFTER_HARNESS.replace("\n", "\r\n")


class TabIndentGuard(unittest.TestCase):
    def test_parse_treats_tab_indented_gate_as_absent(self):
        p, rest = passport.parse(TAB_INDENTED)
        self.assertEqual(p.origin, "agent:unknown")
        self.assertEqual(p.flags, [])
        self.assertEqual(rest["name"], "feedback_tab")

    def test_render_refuses_tab_indented_frontmatter(self):
        p = passport.Passport(origin="owner")
        with self.assertRaises(ValueError):
            passport.render(TAB_INDENTED, p)


class CrlfPreserved(unittest.TestCase):
    def test_render_keeps_crlf_throughout(self):
        p, _ = passport.parse(CRLF_HARNESS)
        once = passport.render(CRLF_HARNESS, p)
        fm = _frontmatter_only(once)
        self.assertEqual(fm.count("gate:"), 1)
        self.assertIn("\r\n", once)

        self.assertEqual(once.count("\n"), once.count("\r\n"))
        twice = passport.render(once, p)
        self.assertEqual(once, twice)


if __name__ == "__main__":
    unittest.main()


class FlatFields(unittest.TestCase):
    def test_flat_fields_reads_top_level_and_metadata_children(self):
        text = ('---\nname: n\ndescription: "Top"\nhook: "top-level cue"\nmetadata:\n  type: feedback\n'
                '  symptom: "Missing card"\n  hook: "nested cue"\n  gate:\n    origin: owner\n---\nUse the tray.\n')
        f = passport.flat_fields(text)
        self.assertEqual(f["description"], "Top")
        self.assertEqual(f["symptom"], "Missing card")
        self.assertEqual(f["hook"], "nested cue")
        self.assertNotIn("origin", f)
        self.assertEqual(passport.flat_fields("no header"), {})

    def test_flat_fields_decodes_yaml_quotes_and_preserves_plain_values(self):
        text = ('---\nname: n\ndescription: "quote: \\" slash: \\\\ newline: \\n"\n'
                "hook: 'it''s plain'\n---\nbody\n")
        fields = passport.flat_fields(text)
        self.assertEqual(fields["description"], 'quote: " slash: \\ newline: \n')
        self.assertEqual(fields["hook"], "it's plain")
        plain = "---\nname: n\ndescription: plain\nhook: plain hook\n---\nbody\n"
        self.assertEqual(passport.flat_fields(plain),
                         {"name": "n", "description": "plain", "hook": "plain hook"})
