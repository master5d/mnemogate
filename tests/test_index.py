"""Render and validate index entries from note fields."""
import io, json, os, tempfile, time, unittest
from contextlib import redirect_stderr
from datetime import date
from pathlib import Path
from mnemogate import cli, index as ix, ledger, quarantine
from mnemogate.names import NAME

from .helpers import Copy, cli as run_cli



def note(name, type_="feedback", description="Card sorting", hook="", extra_meta=""):
    h = f'\n  hook: "{hook}"' if hook else ""
    return f"""---
name: {name}
description: "{description}"
metadata:
  type: {type_}{h}{extra_meta}
  gate:
    origin: owner
    status: verified
    witness: "{date(2001, 9, 1)} owner"
    lifetime: permanent
    flags: []
---

Use the tray for {name}.
"""


USER = ix.DEFAULT_SECTION["user"]
FEEDBACK = ix.DEFAULT_SECTION["feedback"]
PROJECT = ix.DEFAULT_SECTION["project"]
SAMPLE_FEEDBACK, SAMPLE_REFERENCE = json.loads(
    Path(__file__).with_name("russian_samples.json").read_text(encoding="utf-8")
)["example_index_headings"]

INDEX = f"""# Memory Index

> See the card guide.

{USER}
- [profile](user_card_player.md) — who plays · [players](user_card_guests.md) — who to invite

{FEEDBACK}
- [sort_by_suit](feedback_sort_by_suit.md) — sort by suit
> See the box guide in MEMORY-box.md
- [feedback_old_lesson](feedback_old_lesson.md) — Read before sorting cards

{PROJECT}
- [card_tray](project_card_tray.md) — Card tray
"""

TOPIC = """# Card box

> Read before packing cards.

## Box guide
- [feedback_box_lesson](feedback_box_lesson.md) — packing tip
- [feedback_old_lesson](feedback_old_lesson.md) — duplicate from the active index
"""


class Base(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory(prefix="index-")
        self.tmp = self._td.name
        self.root = os.path.join(self.tmp, "memory")
        os.makedirs(os.path.join(self.root, "_pending"))
        self.led = os.path.join(self.tmp, "ledger.jsonl")
        self.tpl = os.path.join(self.root, ix.TEMPLATE_NAME)
        self.keeps = os.path.join(self.tmp, "keeps.jsonl")
        self.w("MEMORY.md", INDEX)
        self.w("MEMORY-box.md", TOPIC)
        self.w("user_card_player.md", note("user_card_player", "user"))
        self.w("user_card_guests.md", note("user_card_guests", "user"))
        self.w("feedback_sort_by_suit.md", note("feedback_sort_by_suit"))
        self.w("feedback_old_lesson.md", note("feedback_old_lesson", hook="old header cue"))
        self.w("project_card_tray.md", note("project_card_tray", "project"))
        self.w("feedback_box_lesson.md", note("feedback_box_lesson"))
        ledger.genesis(root=self.root, ledger_path=self.led)

    def cli(self, *args):
        copy = Copy(Path(self.tmp) / "package", "mnemogate", root=Path(self.root), ledger=Path(self.led))
        return run_cli(copy, *args)

    def tearDown(self):
        self._td.cleanup()

    def w(self, rel, text):
        p = os.path.join(self.root, rel)
        with io.open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        return p

    def read(self, rel):
        return io.open(os.path.join(self.root, rel), encoding="utf-8").read()


class Parse(unittest.TestCase):
    def test_split_segments_packed_and_static(self):
        segs = ix.split_segments("- [a](a.md) — x · [b](b.md) — y · z")
        self.assertEqual([s["kind"] for s in segs], ["static"])
        segs = ix.split_segments("- [a](a.md) — x · [b](b.md)")
        self.assertEqual([(s["file"], s["label"], s["text"]) for s in segs], [("a.md", "a", "x"), ("b.md", "b", "")])

    def test_parse_index_header_sections_and_static(self):
        p = ix.parse_index(INDEX)
        self.assertEqual(p["header"], ["# Memory Index", "", "> See the card guide."])
        self.assertEqual([s["title"] for s in p["sections"]], [USER, FEEDBACK, PROJECT])
        fb = p["sections"][1]["items"]
        self.assertEqual([i["kind"] for i in fb], ["note", "static", "note"])

        configured = ix.parse_index(INDEX.replace(FEEDBACK, SAMPLE_FEEDBACK).replace(PROJECT, SAMPLE_REFERENCE))
        self.assertEqual([s["title"] for s in configured["sections"]], [USER, SAMPLE_FEEDBACK, SAMPLE_REFERENCE])
        self.assertEqual(configured["sections"][1]["items"], fb)

    def test_set_fields_under_metadata_and_removes_top_level_copy(self):
        text = '---\nname: n\nhook: "top-level"\nmetadata:\n  type: feedback\n  hook: "old cue"\n---\nUse the tray.\n'
        out = ix.set_fields(text, {"index": "hot", "hook": "new cue"})
        self.assertNotIn('hook: "top-level"', out)
        self.assertNotIn('hook: "old cue"', out)
        self.assertIn('metadata:\n  index: "hot"\n  hook: "new cue"\n  type: feedback\n', out)
        self.assertTrue(out.endswith("---\nUse the tray.\n"))
        self.assertEqual(ix.get_fields(out)["hook"], "new cue")
        crlf = text.replace("\n", "\r\n")
        self.assertIn("\r\n", ix.set_fields(crlf, {"index": "hot"}))
        self.assertTrue(ix.set_fields("No header\n", {"index": "hot"}).startswith('---\nmetadata:\n  index: "hot"\n---\n'))


class Migrate(Base):
    def test_migrate_marks_notes_renders_and_checks_zero_drift(self):
        r = ix.migrate(root=self.root, template_path=self.tpl, ledger_path=self.led)
        self.assertEqual(r["notes"], 6)
        self.assertEqual([d[0] for d in r["duplicates"]], ["feedback_old_lesson.md"])
        f = ix.get_fields(self.read("user_card_guests.md"))
        self.assertEqual((f["index"], f["section"], f["pos"], f["label"], f["hook"]), ("hot", USER, "2", "players", "who to invite"))
        self.assertEqual(ix.get_fields(self.read("feedback_old_lesson.md"))["hook"], "Read before sorting cards")
        self.assertEqual(ix.get_fields(self.read("feedback_box_lesson.md"))["index"], "topic:box")
        idx = self.read("MEMORY.md")
        self.assertIn("- [profile](user_card_player.md) — who plays\n- [players](user_card_guests.md) — who to invite\n", idx)
        self.assertIn("- [sort_by_suit](feedback_sort_by_suit.md) — sort by suit\n> See the box guide in MEMORY-box.md\n- [feedback_old_lesson]", idx)
        self.assertIn(f"> See the card guide.\n\n{USER}", idx)
        box = self.read("MEMORY-box.md")
        self.assertIn("- [feedback_old_lesson](feedback_old_lesson.md) — duplicate from the active index", box)
        ck = ix.check(root=self.root, template_path=self.tpl)
        self.assertEqual(ck["drift_total"], 0)
        self.assertEqual(ledger.verify(root=self.root, ledger_path=self.led)["changed"], [])
        template = json.load(open(self.tpl, encoding="utf-8"))
        self.assertEqual(template["files"]["MEMORY-box.md"]["index"], "topic:box")

    def test_check_names_hand_edits_and_render_restores(self):
        ix.migrate(root=self.root, template_path=self.tpl, ledger_path=self.led)
        self.w("MEMORY.md", self.read("MEMORY.md").replace("who plays", "who deals") + "- [x](x.md) — manual edit\n")
        ck = ix.check(root=self.root, template_path=self.tpl)
        self.assertEqual(ck["drift_total"], 2)
        self.assertGreater(ck["files"]["MEMORY.md"]["units"], 0)
        changed = ix.write_all(Path(self.root), ix.load_template(self.tpl), self.led)
        self.assertEqual(changed, ["MEMORY.md"])
        self.assertEqual(ix.check(root=self.root, template_path=self.tpl)["drift_total"], 0)

    def test_field_change_moves_line_between_files(self):
        ix.migrate(root=self.root, template_path=self.tpl, ledger_path=self.led)
        t = self.read("feedback_sort_by_suit.md")
        self.w("feedback_sort_by_suit.md", ix.set_fields(t, {"index": "topic:box", "section": "## Box guide", "pos": "9"}))
        ix.write_all(Path(self.root), ix.load_template(self.tpl), self.led)
        self.assertNotIn("sort_by_suit", self.read("MEMORY.md"))
        self.assertIn("- [sort_by_suit](feedback_sort_by_suit.md) — sort by suit", self.read("MEMORY-box.md"))


class Admit(Base):
    def test_admit_places_new_record_by_type_and_renders(self):
        ix.migrate(root=self.root, template_path=self.tpl, ledger_path=self.led)
        self.w(os.path.join("_pending", "project_new.md"), note("project_new", "project", hook="Open when setting up the game"))
        r = quarantine.admit("project_new", root=self.root, ledger_path=self.led)
        self.assertTrue(r["admitted"], r)
        f = ix.get_fields(self.read("project_new.md"))
        self.assertEqual((f["index"], f["section"], f["pos"]), ("hot", PROJECT, "2"))
        idx = self.read("MEMORY.md")
        self.assertIn(f"{PROJECT}\n- [card_tray](project_card_tray.md) — Card tray\n- [project_new](project_new.md) — Open when setting up the game\n", idx)
        self.assertEqual(ix.check(root=self.root, template_path=self.tpl)["drift_total"], 0)


class Orphans(Base):
    """Report notes that cannot be placed in the index."""

    def setUp(self):
        super().setUp()
        ix.migrate(root=self.root, template_path=self.tpl, ledger_path=self.led)
        self.rec = "feedback_sort_by_suit.md"

    def strand(self):
        """Move the note without changing its section."""
        self.w(self.rec, ix.set_fields(self.read(self.rec), {"index": "topic:box"}))

    def orphans(self):
        return ix.orphans(Path(self.root), ix.load_template(self.tpl))

    def render_open(self):
        with redirect_stderr(io.StringIO()):
            return ix.write_all(Path(self.root), ix.load_template(self.tpl), self.led)


    def test_a_valid_move_has_no_orphans_and_strict_render_passes(self):
        self.w(self.rec, ix.set_fields(self.read(self.rec), {"index": "topic:box", "section": "## Box guide", "pos": "9"}))
        self.assertEqual(self.orphans(), [])
        ix.write_all(Path(self.root), ix.load_template(self.tpl), self.led, strict=True)
        self.assertIn("sort_by_suit", self.read("MEMORY-box.md"))

    def test_a_section_missing_in_the_target_file_names_the_record(self):
        self.strand()
        rows = self.orphans()
        self.assertEqual([r["file"] for r in rows], [self.rec])
        self.assertIn("MEMORY-box.md", rows[0]["reason"])
        self.assertIn("Section", rows[0]["reason"])

    def test_check_sees_the_loss_that_the_drift_comparison_cannot(self):
        self.strand()
        self.render_open()
        self.assertNotIn("sort_by_suit", self.read("MEMORY.md") + self.read("MEMORY-box.md"))
        ck = ix.check(root=self.root, template_path=self.tpl)
        self.assertEqual(ck["drift_total"], 0)
        self.assertEqual(ck["orphans_total"], 1)
        self.assertEqual(ck["orphans"][0]["file"], self.rec)

    def test_check_reports_broken_header_alongside_valid_orphan(self):
        self.strand()
        self.w("broken.md", note("broken", description=r"\U0011ffff"))
        ck = ix.check(root=self.root, template_path=self.tpl)
        self.assertEqual(ck["unparsed_headers"], {"broken.md": "ValueError"})
        self.assertEqual([r["file"] for r in ck["orphans"]], [self.rec])
        self.assertGreater(ck["files"]["MEMORY.md"]["drift"], 0)
        result = self.cli("index", "check")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("broken.md: cannot parse front matter: ValueError", result.stdout)
        self.assertIn(self.rec, result.stdout)

    def test_strict_render_refuses_and_leaves_files_and_ledger_untouched(self):
        self.strand()
        before = {f: self.read(f) for f in ("MEMORY.md", "MEMORY-box.md")}
        led_before = io.open(self.led, encoding="utf-8").read()
        with self.assertRaises(ix.IndexOrphans) as cm:
            ix.write_all(Path(self.root), ix.load_template(self.tpl), self.led, strict=True)
        self.assertEqual(cm.exception.rows[0]["file"], self.rec)
        self.assertEqual({f: self.read(f) for f in before}, before)
        self.assertEqual(io.open(self.led, encoding="utf-8").read(), led_before)

    def test_default_render_still_writes_but_says_so_on_stderr(self):
        self.strand()
        buf = io.StringIO()
        with redirect_stderr(buf):
            changed = ix.write_all(Path(self.root), ix.load_template(self.tpl), self.led)
        self.assertIn("MEMORY.md", changed)
        self.assertIn(f"OUTSIDE INDEX 1. Render will omit these notes ({NAME} index check): ", buf.getvalue())
        self.assertIn(self.rec, buf.getvalue())

    def test_legacy_record_without_index_and_section_is_not_an_orphan(self):
        self.w("feedback_legacy.md", note("feedback_legacy"))
        self.assertEqual(self.orphans(), [])

    def test_index_without_section_or_with_unknown_file_is_an_orphan(self):
        self.w("feedback_half.md", ix.set_fields(note("feedback_half"), {"index": "hot"}))
        self.w("feedback_nowhere.md", ix.set_fields(note("feedback_nowhere"), {"index": "topic:nope", "section": "## X"}))
        self.w("feedback_headless.md", ix.set_fields(note("feedback_headless"), {"section": USER}))
        why = {r["file"]: r["reason"] for r in self.orphans()}
        self.assertEqual(sorted(why), ["feedback_half.md", "feedback_headless.md", "feedback_nowhere.md"])
        self.assertIn("section", why["feedback_half.md"])
        self.assertIn("topic:nope", why["feedback_nowhere.md"])
        self.assertIn("index", why["feedback_headless.md"])

    def test_cli_render_refuses_with_rc2_and_writes_nothing(self):
        self.strand()
        before = {f: self.read(f) for f in ("MEMORY.md", "MEMORY-box.md")}
        r = self.cli("index", "render")
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn(self.rec, r.stderr)
        self.assertNotIn("rewritten", r.stdout)
        self.assertEqual({f: self.read(f) for f in before}, before)

    def test_cli_check_fails_on_an_orphan_even_with_zero_drift(self):
        self.strand()
        self.render_open()
        r = self.cli("index", "check")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn(self.rec, r.stdout)
        self.assertIn("outside the index 1", r.stdout)

    def test_verify_brief_names_the_orphans(self):
        self.strand()
        self.render_open()
        r = self.cli("verify", "--brief")
        self.assertIn("OUTSIDE INDEX 1", r.stdout, r.stderr)


class Expire(Base):
    def test_expire_lists_old_hot_feedback_without_opens(self):
        ix.migrate(root=self.root, template_path=self.tpl, ledger_path=self.led)
        gold = os.path.join(self.tmp, "gold.jsonl")
        with io.open(gold, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"query": "q", "expected": ["feedback_sort_by_suit.md"]}) + "\n")
        now = time.mktime(date(2001, 9, 30).timetuple())
        rows = ix.expire(root=self.root, ledger_path=self.led, days=21, gold=gold, now=now, keep_path=self.keeps)
        self.assertEqual([r["file"] for r in rows], ["feedback_old_lesson.md"])
        self.assertGreaterEqual(rows[0]["age_days"], 29)
        self.assertEqual(ix.expire(root=self.root, ledger_path=self.led, days=60, gold=gold, now=now, keep_path=self.keeps), [])


class ExpirePartial(Base):
    """Report unreadable headers while listing expiration candidates."""

    def setUp(self):
        super().setUp()
        ix.migrate(root=self.root, template_path=self.tpl, ledger_path=self.led)
        self.w("feedback_broken.md", note("feedback_broken", description="\\U0011ffff"))
        self.gold = os.path.join(self.tmp, "gold.jsonl")
        with io.open(self.gold, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"query": "q", "expected": ["feedback_sort_by_suit.md"]}) + "\n")


    def test_expire_skips_unparsed_and_names_them(self):
        unparsed = set()
        rows = ix.expire(root=self.root, ledger_path=self.led, days=21, gold=self.gold, unparsed=unparsed, keep_path=self.keeps,
                         now=time.mktime(date(2001, 9, 30).timetuple()))
        self.assertEqual(unparsed, {"feedback_broken.md"})
        self.assertIn("feedback_old_lesson.md", [r["file"] for r in rows])

    def test_cli_expire_does_not_crash_and_rc_tells_partial_from_done(self):
        r = self.cli("index", "expire", "--gold", self.gold)
        self.assertNotIn("Traceback", r.stderr)
        self.assertIn("feedback_broken.md", r.stderr)
        self.assertEqual(r.returncode, 4, r.stdout + r.stderr)

    def test_cli_expire_clean_memory_keeps_rc_zero(self):
        os.remove(os.path.join(self.root, "feedback_broken.md"))
        r = self.cli("index", "expire", "--gold", self.gold)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(r.stderr, "")

    def test_brief_hint_is_executable_and_says_what_expire_will_skip(self):
        from types import SimpleNamespace
        from unittest import mock

        fg = {"count": 2, "gold_state": "ok", "gold_age_days": 1, "stale_confirmed": [],
              "unparsed": ["feedback_broken.md"]}
        with mock.patch.object(cli._index, "forget_summary", return_value=fg):
            out = cli._forget_brief(SimpleNamespace(root=self.root, ledger=self.led))
        self.assertIn(f"expiration candidates 2 ({NAME} index expire)", out)
        self.assertIn("unparsed records 1 (feedback_broken.md) — index expire will skip them and return 4", out)
        fg["unparsed"] = []
        with mock.patch.object(cli._index, "forget_summary", return_value=fg):
            out = cli._forget_brief(SimpleNamespace(root=self.root, ledger=self.led))
        self.assertIn(f"expiration candidates 2 ({NAME} index expire)", out)
        self.assertNotIn("will skip them", out)


class Placement(unittest.TestCase):
    """Describe why a note cannot be placed."""

    T = {
        "files": {
            "MEMORY.md": {"index": "hot", "sections": [{"title": "## A"}]},
            "MEMORY-tooling.md": {"index": "topic:tooling", "sections": [{"title": "## T"}]},
        }
    }

    def test_placement_ok_when_index_and_section_exist(self):
        self.assertEqual(ix.placement_problem(self.T, "topic:tooling", "## T"), "")

    def test_placement_ok_when_both_empty(self):
        self.assertEqual(ix.placement_problem(self.T, "", ""), "")

    def test_placement_unknown_index_names_the_existing_ones(self):
        r = ix.placement_problem(self.T, "main", "## A")
        self.assertNotEqual(r, "")
        for s in ("main", "hot", "topic:tooling"):
            self.assertIn(s, r)
        self.assertIn("Unknown index main", r)

    def test_placement_unknown_section_lists_the_sections_of_that_file(self):
        r = ix.placement_problem(self.T, "topic:tooling", "## Missing subsection")
        self.assertNotEqual(r, "")
        self.assertIn("## T", r)
        self.assertIn("MEMORY-tooling.md", r)

    def test_placement_section_without_index(self):
        r = ix.placement_problem(self.T, "", "## T")
        self.assertNotEqual(r, "")
        self.assertIn("Missing index", r)

    def test_placement_index_without_section(self):
        r = ix.placement_problem(self.T, "topic:tooling", "")
        self.assertNotEqual(r, "")
        self.assertIn("Missing section", r)



class RenderStaticOnceTest(unittest.TestCase):
    """Emit static lines once after the final note at each position."""

    SPEC = {"header": ["# H"], "sections": [{"title": "## S", "static": [
        {"after": 0, "text": "> box guide"}, {"after": 1, "text": "> after the first group"}]}]}

    def test_a_static_line_survives_the_move_of_the_note_it_stood_after(self):
        """A note that moves to another index leaves the static line after it in place."""
        spec = {"header": ["# H"], "sections": [{"title": "## S", "static": [
            {"after": 0, "text": "> start"}, {"after": 2, "text": "> two"}, {"after": 7, "text": "> seven"},
            {"after": 9, "text": "> nine"}]}]}
        for positions in ((1, 2, 7, 8), (1, 8), (8,), (0, 1, 8), (1, 2), ()):
            notes = {"## S": [(pos, f"n{pos}", f"n{pos}.md", "") for pos in positions]}
            lines = ix.render_file("MEMORY.md", spec, notes).splitlines()[3:]
            expected = [(pos, 0, f"- [n{pos}](n{pos}.md)") for pos in positions]
            expected += [(item["after"], 1, item["text"]) for item in spec["sections"][0]["static"] if item["after"]]
            # Notes without a position stay in front, as before.
            self.assertEqual(lines, ["> start", *(text for _, _, text in sorted(expected))], positions)

    def test_static_lines_are_emitted_once_when_positions_repeat(self):
        notes = {"## S": [(0, "a", "a.md", ""), (0, "b", "b.md", ""), (0, "c", "c.md", ""),
                          (1, "d", "d.md", ""), (1, "e", "e.md", ""), (2, "f", "f.md", "")]}
        out = ix.render_file("MEMORY.md", self.SPEC, notes).splitlines()
        self.assertEqual(out.count("> box guide"), 1)
        self.assertEqual(out.count("> after the first group"), 1)
        self.assertLess(out.index("> box guide"), out.index("- [a](a.md)"))
        self.assertEqual(out.index("> after the first group"), out.index("- [e](e.md)") + 1)
