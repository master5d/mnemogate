"""A replacement names a note that exists, and the replaced note leaves the hot index."""

import json

import pytest

from mnemogate import index, ledger, quarantine

NOTE = ("---\nname: {name}\ndescription: d\nmetadata:\n  type: feedback\n{place}  gate:\n    origin: owner\n"
        "    status: verified\n    lifetime: permanent\n    flags: []\n{extra}---\n\nThe tray holds cards.\n")
HOT = '  index: hot\n  section: "## Feedback"\n  pos: "1"\n  label: "old rule"\n  hook: "about trays"\n'
OWNER = {"ok": True, "authority": "owner-session"}


@pytest.fixture
def root(tmp_path):
    root = tmp_path / "memory"
    (root / "_pending").mkdir(parents=True)
    (root / "MEMORY.md").write_text("# Memory Index\n", encoding="utf-8")
    return root


def template(root, *archive):
    files = {"MEMORY.md": {"index": "hot", "header": ["# Memory Index"], "sections": [{"title": "## Feedback"}]}}
    if archive:
        files["MEMORY-archive.md"] = {"index": "topic:archive", "header": ["# Archive"],
                                      "sections": [{"title": title} for title in archive]}
    (root / index.TEMPLATE_NAME).write_text(json.dumps({"version": 1, "files": files}), encoding="utf-8")


def replace(root, target="feedback_old", confirm=lambda summary: OWNER):
    (root / "_pending" / "feedback_new.md").write_text(
        NOTE.format(name="feedback_new", place="", extra=f"    supersedes: {target}\n"), encoding="utf-8")
    return quarantine.admit("feedback_new", root=root, ledger_path=root.parent / "ledger.jsonl", confirm=confirm)


def old_note(root, name="feedback_old", place=HOT):
    (root / "feedback_old.md").write_text(NOTE.format(name=name, place=place, extra=""), encoding="utf-8")


def test_a_missing_target_stops_admission_before_the_owner_is_asked(root):
    asked = []
    result = replace(root, confirm=lambda summary: asked.append(summary) or OWNER)
    assert not result["admitted"] and "there is no such note" in result["reason"]
    assert not asked and (root / "_pending" / "feedback_new.md").exists()


def test_a_header_name_points_to_the_file_name(root):
    old_note(root, name="old-rule")
    assert "supersedes: feedback_old" in replace(root, target="old-rule")["reason"]


def test_a_replaced_note_moves_to_the_last_archive_section(root):
    template(root, "## Cold", "## Replaced")
    old_note(root)
    assert replace(root)["admitted"]
    hot = (root / "MEMORY.md").read_text(encoding="utf-8")
    archive = (root / "MEMORY-archive.md").read_text(encoding="utf-8")
    assert "feedback_new.md" in hot and "feedback_old.md" not in hot
    assert "[old rule](feedback_old.md) \u2014 about trays" in archive.split("## Replaced")[1]
    text = (root / "feedback_old.md").read_text(encoding="utf-8")
    assert "status: contradicted" in text and "Replaced by [[feedback_new]]" in text
    assert index.check(root)["drift_total"] == 0
    verdict = ledger.verify(root, root.parent / "ledger.jsonl")
    assert verdict["chain_ok"] and not verdict["changed"]


def test_without_an_archive_index_the_old_line_stays(root):
    template(root)
    old_note(root)
    assert replace(root)["admitted"]
    assert "feedback_old.md" in (root / "MEMORY.md").read_text(encoding="utf-8")


def test_an_old_note_without_a_place_gets_none(root):
    template(root, "## Replaced")
    old_note(root, place="")
    assert replace(root)["admitted"]
    assert index.get_fields((root / "feedback_old.md").read_text(encoding="utf-8"))["index"] == ""


def test_a_broken_header_elsewhere_does_not_hide_the_refusal(root):
    (root / "feedback_odd.md").write_text('---\nname: "\\U99999999"\ndescription: d\n---\n\nText\n', encoding="utf-8")
    assert "there is no such note" in replace(root)["reason"]


def test_an_index_cannot_be_replaced(root):
    before = (root / "MEMORY.md").read_bytes()
    result = replace(root, target="MEMORY")
    assert not result["admitted"] and "is an index" in result["reason"]
    assert (root / "MEMORY.md").read_bytes() == before
