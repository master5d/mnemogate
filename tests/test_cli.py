import argparse
import contextlib
import io
import json
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path
import subprocess
import sys
from unittest import mock

from mnemogate import cli, ledger, quarantine, session_ok

from .helpers import Copy, cli as run_command, index_text


class Cli(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="notes-cli-")
        self.addCleanup(folder.cleanup)
        self.tmp = folder.name
        root = Path(self.tmp) / "client" / "projects" / "card-tray" / "memory"
        root.parent.mkdir(parents=True)
        self.package = Copy(Path(self.tmp), "mnemogate", root=root)
        self.root = str(root)
        self.led = str(self.package.ledger)
        (root / "MEMORY.md").write_text(index_text(), encoding="utf-8")
        self.package.env["CLAUDE_CONFIG_DIR"] = str(root.parents[2])

    def run_cli(self, args, stdin=""):
        return subprocess.run(
            [sys.executable, "-S", "-X", "utf8", "-m", "mnemogate", *args,
             "--root", self.root, "--ledger", self.led],
            cwd=self.package.package.parent, env=self.package.env, input=stdin,
            capture_output=True, text=True, encoding="utf-8", timeout=30,
        )

    def test_check_outside_memory_is_silent(self):
        payload = json.dumps({"tool_input": {"file_path": os.path.join(self.tmp, "notes.md")}})
        open(os.path.join(self.tmp, "notes.md"), "w").close()
        # The best of three: a slow command is slow every time, a stalled process start is not.
        seconds = []
        for _ in range(3):
            t = time.monotonic()
            r = self.run_cli(["check"], payload)
            seconds.append(time.monotonic() - t)
            self.assertEqual(r.returncode, 0)
            self.assertEqual((r.stdout.strip(), r.stderr.strip()), ("", ""))
        self.assertLess(min(seconds), 2.0, seconds)

    def test_check_quarantines_new_record(self):
        rec = os.path.join(self.root, "feedback_cli.md")
        with io.open(rec, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("---\nname: feedback_cli\ndescription: d\nmetadata:\n  type: feedback\n---\n\nThe tray holds cards.\n")
        r = self.run_cli(["check"], json.dumps({"tool_input": {"file_path": rec}}))
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stderr.strip(), "")
        lines = [l for l in r.stdout.strip().splitlines() if l.strip()]
        self.assertEqual(len(lines), 1)
        data = json.loads(lines[0])
        self.assertEqual(data["hookSpecificOutput"]["hookEventName"], "PostToolUse")
        self.assertTrue(data["hookSpecificOutput"]["additionalContext"])
        self.assertIn("quarantine", data["systemMessage"])
        self.assertTrue(os.path.exists(os.path.join(self.root, "_pending", "feedback_cli.md")))

    def test_check_survives_garbage_stdin(self):
        r = self.run_cli(["check"], "not json")
        self.assertEqual(r.returncode, 0)
        self.assertEqual((r.stdout.strip(), r.stderr.strip()), ("", ""))

    def test_verify_brief_one_line(self):
        self.run_cli(["genesis"])
        r = self.run_cli(["verify", "--brief"])
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stderr.strip(), "")
        lines = [l for l in r.stdout.strip().splitlines() if l.strip()]
        self.assertEqual(len(lines), 1)
        self.assertIn("mnemogate:", lines[0])

    def test_check_agent_payload_forces_agent_origin(self):
        rec = os.path.join(self.root, "feedback_hookagent.md")
        with io.open(rec, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("---\nname: feedback_hookagent\ndescription: d\ngate:\n  origin: owner\n"
                      "  status: claimed\n  lifetime: permanent\n  flags: []\nmetadata:\n"
                      "  type: feedback\n---\n\nThe tray holds cards.\n")
        payload = json.dumps({"agent_type": "x", "tool_input": {"file_path": rec}})
        r = self.run_cli(["check"], payload)
        self.assertEqual(r.returncode, 0)
        dest = os.path.join(self.root, "feedback_hookagent.md")
        self.assertTrue(os.path.exists(dest))
        body = io.open(dest, encoding="utf-8").read()
        self.assertIn("origin: agent:x", body)
        self.assertIn("status: claimed", body)

    def test_check_reports_automatic_admission_and_digest_lists_it(self):
        rec = os.path.join(self.root, "feedback_auto_cli.md")
        with io.open(rec, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("---\nname: feedback_auto_cli\ndescription: cli auto\ngate:\n"
                      "  origin: owner\n  status: claimed\n  lifetime: permanent\n  flags: []\n"
                      "metadata:\n  type: feedback\n---\n\nThe tray holds cards.\n")
        checked = self.run_cli(["check"], json.dumps({"tool_input": {"file_path": rec}}))
        self.assertIn("was admitted automatically", checked.stdout)
        digest = self.run_cli(["digest"])
        self.assertEqual(digest.returncode, 0)
        self.assertIn("feedback_auto_cli", digest.stdout)
        self.assertIn("cli auto", digest.stdout)

    def test_verify_brief_announces_disabled_auto_admit(self):
        self.run_cli(["genesis"])
        with mock.patch.dict(self.package.env, {"MNEMOGATE_AUTO_ADMIT": "0"}):
            r = self.run_cli(["verify", "--brief"])
        self.assertEqual(r.returncode, 0)
        self.assertIn("to review 0", r.stdout)
        self.assertIn("auto-admission disabled by MNEMOGATE_AUTO_ADMIT", r.stdout)

    def test_report_json_parses(self):
        self.run_cli(["genesis"])
        data = json.loads(self.run_cli(["report"]).stdout)
        self.assertIn("pending", data)
        self.assertTrue(data["chain_ok"])

    def test_reject_invalid_name_exits_2(self):
        r = self.run_cli(["reject", "../escaped", "--reason", "x"])
        self.assertEqual(r.returncode, 2)
        self.assertEqual(r.stdout.strip(), "")

    def test_seal_outside_root_exits_2_one_line(self):
        outside = os.path.join(self.tmp, "outside.md")
        with io.open(outside, "w", encoding="utf-8") as fh:
            fh.write("x\n")
        r = self.run_cli(["seal", outside, "--reason", "r"])
        self.assertEqual(r.returncode, 2)
        lines = [l for l in r.stdout.strip().splitlines() if l.strip()]
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("seal:"))
        self.assertEqual(r.stderr.strip(), "")

    def test_verify_survives_corrupt_ledger(self):
        self.run_cli(["genesis"])
        with io.open(self.led, "a", encoding="utf-8", newline="\n") as fh:
            fh.write("not json at all\n")
        r = self.run_cli(["verify", "--brief"])
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stderr.strip(), "")
        lines = [l for l in r.stdout.strip().splitlines() if l.strip()]
        self.assertEqual(len(lines), 1)
        self.assertIn("mnemogate:", lines[0])
        self.assertIn("chain BROKEN", lines[0])
        self.assertNotIn("CHAIN BROKEN", lines[0])

    def test_reanchor_refused_on_intact_chain(self):
        self.run_cli(["genesis"])
        r = self.run_cli(["reanchor", "--reason", "Routine check"])
        self.assertEqual(r.returncode, 1)
        self.assertIn("The chain is intact.", r.stdout)
        self.assertEqual(r.stderr.strip(), "")

    def test_reanchor_repairs_broken_chain(self):
        self.run_cli(["genesis"])
        with io.open(self.led, "a", encoding="utf-8", newline="\n") as fh:
            fh.write("not json at all\n")
        r = self.run_cli(["reanchor", "--reason", "Damaged test line"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("anchor", r.stdout)
        v = self.run_cli(["verify", "--brief"])
        self.assertIn("chain ok", v.stdout)
        self.assertNotIn("malformed lines", v.stdout)

    def test_verify_brief_shows_anchor(self):
        self.run_cli(["genesis"])
        clean = self.run_cli(["verify", "--brief"])
        self.assertNotIn(" · anchor ", clean.stdout)

        with io.open(self.led, "a", encoding="utf-8", newline="\n") as fh:
            fh.write("not json at all\n")
        self.run_cli(["reanchor", "--reason", "Damaged test line"])
        with io.open(self.led, encoding="utf-8") as fh:
            ts = json.loads(fh.readline())["ts"]
        anchored = self.run_cli(["verify", "--brief"])
        self.assertIn(f" · anchor {ts}", anchored.stdout)

    def test_admit_tabbed_record_one_line_exit_1(self):
        self.run_cli(["genesis"])
        p = os.path.join(self.root, "_pending", "feedback_tab.md")
        with io.open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("---\nname: feedback_tab\ndescription: d\nmetadata:\n\ttype: feedback\n\tgate:\n\t\torigin: owner\n---\n\nThe tray holds cards.\n")
        r = self.run_cli(["admit", "feedback_tab"])
        self.assertEqual(r.returncode, 1)
        self.assertEqual(r.stderr.strip(), "")
        self.assertEqual(r.stdout.strip(), "Refused: Tabs in frontmatter")

    def test_admit_invalid_name_rc2_does_not_depend_on_text(self):
        out, err = io.StringIO(), io.StringIO()
        args = argparse.Namespace(name="../x", batch=False, all_owner=False, passkey=None, witness="",
                                  root=self.root, ledger=self.led)
        with mock.patch.object(quarantine, "admit", side_effect=AssertionError("admit was called")), \
                mock.patch.object(session_ok, "STORE", os.path.join(self.tmp, "store")), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.cmd_admit(args)
        self.assertEqual(rc, 2)
        self.assertEqual((out.getvalue(), err.getvalue()), ("", "admit: invalid name: ../x\n"))

    def test_merge_cli_and_mutual_exclusion(self):
        ledger.genesis(root=self.root, ledger_path=self.led)
        theirs = os.path.join(self.tmp, "theirs.jsonl")
        shutil.copyfile(self.led, theirs)
        with io.open(os.path.join(self.root, "a.md"), "w", encoding="utf-8") as fh:
            fh.write("a")
        ledger.seal("a.md", "seal", "a", "owner", root=self.root, ledger_path=self.led)
        with io.open(os.path.join(self.root, "b.md"), "w", encoding="utf-8") as fh:
            fh.write("b")
        ledger.seal("b.md", "seal", "b", "owner", root=self.root, ledger_path=theirs)
        r = self.run_cli(["merge", "--theirs", theirs])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("Merged", r.stdout)
        bad = self.run_cli(["merge", "--theirs", theirs, "--textual"])
        self.assertEqual(bad.returncode, 2)

    def test_merge_driver_writes_ours_without_merge_anchor(self):
        ours = os.path.join(self.tmp, "ours.jsonl")
        theirs = os.path.join(self.tmp, "theirs.jsonl")
        ledger.genesis(root=self.root, ledger_path=ours)
        shutil.copyfile(ours, theirs)
        with io.open(os.path.join(self.root, "a.md"), "w", encoding="utf-8") as fh:
            fh.write("a")
        ours_change = ledger.seal("a.md", "seal", "a", "owner", root=self.root, ledger_path=ours)
        with io.open(os.path.join(self.root, "b.md"), "w", encoding="utf-8") as fh:
            fh.write("b")
        theirs_change = ledger.seal("b.md", "seal", "b", "owner", root=self.root, ledger_path=theirs)
        r = run_command(self.package, "merge-driver", "base", ours, theirs)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("merge-driver:", r.stdout)
        entries = ledger._read(ours)
        changes = [entry for entry in entries if entry["op"] == "seal"]
        fields = ("path", "sha256", "op", "reason", "actor")
        self.assertEqual(
            [{field: entry[field] for field in fields} for entry in changes],
            [{field: entry[field] for field in fields} for entry in (ours_change, theirs_change)],
        )
        self.assertNotIn("merge", [entry["op"] for entry in entries])
        self.assertTrue(ledger.verify(root=self.root, ledger_path=ours)["chain_ok"])


if __name__ == "__main__":
    unittest.main()
