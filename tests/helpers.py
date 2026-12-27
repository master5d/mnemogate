"""Shared fixtures and commands for disposable package copies."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from importlib import import_module
from pathlib import Path

_package = import_module(__package__.rpartition(".")[0] or "mnemogate")
PACKAGE = Path(_package.__file__).resolve().parent

NOTE = ("---\nname: {name}\ndescription: An example note\n"
        "gate:\n  origin: agent:tester\n  status: claimed\n  lifetime: permanent\n  flags: []\n"
        "metadata:\n  type: feedback\n---\n\n{body}\n")

SHIPPED = (
    "__init__.py", "__main__.py", "names.py", "cli.py", "paths.py", "settings.py", "projects.py",
    "client_settings.py", "claude_code.py", "doctor.py",
    "passport.py", "ledger.py", "quarantine.py", "detectors.py", "session_ok.py",
    "index.py", "revert.py", "edits.py", "injection_scan.py", "store_guard.py", "shell_watch.py", "lexicon_ru.py",
    "viral-persona.yaml", "FORMAT.md",
)


class Copy:
    def __init__(self, tmp, name, *, root=None, ledger=None):
        self.package = tmp / name
        self.package.mkdir(parents=True)
        # Include a local launcher when testing a source tree that provides one.
        for source in PACKAGE.iterdir():
            if source.name in SHIPPED or (name != "mnemogate" and source.name == f"{name}.py"):
                shutil.copy2(source, self.package / source.name)
        self.home = tmp / "home"
        self.root = root if root is not None else tmp / "notes"
        self.root.mkdir(exist_ok=True)
        (self.root / "_pending").mkdir(exist_ok=True)
        index = self.root / "MEMORY.md"
        if not index.exists():
            index.write_text("# Memory Index\n", encoding="utf-8")
        self.ledger = ledger if ledger is not None else tmp / "ledger.jsonl"
        self.settings = self.home / ".config" / name / "settings.json"
        self.settings.parent.mkdir(parents=True)
        self.settings.write_text(json.dumps({
            "memory_dir": str(self.root), "ledger": str(self.ledger), "private_prefixes": [],
        }), encoding="utf-8")
        self.env = {key: value for key, value in os.environ.items()
                    if key.upper() in {"PATH", "PATHEXT", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR"}}
        self.env.update(
            HOME=str(self.home), USERPROFILE=str(self.home), GIT_CONFIG_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL=str(self.home / ".gitconfig"), GIT_CEILING_DIRECTORIES=str(tmp.parent),
        )
        if name != "mnemogate":
            self.env[f"{name.upper()}_SEMANTIC"] = "0"

    def run(self, *args, cwd=None, stdin=""):
        result = subprocess.run(args, cwd=cwd or self.home, env=self.env, input=stdin,
                                capture_output=True, text=True, encoding="utf-8", timeout=60)
        assert result.returncode == 0, (result.stdout, result.stderr)
        return result.stdout

    def cli(self, *args, stdin=""):
        if self.package.name != "mnemogate":
            return self.run(sys.executable, "-I", "-S", "-X", "utf8", str(self.package / f"{self.package.name}.py"),
                            *args, stdin=stdin)
        return self.run(sys.executable, "-S", "-X", "utf8", "-m", self.package.name, *args,
                        cwd=self.package.parent, stdin=stdin)

    def check(self, name):
        path = self.root / f"{name}.md"
        path.write_text(NOTE.format(name=name, body="A clean note."), encoding="utf-8")
        return json.loads(self.cli("check", stdin=json.dumps({"tool_input": {"file_path": str(path)}})))[
            "systemMessage"
        ]

    def links(self, op):
        return [link for line in self.ledger.read_text(encoding="utf-8").splitlines()
                if (link := json.loads(line))["op"] == op]

    def mark(self):
        self.run(sys.executable, "-I", "-S", "-c", """
import importlib
import sys

sys.path.insert(0, sys.argv[1])
package = sys.argv[2]
ledger = importlib.import_module(package + ".ledger")
ledger.mark("unverifiable", "Test marker", package, extra={"authority": package})
""", str(self.package.parent), self.package.name)


def run(pkg, *args, code=None, event=None):
    result = subprocess.run(
        [sys.executable, "-S", "-X", "utf8", *args], cwd=pkg.package.parent, env=pkg.env,
        capture_output=True, text=True, encoding="utf-8", timeout=30,
        input=json.dumps(event) if event is not None else "",
    )
    if code is not None:
        assert result.returncode == code, (result.stdout, result.stderr)
    return result


def cli(pkg, *args, **kwargs):
    return run(pkg, "-m", "mnemogate", *args, **kwargs)


def root(pkg, key):
    return pkg.client / "projects" / key / "memory"


def note(directory, name, origin="agent:tester"):
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{name}.md"
    text = NOTE.format(name=name, body="A clean note.").replace("agent:tester", origin)
    path.write_text(text, encoding="utf-8")
    return path


def record(name, origin="owner", body="A clean note.", type_="feedback", extra_gate=""):
    extra = f"\n  {extra_gate}" if extra_gate else ""
    return (f"---\nname: {name}\ndescription: Short text for {name}\ngate:\n  origin: {origin}\n  status: claimed\n"
            f"  lifetime: permanent\n  flags: []{extra}\nmetadata:\n  type: {type_}\n---\n\n{body}\n")


def approved(summary):
    """Stand in for the person who approves. No test asks a live channel."""
    return {"ok": True, "reason": "", "confirm_msg": 101, "confirm_req": 7}


def index_text():
    """An index with the headings of the current settings: the defaults and a configured copy differ."""
    section = import_module(_package.__name__ + ".index").DEFAULT_SECTION
    return (f"# Memory Index\n\n{section['user']}\n- [profile](user_card_player.md) — who plays\n\n"
            f"{section['feedback']}\n- [short_answers](feedback_short_answers.md) — answer briefly\n\n"
            f"{section['project']}\n- [card_tray](project_card_tray.md) — the tray\n")


class MemoryCase(unittest.TestCase):
    """A disposable memory folder with an index and a ledger."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="notes-")
        self.addCleanup(folder.cleanup)
        self.tmp = folder.name
        self.root = os.path.join(self.tmp, "memory")
        os.makedirs(os.path.join(self.root, "_pending"))
        self.led = os.path.join(self.tmp, "card-ledger.jsonl")
        self.w("MEMORY.md", index_text())
        import_module(_package.__name__ + ".ledger").genesis(root=self.root, ledger_path=self.led)

    def w(self, rel, text):
        path = os.path.join(self.root, rel)
        Path(path).write_text(text, encoding="utf-8", newline="\n")
        return path

    def read(self, rel):
        return Path(self.root, rel).read_text(encoding="utf-8")

    def exists(self, rel):
        return os.path.exists(os.path.join(self.root, rel))
