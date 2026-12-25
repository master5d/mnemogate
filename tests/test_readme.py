"""Keep the README, the demo and the specification true."""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PAGES = ("README.md", "SPEC.md", "SECURITY.md", "CONTRIBUTING.md", "FORMAT.md")
CODE = re.compile(r"\(or code [A-Z2-9]{4}\)")


def page(name):
    return (ROOT / name).read_text(encoding="utf-8")


def test_the_readme_shows_what_the_demo_prints(tmp_path):
    env = {**os.environ, "HOME": str(tmp_path), "USERPROFILE": str(tmp_path)}
    result = subprocess.run([sys.executable, str(ROOT / "demo.py")], env=env, cwd=tmp_path,
                            capture_output=True, timeout=120, check=False)
    assert result.returncode == 0, result.stderr.decode("utf-8", "replace")
    printed = CODE.sub("(or code)", result.stdout.decode("utf-8").replace("\r\n", "\n"))
    blocks = re.findall(r"<!-- demo: \d+ -->\n```text\n(.*?)\n```", page("README.md"), re.S)
    assert blocks
    for block in blocks:
        assert CODE.sub("(or code)", block) in printed
    assert not list(tmp_path.iterdir()), "The demo touched the home folder"


def test_the_demo_explains_itself_before_it_starts():
    result = subprocess.run([sys.executable, str(ROOT / "demo.py"), "--help"], capture_output=True,
                            timeout=30, check=False)
    text = result.stdout.decode("utf-8")
    assert result.returncode == 0 and "usage: demo.py" in text and "temporary home folder" in text
    assert "--- 1." not in text


@pytest.mark.parametrize("name", PAGES)
def test_links_lead_to_files_of_the_repository(name):
    for target in re.findall(r"\]\(([^)#\s]+)", page(name)):
        assert target.startswith("https://") or (ROOT / target).is_file(), target


def test_each_promise_names_a_test_that_exists():
    named = re.findall(r"^\|.*\| `(test_\w+)` \|$", page("SPEC.md"), re.M)
    tests = {name for path in (ROOT / "tests").glob("test_*.py")
             for name in re.findall(r"^ *def (test_\w+)", path.read_text(encoding="utf-8"), re.M)}
    assert named and len(named) == len(set(named))
    assert set(named) <= tests
    rows = [line for line in page("SPEC.md").splitlines()
            if line.startswith("| ") and not line.startswith(("| Promise", "| ---"))]
    assert len(rows) == len(named), "A promise has no test"


def test_the_readme_names_only_real_commands():
    from mnemogate import cli

    text = page("README.md")
    blocks = "\n".join(re.findall(r"^```\w+\n(.*?)^```", text, re.M | re.S))
    used = set(re.findall(r"^(?:\$ )?mnemogate ([a-z-]+)", blocks, re.M)) | set(re.findall(r"`mnemogate ([a-z-]+)", text))
    known = re.search(r"\{([a-z,-]+)\}", cli.build_parser().format_help()).group(1).split(",")
    assert used and used <= set(known)
