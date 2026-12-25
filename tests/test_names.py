"""Check the package name in commands, settings and ledger entries."""

import subprocess
import sys

import pytest

from .helpers import Copy, NOTE, PACKAGE, SHIPPED  # noqa: F401 (compatibility imports)


@pytest.mark.parametrize(("name", "command"), [("mnemogate", "mnemogate")])
def test_check_uses_its_package_name(tmp_path, name, command):
    package = Copy(tmp_path, name)
    message = package.check("feedback_clean")
    assert f"{name}: record feedback_clean" in message
    assert f"Review with {command} " in message
    (admit,) = package.links("admit")
    assert admit["actor"] == name
    assert admit["authority"] == "auto"


@pytest.mark.parametrize(("override", "admitted"), [
    ("MNEMOGATE_AUTO_ADMIT", False), ("TRAY_AUTO_ADMIT", True),
])
def test_only_own_env_prefix_applies(tmp_path, override, admitted):
    package = Copy(tmp_path, "mnemogate")
    package.env[override] = "0"
    message = package.check("feedback_clean")
    assert ("was admitted automatically" in message) is admitted
    assert ("is in quarantine" in message) is (not admitted)
    assert (package.root / "feedback_clean.md").exists() is admitted
    assert (package.root / "_pending" / "feedback_clean.md").exists() is (not admitted)


def test_module_help(tmp_path):
    assert Copy(tmp_path, "mnemogate").cli("--help").startswith("usage: mnemogate ")


@pytest.mark.parametrize("name", ["mnemogate"])
def test_refusal_keeps_its_exit_code(tmp_path, name):
    package = Copy(tmp_path, name)
    start = ["-m", name]
    done = subprocess.run([sys.executable, "-S", "-X", "utf8", *start, "admit", "feedback_absent"], env=package.env, input="",
                          cwd=package.package.parent, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 1, (done.stdout, done.stderr)
    assert "Traceback" not in done.stderr
