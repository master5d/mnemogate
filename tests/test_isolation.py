"""The test setup keeps every test away from the user's files, variables and network."""

import os
import socket
from pathlib import Path

import pytest

from .conftest import _isolate_environment


def test_home_is_temporary_and_variables_are_dropped(tmp_path, monkeypatch):
    assert Path.home() == tmp_path / "home"
    variables = ("CLAUDE_CONFIG_DIR", "MNEMOGATE_SETTINGS", "XDG_CONFIG_HOME")
    for name in variables:
        monkeypatch.setenv(name, "inherited")

    with monkeypatch.context() as patch:
        _isolate_environment(tmp_path / "garden-home", patch)
        assert Path.home() == tmp_path / "garden-home"
        assert all(name not in os.environ for name in variables)

    assert Path.home() == tmp_path / "home"
    assert all(os.environ[name] == "inherited" for name in variables)


@pytest.mark.parametrize("call", [
    lambda: socket.create_connection(("127.0.0.1", 9), timeout=1),
    lambda: socket.getaddrinfo("mnemogate.invalid", 443),
])
def test_network_is_refused(call):
    with pytest.raises(OSError, match="Network access is disabled during tests"):
        call()
