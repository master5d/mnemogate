"""Keep pytest isolated from user files, inherited configuration and network access."""

import os
import sys

import pytest


_NETWORK_EVENTS = {"socket.connect", "socket.sendto", "socket.sendmsg", "socket.getaddrinfo",
                   "socket.gethostbyname", "socket.gethostbyaddr", "socket.getnameinfo"}
_PROCESS_ENV = {"PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "COMSPEC", "TEMP", "TMP", "TMPDIR",
                "PYTEST_CURRENT_TEST", "PYTHONIOENCODING", "PYTHONPATH", "PYTHONUTF8"}
_network_blocked = False


def _deny_network(event, args):
    if _network_blocked and event in _NETWORK_EVENTS:
        raise OSError("Network access is disabled during tests")


sys.addaudithook(_deny_network)


def _isolate_environment(home, patch):
    for key in tuple(os.environ):
        if key.upper() not in _PROCESS_ENV:
            patch.delenv(key)
    patch.setenv("HOME", str(home))
    patch.setenv("USERPROFILE", str(home))


@pytest.fixture(autouse=True)
def _standalone_environment(tmp_path, monkeypatch):
    global _network_blocked
    _isolate_environment(tmp_path / "home", monkeypatch)
    _network_blocked = True
    try:
        yield
    finally:
        _network_blocked = False
