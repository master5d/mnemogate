"""Read UTF-8 hook events regardless of the process locale."""

import codecs
import io
import json
import sys

from mnemogate import cli

PATH = "notes/café/feedback_cards.md"


def _event() -> bytes:
    return json.dumps({"tool_input": {"file_path": PATH}}, ensure_ascii=False).encode("utf-8")


def test_stdin_is_decoded_as_utf8_whatever_the_locale_says(monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(_event()), encoding="cp1251"))
    assert cli._file_from_event(cli._read_stdin()) == PATH


def test_stdin_with_a_bom_yields_the_note_path(monkeypatch):
    raw = codecs.BOM_UTF8 + _event()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw), encoding="cp1251"))
    assert cli._file_from_event(cli._read_stdin()) == PATH


def test_stdin_with_a_bom_and_bad_bytes_does_not_crash(monkeypatch):
    raw = codecs.BOM_UTF8 + _event() + b"\xff"
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw), encoding="cp1251"))
    text = cli._read_stdin()
    assert isinstance(text, str) and "café" in text


def test_empty_stdin_is_an_empty_string(monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b""), encoding="cp1251"))
    assert cli._read_stdin() == ""
