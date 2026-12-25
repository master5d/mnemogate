"""Keep the format reference in sync without running any commands."""

import argparse
import ast
from dataclasses import fields
from pathlib import Path

import pytest

from mnemogate import cli, ledger, passport, quarantine


MODULE = Path(ledger.__file__).resolve().parent
FORMAT = MODULE / "FORMAT.md"
if not FORMAT.is_file():
    FORMAT = MODULE.parents[1] / "FORMAT.md"


@pytest.fixture
def document():
    return FORMAT.read_text(encoding="utf-8")


def _first_column(text, heading):
    section = text.split(f"\n## {heading}\n", 1)[1].split("\n## ", 1)[0]
    rows = [line.split("|", 2)[1].strip() for line in section.splitlines() if line.startswith("|")]
    assert rows[2:], f"{heading} needs a table"
    names = [cell.strip("`") for cell in rows[2:]]
    assert len(names) == len(set(names)), f"duplicate rows in {heading}"
    return set(names)


def _source(name):
    return ast.parse((MODULE / f"{name}.py").read_text(encoding="utf-8"))


def _code_flags():
    flags = quarantine.ALLOWED_FLAGS | quarantine.OWNER_BLOCKING
    passport_source = _source("passport")
    detect_all = next(node for node in passport_source.body if isinstance(node, ast.FunctionDef)
                      and node.name == passport.detect_all.__name__)
    detectors = {node.func.attr for node in ast.walk(detect_all) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                 and node.func.value.id == "d"}
    for detector in _source("detectors").body:
        if isinstance(detector, ast.FunctionDef) and detector.name in detectors:
            # Detectors return flag lists, sometimes inside a conditional or alongside redacted text.
            for ret in (node for node in ast.walk(detector) if isinstance(node, ast.Return)):
                for result in ast.walk(ret):
                    if isinstance(result, ast.List):
                        flags.update(item.value for item in result.elts if isinstance(item, ast.Constant)
                                     and isinstance(item.value, str))

    for source in (passport_source, _source("quarantine")):
        for node in ast.walk(source):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue
            target = node.func.value
            if isinstance(target, ast.Attribute) and target.attr == "flags" and node.func.attr == "append":
                flags.add(ast.literal_eval(node.args[0]))
    return flags


def test_flags_match_code(document):
    assert _first_column(document, "Flags") == _code_flags()


def test_commands_match_parser(document):
    commands = {command for action in cli.build_parser()._actions if isinstance(action, argparse._SubParsersAction)
                for command in action.choices}
    # The page describes the package. A full source tree also has commands of its optional parts.
    assert _first_column(document, "Commands") == commands - set(cli._OPTIONAL)


def test_every_command_and_argument_explains_itself():
    silent = []
    for action in cli.build_parser()._actions:
        if not isinstance(action, argparse._SubParsersAction):
            continue
        described = {choice.dest for choice in action._choices_actions if choice.help}
        for name, parser in action.choices.items():
            silent += [name] if name not in described else []
            silent += [f"{name} {arg.dest}" for arg in parser._actions if not arg.help]
            assert "paths." not in parser.format_help(), name
    assert silent == []


def test_the_page_names_no_option_of_an_optional_part(document):
    assert "--passkey" not in document and "--freshness" not in document


def test_ledger_fields_match_code(document):
    assert _first_column(document, "Ledger link") == set(ledger._FIELDS) | set(ledger._OPTIONAL)


def test_gate_fields_match_reader(document):
    readable = set()
    for field in fields(passport.Passport):
        parsed, _ = passport.parse(f"---\nmetadata:\n  gate:\n    {field.name}: sample\n---\n")
        if getattr(parsed, field.name) in ("sample", ["sample"]):
            readable.add(field.name)
    assert _first_column(document, "Note header") == readable
