"""Derive product names from the installed package and its launcher."""

from pathlib import Path

NAME: str = __package__.rsplit(".", 1)[-1]
COMMAND: str = f"{NAME}.py" if Path(__file__).with_name(f"{NAME}.py").is_file() else NAME


def env(suffix: str) -> str:
    return f"{NAME.upper()}_{suffix}"
