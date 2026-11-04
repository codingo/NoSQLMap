"""Console helpers. Everything user-facing goes through here."""

from __future__ import annotations

import datetime

from rich.console import Console
from rich.prompt import Confirm, Prompt

console = Console(highlight=False)
_verbose = 0
_batch = False


def configure(verbose: int = 0, batch: bool = False) -> None:
    global _verbose, _batch
    _verbose = verbose
    _batch = batch


def _stamp() -> str:
    return datetime.datetime.now().strftime("%H:%M:%S")


def info(msg: str) -> None:
    console.print(f"[dim][{_stamp()}][/dim] [green][INFO][/green] {msg}")


def warn(msg: str) -> None:
    console.print(f"[dim][{_stamp()}][/dim] [yellow][WARNING][/yellow] {msg}")


def error(msg: str) -> None:
    console.print(f"[dim][{_stamp()}][/dim] [bold red][ERROR][/bold red] {msg}")


def success(msg: str) -> None:
    console.print(f"[dim][{_stamp()}][/dim] [bold green][+][/bold green] {msg}")


def debug(msg: str, level: int = 1) -> None:
    if _verbose >= level:
        console.print(f"[dim][{_stamp()}] [DEBUG] {msg}[/dim]")


def ask(question: str, default: bool = True) -> bool:
    if _batch:
        console.print(f"{question} [{'Y/n' if default else 'y/N'}] {'Y' if default else 'N'} (batch)")
        return default
    return Confirm.ask(question, default=default, console=console)


def prompt(question: str, default: str = "") -> str:
    if _batch:
        return default
    return Prompt.ask(question, default=default, console=console)
