"""Turn a catalog `install` string into a safe, runnable plan. Pure, no I/O.

Only a small allowlist of package managers is ever executed, never through a
shell. Anything else (download links, prose, pipes, redirects) is reported as a
manual step for the user to do themselves.
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass, field

PACKAGE_MANAGERS = {"apt", "apt-get", "pip", "pip3", "pipx", "go", "cargo", "gem", "npm"}
_SHELL_CHARS = set("|;<>`$&(){}\\") - {"&"}  # '&&' is split out first; a lone '&' is caught below


@dataclass(frozen=True)
class Plan:
    steps: list[list[str]] = field(default_factory=list)
    manual: str | None = None  # reason, when the command cannot be run automatically

    @property
    def runnable(self) -> bool:
        return self.manual is None and bool(self.steps)

    @property
    def managers(self) -> set[str]:
        return {_manager(s) for s in self.steps}


def _manager(step: list[str]) -> str:
    return step[1] if step[0] == "sudo" and len(step) > 1 else step[0]


def plan(command: str) -> Plan:
    command = command.strip()
    if not command:
        return Plan(manual="no install command in the catalog")
    steps: list[list[str]] = []
    for part in command.split("&&"):
        part = part.strip()
        if not part or "&" in part or any(c in part for c in _SHELL_CHARS):
            return Plan(manual="the install command uses shell syntax")
        try:
            words = shlex.split(part)
        except ValueError:
            return Plan(manual="the install command could not be parsed")
        if not words:
            return Plan(manual="the install command is empty")
        manager = _manager(words)
        if manager not in PACKAGE_MANAGERS:
            return Plan(manual=f"{manager!r} is not an automatic installer")
        steps.append(words)
    return Plan(steps=steps)
