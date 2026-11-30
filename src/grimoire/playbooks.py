"""Playbooks: ordered sequences of catalog tools with variables.

Each step is run through the same path as `grimoire run`, so the legal banner,
scope enforcement, installed check and audit log all still apply. Pure parsing
and validation here; execution lives in the CLI.
"""

from __future__ import annotations

import os
import re
import shlex
from pathlib import Path

import yaml
from pydantic import BaseModel, Field, field_validator

from .models import Tool

_VAR = re.compile(r"\{(\w+)\}")
RESERVED = {"out"}  # provided by grimoire: the playbook's output directory


class Var(BaseModel):
    desc: str = ""
    default: str | None = None

    @property
    def required(self) -> bool:
        return self.default is None


class Step(BaseModel):
    tool: str
    args: str = ""
    desc: str = ""
    continue_on_error: bool = False


class Playbook(BaseModel):
    name: str
    description: str
    vars: dict[str, Var] = Field(default_factory=dict)
    steps: list[Step]

    @field_validator("name")
    @classmethod
    def _slug(cls, v: str) -> str:
        v = v.strip().lower()
        if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", v):
            raise ValueError("playbook name must be lowercase words joined by hyphens")
        return v

    @field_validator("steps")
    @classmethod
    def _non_empty(cls, v: list[Step]) -> list[Step]:
        if not v:
            raise ValueError("a playbook needs at least one step")
        return v


def default_playbook_dir() -> Path:
    env = os.environ.get("GRIMOIRE_PLAYBOOKS")
    if env:
        return Path(env)
    packaged = Path(__file__).parent / "playbooks"
    if packaged.is_dir():
        return packaged
    return Path(__file__).resolve().parents[2] / "playbooks"


def load_playbooks(*directories: Path) -> dict[str, Playbook]:
    """Later directories override earlier ones (so user playbooks can shadow bundled ones)."""
    found: dict[str, Playbook] = {}
    for directory in directories:
        for path in sorted(Path(directory).glob("*.yaml")):
            data = yaml.safe_load(path.read_text()) or {}
            try:
                pb = Playbook.model_validate(data)
            except Exception as exc:
                raise ValueError(f"{path.name}: {exc}") from exc
            found[pb.name] = pb
    return found


def referenced_vars(step: Step) -> set[str]:
    return set(_VAR.findall(step.args))


def resolve_values(pb: Playbook, supplied: dict[str, str]) -> dict[str, str]:
    """Defaults overlaid by supplied values. Raises KeyError for unknown names."""
    unknown = set(supplied) - set(pb.vars)
    if unknown:
        raise KeyError(", ".join(sorted(unknown)))
    values = {k: v.default for k, v in pb.vars.items() if v.default is not None}
    values.update(supplied)
    return values


def missing_required(pb: Playbook, values: dict[str, str]) -> list[str]:
    return [k for k, v in pb.vars.items() if v.required and not values.get(k)]


def render_step(step: Step, values: dict[str, str]) -> list[str]:
    """Split the template into words first, then substitute, so a value can never add or split arguments."""
    words = shlex.split(step.args)

    def sub(word: str) -> str:
        def repl(m: re.Match) -> str:
            name = m.group(1)
            if name not in values:
                raise KeyError(name)
            return values[name]

        return _VAR.sub(repl, word)

    return [sub(w) for w in words]


def validate(pb: Playbook, tools: dict[str, Tool]) -> list[str]:
    """Static problems: unknown tools, interactive tools, undeclared variables, bad templates."""
    problems: list[str] = []
    for i, step in enumerate(pb.steps, 1):
        tool = tools.get(step.tool.lower())
        if tool is None:
            problems.append(f"step {i}: unknown tool {step.tool!r}")
        elif tool.interactive:
            problems.append(f"step {i}: {step.tool} is interactive and cannot run in a playbook")
        try:
            shlex.split(step.args)
        except ValueError as exc:
            problems.append(f"step {i}: bad args ({exc})")
        for name in referenced_vars(step) - set(pb.vars) - RESERVED:
            problems.append(f"step {i}: undeclared variable {{{name}}}")
    for name in pb.vars:
        if name in RESERVED:
            problems.append(f"variable {name!r} is reserved")
    return problems
