"""Render the catalog as Markdown or JSON for `grimoire export`. Pure, no I/O."""

from __future__ import annotations

import json

from .catalog import by_phase
from .models import Tool

FORMATS = ("md", "json")


def _cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def to_json(tools: dict[str, Tool], category: str | None = None) -> str:
    grouped = by_phase(tools, category)
    payload = [t.model_dump(mode="json") for members in grouped.values() for t in members]
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def to_markdown(tools: dict[str, Tool], category: str | None = None) -> str:
    grouped = by_phase(tools, category)
    total = sum(len(m) for m in grouped.values())
    out = ["# Grimoire tool catalog", "", f"{total} {'tool' if total == 1 else 'tools'} in {len(grouped)} {'category' if len(grouped) == 1 else 'categories'}.", ""]
    for cat, members in grouped.items():
        out += [f"## {cat}", ""]
        for t in members:
            flags = []
            if t.interactive:
                flags.append("interactive")
            if t.requires_auth_scope:
                flags.append("needs scope")
            suffix = f" _({', '.join(flags)})_" if flags else ""
            out += [f"### {t.name}{suffix}", "", t.description, ""]
            out.append(f"- Binary: `{t.binary}`")
            if t.tags:
                out.append(f"- Tags: {', '.join(t.tags)}")
            if t.install:
                out.append(f"- Install: `{t.install}`")
            if t.alternatives:
                out.append(f"- Alternatives: {', '.join(t.alternatives)}")
            if t.cheatsheet_url:
                out.append(f"- Reference: <{t.cheatsheet_url}>")
            out.append("")
            if t.common_flags:
                out += ["| Flag | Meaning |", "|---|---|"]
                out += [f"| `{_cell(f)}` | {_cell(m)} |" for f, m in t.common_flags.items()]
                out.append("")
            for e in t.examples:
                out += [f"```sh\n{e.cmd}\n```", f"{e.desc}", ""]
    return "\n".join(out).rstrip() + "\n"


def render(tools: dict[str, Tool], fmt: str, category: str | None = None) -> str:
    if fmt == "json":
        return to_json(tools, category)
    if fmt == "md":
        return to_markdown(tools, category)
    raise ValueError(f"unknown format {fmt!r}; use one of {', '.join(FORMATS)}")
