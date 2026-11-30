"""Typer CLI for grimoire."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Optional

import typer
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from . import __version__, catalog, doctor as doctor_checks, engagement, export as export_mod, installer, playbooks, scoping, updater, wordlists
from .models import KNOWN_CATEGORY_ORDER, Tool

app = typer.Typer(
    name="grimoire",
    help="Catalog, document and launch security tools installed on this host.",
    no_args_is_help=True,
)
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"grimoire {__version__}", highlight=False)
        raise typer.Exit()


_IN_SHELL = False  # set by `shell` so `update` can tell the user to restart after a pull


def _do_update(check: bool) -> int:
    return updater.run_update(
        updater.subprocess_runner,
        updater.find_repo_root(Path(__file__)),
        check,
        lambda msg: console.print(msg, markup=False, highlight=False),
        in_shell=_IN_SHELL,
    )


def _update_callback(value: bool) -> None:
    if value:
        raise typer.Exit(_do_update(check=False))


@app.callback()
def root(
    version: bool = typer.Option(False, "--version", callback=_version_callback, is_eager=True, help="Show the version and exit."),
    update: bool = typer.Option(False, "--update", callback=_update_callback, is_eager=True, help="Update this git-checkout install (same as `grimoire update`)."),
) -> None:
    """Catalog, document and launch security tools installed on this host."""

_OVERSTRIKE = re.compile(r".\x08")
DOC_LINES = 40
DOC_TIMEOUT = 10
VERSION_TIMEOUT = 5


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def _installed(tool: Tool) -> bool:
    """Presence check only; never executes the binary."""
    return shutil.which(tool.binary) is not None


def _run(args: list[str], timeout: int, env: dict[str, str] | None = None) -> str | None:
    """Run a command safely (no shell). Return stdout+stderr text or None on failure."""
    try:
        proc = subprocess.run(
            args, capture_output=True, text=True, timeout=timeout, env=env, stdin=subprocess.DEVNULL
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    out = (proc.stdout or "").strip() or (proc.stderr or "").strip()
    return out if proc.returncode == 0 and out else None


def _name(tool: Tool) -> str:
    return f"{tool.name} [yellow](interactive)[/]" if tool.interactive else tool.name


def _load() -> dict[str, Tool]:
    try:
        return catalog.load_catalog()
    except Exception as exc:  # malformed catalog: fail with a readable message
        console.print(f"[red]Failed to load catalog:[/] {escape(str(exc))}")
        raise typer.Exit(2)


def _system_docs(tool: Tool) -> tuple[str, str] | None:
    """First available of tldr, man, --help. Returns (source label, text)."""
    b = tool.binary
    if shutil.which("tldr"):
        out = _run(["tldr", b], DOC_TIMEOUT)
        if out:
            return "tldr", out
    if shutil.which("man"):
        env = {**os.environ, "MANPAGER": "cat", "PAGER": "cat", "MANWIDTH": "100"}
        out = _run(["man", b], DOC_TIMEOUT, env=env)
        if out:
            lines = _OVERSTRIKE.sub("", out).splitlines()
            if len(lines) > DOC_LINES:
                lines = lines[:DOC_LINES] + ["", f"... truncated. run: man {b}"]
            return "man", "\n".join(lines)
    if shutil.which(b):
        out = _run([b, "--help"], DOC_TIMEOUT)
        if out:
            lines = out.splitlines()
            return "--help", "\n".join(lines[:DOC_LINES])
    return None


def _version(tool: Tool) -> str:
    for flag in ("--version", "-V", "version"):
        out = _run([tool.binary, flag], VERSION_TIMEOUT)
        if out:
            first = out.splitlines()[0].strip()
            return first if len(first) <= 60 else first[:57] + "..."
    return "-"


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------
@app.command("list")
def list_tools(
    category: Optional[str] = typer.Option(None, "--category", "-c", help="Only show this category."),
    tag: Optional[str] = typer.Option(None, "--tag", "-t", help="Only tools with this tag (e.g. recon, sqli, active-directory)."),
    installed_only: bool = typer.Option(False, "--installed", help="Only tools installed on this host."),
    missing_only: bool = typer.Option(False, "--missing", help="Only tools not installed on this host."),
) -> None:
    """List cataloged tools grouped by category."""
    if installed_only and missing_only:
        console.print("[red]--installed and --missing are mutually exclusive.[/]")
        raise typer.Exit(1)
    tools = _load()
    filtered = bool(tag or installed_only or missing_only)
    if tag:
        wanted_tag = tag.strip().lower()
        known_tags = sorted({t for tool in tools.values() for t in tool.tags})
        if wanted_tag not in known_tags:
            console.print(f"[red]Unknown tag[/] {escape(repr(tag))}. Known: {escape(', '.join(known_tags))}")
            raise typer.Exit(1)
        tools = {k: v for k, v in tools.items() if wanted_tag in v.tags}
    if installed_only:
        tools = {k: v for k, v in tools.items() if _installed(v)}
    if missing_only:
        tools = {k: v for k, v in tools.items() if not _installed(v)}
    groups = catalog.by_phase(tools, category)
    if not groups:
        wanted = category.strip().lower() if category else ""
        known = {t.category for t in _load().values()} | set(KNOWN_CATEGORY_ORDER)
        if category and wanted not in known:
            console.print(f"[red]Unknown category[/] {escape(repr(category))}. Known: {', '.join(sorted(known))}")
            raise typer.Exit(1)
        console.print("[yellow]No tools match those filters.[/]" if filtered or category else "[yellow]No tools in that category.[/]")
        return
    for phase, members in groups.items():
        table = Table(title=phase, title_justify="left", expand=False)
        table.add_column("Tool", style="bold cyan", no_wrap=True)
        table.add_column("Installed", justify="center")
        table.add_column("Description")
        for t in members:
            mark = "[green]yes[/]" if _installed(t) else "[red]no[/]"
            table.add_row(_name(t), mark, t.description)
        console.print(table)


@app.command()
def search(query: str = typer.Argument(..., help="Keyword to match against names and descriptions.")) -> None:
    """Fuzzy search tool names and descriptions."""
    results = catalog.search(_load(), query)
    if not results:
        console.print(f"[yellow]No tools matched[/] {escape(repr(query))}. Try `grimoire list`.")
        raise typer.Exit(1)
    table = Table()
    table.add_column("Tool", style="bold cyan", no_wrap=True)
    table.add_column("Category")
    table.add_column("Description")
    for t in results:
        table.add_row(_name(t), t.category, t.description)
    console.print(table)


@app.command()
def info(tool_name: str = typer.Argument(..., help="Tool name (typos are fuzzy-matched).")) -> None:
    """Show curated usage for a tool, then system docs."""
    tools = _load()
    tool = tools.get(tool_name.lower())
    if tool is None:
        matches = catalog.search(tools, tool_name)
        if not matches:
            console.print(f"[red]Unknown tool[/] {escape(repr(tool_name))}. Try `grimoire search`.")
            raise typer.Exit(1)
        tool = matches[0]
        console.print(f"[dim]No exact match; showing closest: {tool.name}[/]")

    installed = _installed(tool)
    head = [
        f"[bold]{tool.description}[/]",
        f"Category: {tool.category}    Binary: {tool.binary}",
        f"Installed: {'[green]yes[/]' if installed else '[red]no[/]'}",
    ]
    if tool.tags:
        head.append(f"Tags: {escape(', '.join(tool.tags))}")
    if not installed and tool.install:
        head.append(f"Install: [bold]{escape(tool.install)}[/]")
    if tool.alternatives:
        parts = []
        for name in tool.alternatives:
            alt = tools.get(name.lower())
            mark = "" if alt is None else (" [green](installed)[/]" if _installed(alt) else "")
            parts.append(f"{escape(name)}{mark}")
        head.append(f"Alternatives: {', '.join(parts)}")
    if tool.source == "generated":
        head.append("[dim]Generated metadata entry: no curated examples, see system docs below.[/]")
    if tool.requires_auth_scope:
        head.append("[yellow]Requires written authorization / defined scope.[/]")
    if tool.interactive:
        head.append(f"[yellow]Interactive framework: launch `{escape(tool.binary)}` directly; grimoire run will refuse it.[/]")
    console.print(Panel("\n".join(head), title=f"[bold cyan]{tool.name}[/]", border_style="cyan"))

    if tool.examples:
        console.print("[bold]Examples[/]")
        for ex in tool.examples:
            console.print(f"  [green]$ {escape(ex.cmd)}[/]")
            console.print(f"    [dim]{escape(ex.desc)}[/]")
        console.print()

    if tool.common_flags:
        table = Table(title="Common flags", title_justify="left")
        table.add_column("Flag", style="magenta", no_wrap=True)
        table.add_column("Meaning")
        for flag, meaning in tool.common_flags.items():
            table.add_row(escape(str(flag)), escape(str(meaning)))
        console.print(table)

    if tool.cheatsheet_url:
        console.print(f"Cheatsheet: [link={tool.cheatsheet_url}]{tool.cheatsheet_url}[/]\n")

    docs = _system_docs(tool)
    if docs:
        source, text = docs
        console.print(Panel(escape(text), title=f"System docs ({source})", border_style="blue"))
    else:
        console.print("[dim]No system docs available (tldr/man/--help).[/]")


def _confirm(text: str) -> bool:
    try:
        return typer.confirm(text, default=False)
    except typer.Abort:  # EOF at the prompt counts as "no"
        return False


def _prompt(text: str) -> str:
    """Prompt for a line; EOF/Ctrl-D counts as an empty answer."""
    try:
        return typer.prompt(text, default="", show_default=False).strip()
    except typer.Abort:
        return ""


BANNER = (
    "[bold red]AUTHORIZED TESTING ONLY[/]\n\n"
    "These tools may only be used against systems you own or have explicit, written "
    "permission to test. Unauthorized use is illegal. You are responsible for staying "
    "within your agreed scope and for every command you run. Commands run through "
    "grimoire are recorded in a local audit log."
)


def _audit(
    tool: Tool | None,
    argv: list[str] | None,
    dry_run: bool,
    outcome: str,
    exit_code: int | None,
    name: str | None = None,
    scope_override: bool = False,
    output_dir: Path | None = None,
) -> None:
    """Write exactly one audit line. `name` is used when the tool did not resolve."""
    scope = engagement.load_scope()
    engagement.append_audit(
        {
            "ts": engagement.now(),
            "tool": tool.name if tool else name,
            "binary": tool.binary if tool else None,
            "argv": argv,
            "cwd": os.getcwd(),
            "scope_ref": scope["authorization_ref"] if scope else None,
            "engagement": scope.get("name") if scope else None,
            "dry_run": dry_run,
            "outcome": outcome,
            "exit_code": exit_code,
            "scope_override": scope_override,
            "output_dir": str(output_dir) if output_dir else None,
        }
    )


def _stamp() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _new_run_dir(parent: Path, label: str) -> Path:
    base = f"{_stamp()}-{engagement.slug(label, 'run')}"
    path = parent / base
    n = 1
    while path.exists():
        n += 1
        path = parent / f"{base}-{n}"
    path.mkdir(parents=True, mode=0o700)
    return path


def _stream_and_capture(argv: list[str], run_dir: Path, tool: Tool, scope: dict | None) -> int:
    """Run argv, tee combined stdout/stderr to the terminal and run_dir/output.log, write meta.json.

    The tool sees a pipe, not a TTY, so some tools drop colour or buffer differently.
    """
    started = engagement.now()
    digest = hashlib.sha256()
    size = 0
    log = run_dir / "output.log"
    out = getattr(sys.stdout, "buffer", None)
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    reader = getattr(proc.stdout, "read1", proc.stdout.read)
    try:
        with log.open("wb") as fh:
            while True:
                chunk = reader(65536)
                if not chunk:
                    break
                fh.write(chunk)
                digest.update(chunk)
                size += len(chunk)
                if out is not None:
                    out.write(chunk)
                    out.flush()
                else:
                    sys.stdout.write(chunk.decode("utf-8", "replace"))
        rc = proc.wait()
    except KeyboardInterrupt:
        proc.terminate()
        proc.wait()
        rc = 130
    log.chmod(0o600)
    meta = {
        "tool": tool.name,
        "binary": tool.binary,
        "argv": argv,
        "started": started,
        "finished": engagement.now(),
        "exit_code": rc,
        "engagement": scope.get("name") if scope else None,
        "scope_ref": scope["authorization_ref"] if scope else None,
        "output_bytes": size,
        "output_sha256": digest.hexdigest(),
        "grimoire_version": __version__,
    }
    meta_path = run_dir / "meta.json"
    meta_path.write_text(json.dumps(meta, indent=2) + "\n")
    meta_path.chmod(0o600)
    return rc


def _run_tool(
    tool_name: str,
    args: list[str],
    dry_run: bool,
    assume_yes: bool,
    save: bool = False,
    out: Path | None = None,
    ignore_scope: bool = False,
) -> None:
    """Shared body of `run` and playbook steps. Always ends by raising typer.Exit."""
    # 1. legal banner (never auto-accepted)
    if not engagement.has_accepted():
        console.print(Panel(BANNER, border_style="red", title="Legal notice"))
        answer = _prompt("Type I AGREE to continue")
        if answer != "I AGREE":
            console.print("[red]Not accepted. Exiting.[/]")
            _audit(None, [tool_name, *args], dry_run, "banner_declined", 1, name=tool_name)
            raise typer.Exit(1)
        engagement.record_acceptance()

    # 2. resolve tool
    tools = _load()
    tool = tools.get(tool_name.lower())
    if tool is None:
        matches = catalog.search(tools, tool_name)
        if not matches:
            console.print(f"[red]Unknown tool[/] {escape(repr(tool_name))}. Try `grimoire search`.")
            _audit(None, [tool_name, *args], dry_run, "not_found", 1, name=tool_name)
            raise typer.Exit(1)
        tool = matches[0]
        console.print(f"[dim]No exact match; using closest: {tool.name}[/]")

    argv = [tool.binary, *args]

    # 3. interactive frameworks are never wrapped
    if tool.interactive:
        console.print(
            f"[yellow]{escape(tool.name)} is an interactive framework.[/] "
            f"Launch it directly: [bold]{escape(tool.binary)}[/]"
        )
        _audit(tool, argv, dry_run, "refused_interactive", None)
        raise typer.Exit(0)

    # 4. must be installed
    if not _installed(tool):
        hint = f" Install with: {escape(tool.install)}" if tool.install else ""
        console.print(f"[red]{escape(tool.binary)} is not installed.[/]{hint}")
        _audit(tool, argv, dry_run, "not_installed", 1)
        raise typer.Exit(1)

    # 5. engagement scope
    if tool.requires_auth_scope and engagement.load_scope() is None:
        console.print("[yellow]This tool requires a recorded engagement scope.[/] (Do not enter secrets.)")
        ref = _prompt("Authorization reference (ticket / contract id)")
        targets = _prompt("In-scope targets (hosts, ranges, domains)")
        if not ref or not targets:
            console.print("[red]Scope not recorded. Exiting.[/]")
            _audit(tool, argv, dry_run, "scope_missing", 1)
            raise typer.Exit(1)
        engagement.save_scope(ref, targets)
    scope = engagement.load_scope()
    override = False
    if scope:
        console.print(
            f"[bold]Active scope:[/] {escape(scope['authorization_ref'])} -> {escape(scope['targets'])}"
        )
    if scope and tool.requires_auth_scope:
        if engagement.scope_expired(scope):
            console.print(
                f"[red]Scope {escape(scope['authorization_ref'])} expired on {escape(str(scope['expires']))}.[/] "
                "Renew it with `grimoire scope set` or switch with `grimoire scope use`."
            )
            _audit(tool, argv, dry_run, "scope_expired", 1)
            raise typer.Exit(1)
        bad = [v for v in scoping.evaluate(args, scope) if v.status != "ok"]
        if bad:
            for v in bad:
                label = "excluded" if v.status == "out_of_scope" else "not in scope"
                console.print(f"[red]{escape(v.target)}[/]: {label} ({escape(v.detail)})")
            excluded = any(v.status == "out_of_scope" for v in bad)
            if excluded or not ignore_scope:
                hint = "" if excluded else " Use --ignore-scope to override (this is logged)."
                console.print(f"[red]Refusing to run: target outside the engagement scope.[/]{hint}")
                _audit(tool, argv, dry_run, "out_of_scope" if excluded else "target_not_in_scope", 1)
                raise typer.Exit(1)
            override = True
            console.print("[yellow]--ignore-scope: continuing; the override is recorded in the audit log.[/]")

    # 6. show exact command
    console.print(f"[bold]Command:[/] [green]{escape(shlex.join(argv))}[/]")
    run_dir: Path | None = None
    if save:
        run_dir = out if out is not None else engagement.runs_dir(scope) / f"{_stamp()}-{engagement.slug(tool.name)}"
        console.print(f"[dim]Output will be saved to {escape(str(run_dir))}[/]")
    if dry_run:
        console.print("\\[dry-run] not executed")
        _audit(tool, argv, True, "dry_run", None, scope_override=override)
        raise typer.Exit(0)
    if not assume_yes and not _confirm("Execute?"):
        console.print("Aborted.")
        _audit(tool, argv, False, "aborted", None, scope_override=override)
        raise typer.Exit(0)

    # 7. execute: list args, no shell, streamed to the terminal
    try:
        if run_dir is not None:
            run_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            rc = _stream_and_capture(argv, run_dir, tool, scope)
        else:
            rc = subprocess.run(argv).returncode
    except OSError as exc:
        console.print(f"[red]Failed to execute:[/] {escape(str(exc))}")
        _audit(tool, argv, False, "launch_failed", 127, scope_override=override, output_dir=run_dir)
        raise typer.Exit(127)

    # 8. audit
    _audit(tool, argv, False, "executed", rc, scope_override=override, output_dir=run_dir)
    raise typer.Exit(rc)


@app.command(context_settings={"allow_extra_args": True, "ignore_unknown_options": True})
def run(
    ctx: typer.Context,
    tool_name: str = typer.Argument(..., help="Tool to run; everything after it is passed through."),
    dry_run: bool = typer.Option(False, "--dry-run", help="Show the command and log it, but do not execute."),
    assume_yes: bool = typer.Option(False, "--yes", "-y", help="Skip the y/N confirmation (never the legal banner)."),
    save: bool = typer.Option(False, "--save", help="Save combined output and metadata under the engagement's runs directory."),
    out: Optional[Path] = typer.Option(None, "--out", help="Save output to this directory (implies --save)."),
    ignore_scope: bool = typer.Option(False, "--ignore-scope", help="Run even if a target is not in scope (logged; never overrides exclusions)."),
) -> None:
    """Show the exact command, confirm, then execute it with output streamed."""
    _run_tool(tool_name, list(ctx.args), dry_run, assume_yes, save or out is not None, out, ignore_scope)


scope_app = typer.Typer(help="Manage engagement scope: in/out-of-scope targets, expiry, named engagements.", no_args_is_help=True)
app.add_typer(scope_app, name="scope")


def _print_scope(scope: dict) -> None:
    allowed, excluded = scoping.scope_entries(scope)
    table = Table(show_header=False, box=None)
    table.add_column(style="bold")
    table.add_column()
    table.add_row("Engagement", escape(scope.get("name") or "-"))
    table.add_row("Authorization", escape(scope["authorization_ref"]))
    table.add_row("Targets", escape(scope["targets"]))
    table.add_row("Enforced in-scope", escape(", ".join(map(str, allowed))) or "[yellow]none parsed; targets are not checked[/]")
    table.add_row("Excluded", escape(", ".join(map(str, excluded))) or "-")
    exp = scope.get("expires")
    state = " [red](EXPIRED)[/]" if engagement.scope_expired(scope) else ""
    table.add_row("Expires", (escape(exp) + state) if exp else "-")
    console.print(table)


@scope_app.command("show")
def scope_show() -> None:
    """Show the active scope."""
    scope = engagement.load_scope()
    if scope is None:
        console.print("[yellow]No active scope.[/] Create one with `grimoire scope set`.")
        raise typer.Exit(1)
    _print_scope(scope)


@scope_app.command("set")
def scope_set(
    ref: Optional[str] = typer.Option(None, "--ref", help="Authorization reference (ticket / contract id)."),
    in_scope: Optional[str] = typer.Option(None, "--in", help="In-scope hosts, CIDRs, domains (comma separated)."),
    out_of_scope: Optional[str] = typer.Option(None, "--out", help="Excluded hosts, CIDRs, domains (comma separated)."),
    expires: Optional[str] = typer.Option(None, "--expires", help="Last day of the engagement, YYYY-MM-DD."),
    name: Optional[str] = typer.Option(None, "--name", help="Engagement name (default: derived from --ref)."),
) -> None:
    """Record the active scope and save it as a named engagement. Do not enter secrets."""
    ref = ref or _prompt("Authorization reference (ticket / contract id)")
    in_text = in_scope or _prompt("In-scope targets (hosts, CIDRs, domains; comma separated)")
    if not ref or not in_text:
        console.print("[red]Both an authorization reference and in-scope targets are required.[/]")
        raise typer.Exit(1)
    entries = scoping.split_entries(in_text)
    unparsed = [e for e in entries if scoping.parse_entry(e) is None]
    if unparsed:
        console.print(f"[red]Cannot parse as IP, CIDR or domain:[/] {escape(', '.join(unparsed))}")
        raise typer.Exit(1)
    excl = scoping.split_entries(out_of_scope) if out_of_scope else []
    bad_excl = [e for e in excl if scoping.parse_entry(e) is None]
    if bad_excl:
        console.print(f"[red]Cannot parse exclusions:[/] {escape(', '.join(bad_excl))}")
        raise typer.Exit(1)
    if expires:
        try:
            expires = engagement.parse_expiry(expires)
        except ValueError:
            console.print("[red]--expires must be YYYY-MM-DD.[/]")
            raise typer.Exit(1)
    scope = engagement.save_scope(ref, in_text, name=name, in_scope=entries, out_of_scope=excl, expires=expires)
    console.print("[green]Scope recorded.[/]")
    _print_scope(scope)


@scope_app.command("list")
def scope_list() -> None:
    """List saved engagements (the active one is marked)."""
    saved = engagement.list_scopes()
    if not saved:
        console.print("[dim]No saved engagements.[/]")
        return
    active = (engagement.load_scope() or {}).get("name")
    table = Table()
    for col in ("", "Name", "Authorization", "Targets", "Expires"):
        table.add_column(col)
    for sc in saved:
        table.add_row("*" if sc.get("name") == active else "", escape(sc.get("name", "-")),
                      escape(sc["authorization_ref"]), escape(sc["targets"]), escape(sc.get("expires", "-")))
    console.print(table)


@scope_app.command("use")
def scope_use(name: str = typer.Argument(..., help="Saved engagement name.")) -> None:
    """Switch the active scope to a saved engagement."""
    scope = engagement.use_scope(name)
    if scope is None:
        console.print(f"[red]No saved engagement {escape(repr(name))}.[/] See `grimoire scope list`.")
        raise typer.Exit(1)
    console.print(f"[green]Active engagement:[/] {escape(scope['name'])}")


@scope_app.command("clear")
def scope_clear() -> None:
    """Clear the active scope (saved engagements are kept)."""
    console.print("Active scope cleared." if engagement.clear_scope() else "[dim]No active scope.[/]")


@scope_app.command("check")
def scope_check(targets: list[str] = typer.Argument(..., help="Hosts, IPs, CIDRs or URLs to test.")) -> None:
    """Report whether targets fall inside the active scope. Exits 1 if any do not."""
    scope = engagement.load_scope()
    if scope is None:
        console.print("[yellow]No active scope.[/]")
        raise typer.Exit(1)
    verdicts = scoping.evaluate(targets, scope)
    if not verdicts:
        console.print("[yellow]Nothing to check[/]: no targets recognised, or the scope has no parseable entries.")
        raise typer.Exit(1)
    colour = {"ok": "green", "not_in_scope": "red", "out_of_scope": "red"}
    for v in verdicts:
        console.print(f"[{colour[v.status]}]{v.status:<13}[/] {escape(v.target)}")
    raise typer.Exit(0 if all(v.status == "ok" for v in verdicts) else 1)


@app.command()
def runs(
    count: int = typer.Option(10, "--count", "-n", help="How many recent runs to show."),
    all_engagements: bool = typer.Option(False, "--all", help="Include every engagement, not only the active one."),
) -> None:
    """List runs saved with `run --save`, newest first."""
    scope = engagement.load_scope()
    root = engagement.runs_dir(scope).parent if all_engagements else engagement.runs_dir(scope)
    metas = sorted(root.rglob("meta.json"), key=lambda p: p.parent.name, reverse=True)
    rows = []
    for path in metas:
        try:
            m = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        rows.append((path.parent, m))
    if not rows:
        console.print("[dim]No saved runs. Use `run --save`.[/]")
        return
    table = Table()
    for col in ("Started", "Tool", "Exit", "Bytes", "Directory"):
        table.add_column(col)
    for d, m in rows[:count]:
        table.add_row(escape(str(m.get("started", "-"))), escape(str(m.get("tool", "-"))),
                      str(m.get("exit_code", "-")), str(m.get("output_bytes", "-")), escape(str(d)))
    console.print(table)


@app.command()
def install(
    names: list[str] = typer.Argument(None, help="Tools to install."),
    missing: bool = typer.Option(False, "--missing", help="Install every cataloged tool that is not installed."),
    category: Optional[str] = typer.Option(None, "--category", "-c", help="With --missing, only this category."),
    dry_run: bool = typer.Option(False, "--dry-run", help="Show what would run; change nothing."),
    assume_yes: bool = typer.Option(False, "--yes", "-y", help="Skip the per-tool confirmation."),
) -> None:
    """Install tools using the catalog's install command (apt, pip, pipx, go, cargo, gem, npm only)."""
    tools = _load()
    if missing:
        pool = catalog.by_phase(tools, category)
        if category and not pool:
            console.print(f"[red]No tools in category {escape(category)!r}.[/]")
            raise typer.Exit(1)
        chosen = [t for members in pool.values() for t in members if not _installed(t)]
    elif names:
        chosen = []
        for n in names:
            t = tools.get(n.lower())
            if t is None:
                console.print(f"[red]Unknown tool[/] {escape(repr(n))}. Try `grimoire search`.")
                raise typer.Exit(1)
            chosen.append(t)
    else:
        console.print("Give tool names, or use --missing (optionally with -c CATEGORY).")
        raise typer.Exit(1)
    if not chosen:
        console.print("[green]Nothing to install.[/]")
        return

    failures = 0
    for t in chosen:
        if _installed(t):
            console.print(f"[dim]{escape(t.name)}: already installed[/]")
            continue
        plan = installer.plan(t.install)
        if not plan.runnable:
            console.print(f"[yellow]{escape(t.name)}: manual install[/] ({plan.manual}). {escape(t.install)}")
            _audit(t, None, dry_run, "install_manual", None)
            continue
        if "apt" in plan.managers or "apt-get" in plan.managers:
            if shutil.which("apt") is None and shutil.which("apt-get") is None:
                console.print(f"[yellow]{escape(t.name)}: apt is not available on this system.[/] {escape(t.install)}")
                _audit(t, plan.steps[0], dry_run, "install_unavailable", None)
                continue
        for step in plan.steps:
            console.print(f"[bold]{escape(t.name)}:[/] [green]{escape(shlex.join(step))}[/]")
        if dry_run:
            console.print("\\[dry-run] not executed")
            _audit(t, plan.steps[0], True, "install_dry_run", None)
            continue
        if not assume_yes and not _confirm(f"Install {t.name}?"):
            console.print("Skipped.")
            _audit(t, plan.steps[0], False, "install_aborted", None)
            continue
        rc = 0
        for step in plan.steps:
            try:
                rc = subprocess.run(step).returncode
            except OSError as exc:
                console.print(f"[red]Failed to execute:[/] {escape(str(exc))}")
                _audit(t, step, False, "install_launch_failed", 127)
                rc = 127
                break
            _audit(t, step, False, "install_executed" if rc == 0 else "install_failed", rc)
            if rc != 0:
                break
        if rc != 0:
            failures += 1
            console.print(f"[red]{escape(t.name)}: install failed (exit {rc}).[/]")
        elif not _installed(t):
            failures += 1
            console.print(
                f"[yellow]{escape(t.name)}: the command succeeded but `{escape(t.binary)}` is not on PATH.[/] "
                "The catalog's binary name may be wrong, or your PATH needs a refresh."
            )
        else:
            console.print(f"[green]{escape(t.name)}: installed.[/]")
    raise typer.Exit(1 if failures else 0)


playbook_app = typer.Typer(help="Run ordered sequences of tools with variables (recon workflows).", no_args_is_help=True)
app.add_typer(playbook_app, name="playbook")


def _load_playbooks() -> dict[str, playbooks.Playbook]:
    try:
        return playbooks.load_playbooks(playbooks.default_playbook_dir(), engagement.base_dir() / "playbooks")
    except Exception as exc:
        console.print(f"[red]Failed to load playbooks:[/] {escape(str(exc))}")
        raise typer.Exit(2)


def _find_playbook(name: str) -> playbooks.Playbook:
    books = _load_playbooks()
    pb = books.get(name.strip().lower())
    if pb is None:
        console.print(f"[red]Unknown playbook[/] {escape(repr(name))}. Known: {escape(', '.join(sorted(books)) or 'none')}")
        raise typer.Exit(1)
    return pb


@playbook_app.command("list")
def playbook_list() -> None:
    """List available playbooks (bundled, plus any in the grimoire config dir's playbooks/)."""
    books = _load_playbooks()
    if not books:
        console.print("[dim]No playbooks found.[/]")
        return
    table = Table()
    for col in ("Playbook", "Steps", "Variables", "Description"):
        table.add_column(col)
    for pb in sorted(books.values(), key=lambda b: b.name):
        table.add_row(pb.name, str(len(pb.steps)), escape(", ".join(pb.vars) or "-"), escape(pb.description))
    console.print(table)


@playbook_app.command("show")
def playbook_show(name: str = typer.Argument(..., help="Playbook name.")) -> None:
    """Show a playbook's variables and steps."""
    pb = _find_playbook(name)
    console.print(f"[bold]{escape(pb.name)}[/]: {escape(pb.description)}")
    for key, var in pb.vars.items():
        default = f" (default: {escape(var.default)})" if var.default is not None else " [yellow](required)[/]"
        console.print(f"  var [cyan]{escape(key)}[/]{default} {escape(var.desc)}")
    for i, step in enumerate(pb.steps, 1):
        flag = " [dim](continues on error)[/]" if step.continue_on_error else ""
        console.print(f"  {i}. [green]{escape(step.tool)} {escape(step.args)}[/]{flag}")
        if step.desc:
            console.print(f"     [dim]{escape(step.desc)}[/]")


@playbook_app.command("run")
def playbook_run(
    name: str = typer.Argument(..., help="Playbook name."),
    var: Optional[list[str]] = typer.Option(None, "--var", "-v", help="Variable as name=value (repeatable)."),
    dry_run: bool = typer.Option(False, "--dry-run", help="Show every command and log it; execute nothing."),
    assume_yes: bool = typer.Option(False, "--yes", "-y", help="Skip the one-time plan confirmation (never the legal banner)."),
    ignore_scope: bool = typer.Option(False, "--ignore-scope", help="Allow targets outside scope (logged; never overrides exclusions)."),
) -> None:
    """Run every step in order. Output of each step is saved; scope is enforced per step."""
    pb = _find_playbook(name)
    tools = _load()
    problems = playbooks.validate(pb, tools)
    if problems:
        for pr in problems:
            console.print(f"[red]{escape(pb.name)}:[/] {escape(pr)}")
        raise typer.Exit(1)

    supplied: dict[str, str] = {}
    for item in var or []:
        key, sep, value = item.partition("=")
        if not sep or not key:
            console.print(f"[red]--var expects name=value, got[/] {escape(repr(item))}")
            raise typer.Exit(1)
        supplied[key.strip()] = value
    try:
        values = playbooks.resolve_values(pb, supplied)
    except KeyError as exc:
        console.print(f"[red]Unknown variable(s):[/] {escape(str(exc.args[0]))}. Declared: {escape(', '.join(pb.vars) or 'none')}")
        raise typer.Exit(1)
    for key in playbooks.missing_required(pb, values):
        answer = _prompt(f"{key} ({pb.vars[key].desc or 'required'})")
        if not answer:
            console.print(f"[red]Missing required variable {escape(key)}.[/]")
            raise typer.Exit(1)
        values[key] = answer

    for key, value in list(values.items()):
        if not wordlists.is_reference(value):
            continue
        ref = value[len(wordlists.PREFIX):]
        hit = wordlists.resolve(ref)
        if hit is None and dry_run:
            hit = Path(wordlists.expected(ref) or ref)
            console.print(f"[yellow]No {escape(ref)} wordlist on this host; the dry run assumes {escape(str(hit))}.[/]")
        if hit is None:
            console.print(
                f"[red]No wordlist found for {escape(repr(ref))}.[/] See `grimoire wordlists --all`, "
                f"or pass your own: -v {escape(key)}=/path/to/list.txt"
            )
            raise typer.Exit(1)
        values[key] = str(hit)

    scope = engagement.load_scope()
    out_dir = engagement.runs_dir(scope) / f"{_stamp()}-playbook-{pb.name}"
    values["out"] = str(out_dir)
    try:
        plan = [(step, tools[step.tool.lower()], playbooks.render_step(step, values)) for step in pb.steps]
    except (KeyError, ValueError) as exc:
        console.print(f"[red]Cannot render steps:[/] {escape(str(exc))}")
        raise typer.Exit(1)

    console.print(f"[bold]Playbook {escape(pb.name)}[/]: {escape(pb.description)}")
    for i, (step, tool, args) in enumerate(plan, 1):
        mark = "" if _installed(tool) else " [red](not installed)[/]"
        console.print(f"  {i}. [green]{escape(shlex.join([tool.binary, *args]))}[/]{mark}")

    absent = [t.name for _, t, _ in plan if not _installed(t)]
    if absent:
        console.print(f"[red]Missing tools:[/] {escape(', '.join(dict.fromkeys(absent)))}. Install with `grimoire install <tool>`.")
        raise typer.Exit(1)

    # refuse before anything runs if a later step would be out of scope
    if scope and not engagement.scope_expired(scope):
        for i, (step, tool, args) in enumerate(plan, 1):
            if not tool.requires_auth_scope:
                continue
            bad = [v for v in scoping.evaluate(args, scope) if v.status != "ok"]
            excluded = any(v.status == "out_of_scope" for v in bad)
            if bad and (excluded or not ignore_scope):
                for v in bad:
                    console.print(f"[red]step {i}: {escape(v.target)}[/] {escape(v.status)}")
                console.print("[red]Refusing to start: a step targets something outside the engagement scope.[/]")
                _audit(None, ["playbook", pb.name], dry_run, "out_of_scope" if excluded else "target_not_in_scope", 1, name=f"playbook:{pb.name}")
                raise typer.Exit(1)

    if not dry_run:
        if not assume_yes and not _confirm(f"Run these {len(plan)} commands in order?"):
            console.print("Aborted.")
            _audit(None, ["playbook", pb.name], False, "aborted", None, name=f"playbook:{pb.name}")
            raise typer.Exit(0)
        out_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        console.print(f"[dim]Saving output under {escape(str(out_dir))}[/]")

    results: list[dict] = []
    stop_code = 0
    for i, (step, tool, args) in enumerate(plan, 1):
        if stop_code:
            results.append({"step": i, "tool": tool.name, "status": "skipped", "exit_code": None})
            continue
        console.print(f"\n[bold]Step {i}/{len(plan)}: {escape(tool.name)}[/] {escape(step.desc)}")
        try:
            _run_tool(tool.name, args, dry_run, True, True, out_dir / f"{i:02d}-{engagement.slug(tool.name)}", ignore_scope)
            code = 0
        except typer.Exit as exc:
            code = exc.exit_code or 0
        status = "ok" if code == 0 else ("failed-continued" if step.continue_on_error else "failed")
        results.append({"step": i, "tool": tool.name, "status": status, "exit_code": code})
        if code != 0 and not step.continue_on_error:
            stop_code = code
            console.print(f"[red]Step {i} failed (exit {code}); stopping.[/]")
    if not dry_run:
        summary = {"playbook": pb.name, "values": {k: v for k, v in values.items() if k != "out"},
                   "started": engagement.now(), "engagement": scope.get("name") if scope else None, "steps": results}
        summary_path = out_dir / "playbook.json"
        summary_path.write_text(json.dumps(summary, indent=2) + "\n")
        summary_path.chmod(0o600)
    table = Table()
    for col in ("Step", "Tool", "Result"):
        table.add_column(col)
    for r in results:
        table.add_row(str(r["step"]), escape(r["tool"]), r["status"] if r["exit_code"] in (None, 0) else f"{r['status']} ({r['exit_code']})")
    console.print(table)
    raise typer.Exit(stop_code)


@app.command()
def update(


    check: bool = typer.Option(False, "--check", help="Only report whether an update is available; do not pull."),
) -> None:
    """Update a git-checkout install by fast-forwarding; refuses on a dirty tree."""
    raise typer.Exit(_do_update(check))


@app.command()
def detect() -> None:
    """Report which cataloged tools are installed, with versions."""
    tools = _load()
    table = Table()
    table.add_column("Tool", style="bold cyan", no_wrap=True)
    table.add_column("Status")
    table.add_column("Version")
    found = 0
    for t in sorted(tools.values(), key=lambda t: t.name):
        if _installed(t):
            found += 1
            table.add_row(t.name, "[green]installed[/]", escape(_version(t)))
        else:
            table.add_row(t.name, "[red]missing[/]", "-")
    console.print(table)
    console.print(f"[bold]{found}/{len(tools)} installed[/]")


@app.command("wordlists")
def wordlists_cmd(
    kind: Optional[str] = typer.Option(None, "--kind", "-k", help="Only this kind: " + ", ".join(wordlists.kinds()) + "."),
    show_all: bool = typer.Option(False, "--all", help="Include wordlists that are not on this host."),
    path_of: Optional[str] = typer.Option(None, "--path", help="Print only the path of a wordlist name or kind (exit 1 if none)."),
) -> None:
    """Show common wordlists and where they are on this host. Read-only."""
    if path_of:
        hit = wordlists.resolve(path_of)
        if hit is None:
            console.print(f"[red]No wordlist found for[/] {escape(repr(path_of))}", highlight=False)
            raise typer.Exit(1)
        print(hit)
        return
    if kind and kind.lower() not in wordlists.kinds():
        console.print(f"[red]Unknown kind[/] {escape(repr(kind))}. Known: {', '.join(wordlists.kinds())}")
        raise typer.Exit(1)
    table = Table()
    for col in ("Name", "Kind", "Size", "Path"):
        table.add_column(col)
    shown = 0
    for wl in wordlists.REGISTRY:
        if kind and wl.kind != kind.lower():
            continue
        hit = wordlists.locate(wl)
        gz = None if hit else wordlists.compressed(wl)
        if hit is None and gz is None and not show_all:
            continue
        shown += 1
        if hit:
            table.add_row(wl.name, wl.kind, _size(hit), escape(str(hit)))
        elif gz:
            table.add_row(wl.name, wl.kind, "[yellow]gzip[/]", escape(f"{gz} (run: gunzip -k {gz})"))
        else:
            table.add_row(wl.name, wl.kind, "[red]missing[/]", escape(wl.paths[0]))
    if not shown:
        console.print("[yellow]No known wordlists found.[/] Install some with `grimoire install seclists` or `apt install wordlists dirb`.")
        return
    console.print(table)


def _size(path: Path) -> str:
    try:
        n = path.stat().st_size
    except OSError:
        return "-"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return "-"


@app.command()
def doctor(

    urls: bool = typer.Option(False, "--urls", help="Also check that each cheatsheet URL is reachable (makes network requests)."),
    missing: bool = typer.Option(False, "--missing", help="List missing tools with their install commands."),
) -> None:
    """Check catalog health: lint entries, count missing tools, optionally verify URLs. Never runs a tool."""
    tools = _load()
    issues = doctor_checks.lint(tools)
    if urls:
        issues += doctor_checks.check_urls(tools.values())
    absent = sorted((t for t in tools.values() if not _installed(t)), key=lambda t: t.name)
    if issues:
        table = Table()
        table.add_column("Tool", style="bold cyan", no_wrap=True)
        table.add_column("Problem")
        for i in issues:
            table.add_row(escape(i.tool), escape(i.problem))
        console.print(table)
    console.print(f"[bold]{len(tools)} tools, {len(tools) - len(absent)} installed, {len(absent)} missing, {len(issues)} catalog issue(s)[/]")
    if missing:
        for t in absent:
            console.print(f"  {escape(t.name):<16} {escape(t.install) if t.install else '[dim]no install command[/]'}")
    if not urls:
        console.print("[dim]Add --urls to verify cheatsheet links.[/]")
    raise typer.Exit(1 if issues else 0)


@app.command()
def export(
    fmt: str = typer.Option("md", "--format", "-f", help="Output format: md or json."),
    category: Optional[str] = typer.Option(None, "--category", "-c", help="Only this category."),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Write to a file instead of stdout."),
) -> None:
    """Export the catalog as a Markdown cheatsheet or JSON. Read-only; never runs a tool."""
    fmt = fmt.strip().lower()
    if fmt not in export_mod.FORMATS:
        console.print(f"[red]Unknown format {escape(fmt)!r}.[/] Use one of: {', '.join(export_mod.FORMATS)}")
        raise typer.Exit(1)
    tools = _load()
    if category and not catalog.by_phase(tools, category):
        known = ", ".join(sorted({t.category for t in tools.values()}))
        console.print(f"[red]No tools in category {escape(category)!r}.[/] Known: {escape(known)}")
        raise typer.Exit(1)
    text = export_mod.render(tools, fmt, category)
    if output:
        try:
            output.write_text(text, encoding="utf-8")
        except OSError as exc:
            console.print(f"[red]Cannot write {escape(str(output))}:[/] {escape(str(exc))}")
            raise typer.Exit(1)
        console.print(f"Wrote {escape(str(output))}")
    else:
        print(text, end="")


# --------------------------------------------------------------------------
# interactive shell
# --------------------------------------------------------------------------
META = ("help", "clear", "exit", "quit", "history")
SHELL_HELP = """[bold]Commands[/]
  list [-c CAT] [-t TAG] [--installed|--missing]   tools by category with install status
  search QUERY         fuzzy search
  info TOOL            curated usage + system docs (a bare tool name works too)
  run TOOL [ARGS]      show command, confirm, execute (--dry-run to preview, --save to keep output)
  scope show|set|list|use|clear|check   engagement scope, exclusions, expiry
  runs                 saved run output for this engagement
  playbook list|show|run NAME [--var k=v]   multi-step workflows
  detect               installed tools and versions
  wordlists [--all]    common wordlists present on this host
  install TOOL...|--missing [-c CAT]   install via the catalog (apt/pip/pipx/go/cargo/gem/npm)
  doctor [--urls] [--missing]  catalog health check
  export [-f md|json] [-c CATEGORY] [-o FILE]  dump the catalog
  update [--check]     fast-forward this git checkout from origin
  history              last 20 commands from this machine's shell history
  help | clear | exit  shell meta commands  (Ctrl-L also clears the screen)"""

TOOLBAR_TARGETS_MAX = 50
HISTORY_SHOWN = 20


# ---- pure helpers (unit-tested; no terminal needed) ---------------------------------
def prompt_fragments(scope: dict | None) -> list[tuple[str, str]]:
    """Prompt as prompt_toolkit style fragments: `grimoire ❯ ` or `grimoire[<ref>] ❯ `."""
    parts = [("class:prompt", "grimoire")]
    if scope:
        parts.append(("class:scope", f"[{scope['authorization_ref']}]"))
    parts.append(("class:arrow", " ❯ "))
    return parts


def toolbar_text(scope: dict | None, total: int, installed: int) -> str:
    """Bottom toolbar text. Pure function of (scope, total, installed)."""
    if scope:
        targets = scope["targets"]
        if len(targets) > TOOLBAR_TARGETS_MAX:
            targets = targets[: TOOLBAR_TARGETS_MAX - 1] + "…"
        scope_part = f"scope: {scope['authorization_ref']} → {targets}"
    else:
        scope_part = "no scope set"
    return f" {scope_part}  │  {total} tools  │  {installed} installed "


def welcome_lines(version: str, total: int, installed: int, scope: dict | None) -> list[str]:
    scope_line = f"scope: {scope['authorization_ref']} → {scope['targets']}" if scope else "no scope set"
    return [f"grimoire {version}", f"{total} tools · {installed} installed", scope_line]


def history_entries(path: Path) -> list[str]:
    """Commands from a prompt_toolkit FileHistory file ('# timestamp' then '+line' rows)."""
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return []
    entries: list[str] = []
    current: list[str] | None = None
    for line in text.splitlines():
        if line.startswith("#"):  # a new entry begins
            if current:
                entries.append("\n".join(current))
            current = []
        elif line.startswith("+"):
            if current is None:
                current = []
            current.append(line[1:])
    if current:
        entries.append("\n".join(current))
    return entries


def history_view(path: Path, count: int = HISTORY_SHOWN) -> list[tuple[int, str]]:
    """The last `count` commands as (absolute position, command)."""
    entries = history_entries(path)
    start = max(0, len(entries) - count)
    return [(start + i + 1, e.replace("\n", " ")) for i, e in enumerate(entries[start:])]


def _install_status(tools: dict[str, Tool]) -> dict[str, bool]:
    """One which() pass over the catalog. Called once at shell startup, never per render."""
    return {name: _installed(tool) for name, tool in tools.items()}


def _known_commands(cmd: Any) -> set[str]:
    return set(getattr(cmd, "commands", {}) or {}) | set(META) | {"shell"}


def dispatch_line(cmd: Any, line: str) -> bool:
    """Parse and run one REPL line. Returns False when the shell should exit.

    Never raises: a bad line or a typer.Exit must not kill the shell.
    """
    try:
        argv = shlex.split(line)
    except ValueError as exc:
        console.print(f"[red]Parse error:[/] {escape(str(exc))}")
        _audit(None, None, False, "bad_input", 2)
        return True
    if not argv:
        return True
    head = argv[0].lower()
    if head in ("exit", "quit"):
        return False
    if head == "help":
        console.print(SHELL_HELP)
        return True
    if head == "clear":
        console.clear()
        return True
    if head == "history":
        rows = history_view(engagement.history_path())
        if not rows:
            console.print("[dim]No history yet.[/]")
        for number, text in rows:
            console.print(f"{number:>5}  {text}", markup=False, highlight=False)
        return True
    if head == "shell":
        console.print("[yellow]Already in the shell.[/]")
        return True
    if head not in _known_commands(cmd):
        # bare tool name -> `info <tool>` (read-only, not audited)
        try:
            is_tool = head in _load()
        except (typer.Exit, Exception):
            is_tool = False
        if is_tool and len(argv) == 1:
            argv = ["info", argv[0]]
        elif is_tool:
            console.print(f"[dim]Tip: `info {escape(head)}` shows usage; `run {escape(head)} ...` executes it.[/]")
    try:
        cmd.main(args=argv, prog_name="grimoire", standalone_mode=False)
    except (typer.Exit, SystemExit):
        pass
    except typer.Abort:
        console.print("[yellow]Aborted.[/]")
    except Exception as exc:  # usage errors, bugs: report and keep the loop alive
        fmt = getattr(exc, "format_message", None)  # click usage errors
        console.print(f"[red]{escape(fmt() if callable(fmt) else str(exc))}[/]")
        if any(c.__name__ == "UsageError" for c in type(exc).__mro__):
            # malformed args never reached the command body, so nothing else logged it
            _audit(None, argv, False, "bad_input", 2, name=argv[0])
    return True


def _usage_completions(tool: Tool) -> list[tuple[str, str, str]]:
    """(completion, display, meta) triples drawn only from the tool's catalog entry."""
    out: list[tuple[str, str, str]] = []
    for flag, meaning in tool.common_flags.items():
        parts = flag.split()
        out.append((parts[0] if parts else flag, flag, meaning))
    leads = {tool.binary.lower(), tool.name.lower()}
    for ex in tool.examples:
        parts = ex.cmd.split(None, 1)
        if parts and parts[0].lower() in leads:
            args = parts[1] if len(parts) > 1 else ""
        else:
            args = ex.cmd
        if args:
            out.append((args, args, ex.desc))
    return out


def _build_completer(tools: dict[str, Tool] | None = None, status: dict[str, bool] | None = None):
    """Fuzzy, tool-aware completer. UI only: it never affects dispatch, audit or run.

    - first word: command names and tool names
    - `info`/`run <partial>`: tool names (`<category> · installed|missing`)
    - `list -c <partial>`: categories
    - `run <tool> ...` and bare `<tool> ...`: that tool's catalog flags and examples
    """
    from prompt_toolkit.completion import Completer, Completion, FuzzyCompleter

    from .models import category_sort_key

    tools = tools if tools is not None else _load()
    status = status if status is not None else _install_status(tools)
    meta = {
        t.name: f"{t.category} · {'installed' if status.get(key) else 'missing'}"
        for key, t in tools.items()
    }
    counts: dict[str, int] = {}
    for t in tools.values():
        counts[t.category] = counts.get(t.category, 0) + 1
    cats = sorted(set(KNOWN_CATEGORY_ORDER) | set(counts), key=category_sort_key)
    cat_meta = {c: f"{counts.get(c, 0)} tools" for c in cats}
    commands = ["info", "run", "list", "search", "detect", "update", "history", "help", "clear", "exit", "quit"]
    name_items = [(n, n, m) for n, m in sorted(meta.items())]

    class GrimoireCompleter(Completer):
        def get_completions(self, document, complete_event):
            text = document.text_before_cursor
            done = text.split()
            current = "" if (not text or text[-1].isspace()) else done.pop()

            def emit(items):
                for value, display, meta_text in items:
                    if value.lower().startswith(current.lower()):
                        yield Completion(value, start_position=-len(current), display=display, display_meta=meta_text)

            if not done:  # still typing the first word
                yield from emit([(c, c, "") for c in commands] + name_items)
                return
            first = done[0].lower()
            if first in ("info", "run"):
                if len(done) == 1:
                    yield from emit(name_items)
                elif first == "run" and (tool := tools.get(done[1].lower())):
                    yield from emit(_usage_completions(tool))
            elif first == "list":
                if done[-1] in ("-c", "--category"):
                    yield from emit([(c, c, cat_meta[c]) for c in cats])
                elif len(done) == 1:
                    yield from emit([("-c", "-c", "filter by category"), ("--category", "--category", "filter by category")])
            elif first not in commands and (tool := tools.get(first)):
                yield from emit(_usage_completions(tool))

    return FuzzyCompleter(GrimoireCompleter(), WORD=True)


def _build_key_bindings():
    from prompt_toolkit.key_binding import KeyBindings

    kb = KeyBindings()

    @kb.add("c-l")
    def _clear_screen(event) -> None:
        event.app.renderer.clear()  # redraws the prompt; the loop keeps running

    return kb


def _print_welcome(total: int, installed: int, scope: dict | None) -> None:
    from rich.box import ROUNDED
    from rich.text import Text

    title, counts, scope_line = welcome_lines(__version__, total, installed, scope)
    body = Text()
    body.append(counts + "\n", style="bold")
    body.append(scope_line, style="yellow" if scope else "dim")
    console.print(Panel(body, title=f"[bold cyan]{escape(title)}[/]", box=ROUNDED, expand=False, padding=(0, 2)))
    console.print("Type help for commands, exit to quit.")


@app.command()
def shell() -> None:
    """Interactive REPL with tool-name autocomplete."""
    from prompt_toolkit import PromptSession
    from prompt_toolkit.auto_suggest import AutoSuggestFromHistory
    from prompt_toolkit.history import FileHistory
    from prompt_toolkit.styles import Style

    cmd = typer.main.get_command(app)
    hist = engagement.history_path()
    hist.touch(mode=0o600, exist_ok=True)
    hist.chmod(0o600)

    tools = _load()  # cached
    status = _install_status(tools)  # the only which() pass for this session
    total, installed = len(tools), sum(status.values())
    session = PromptSession(
        history=FileHistory(str(hist)),
        completer=_build_completer(tools, status),
        auto_suggest=AutoSuggestFromHistory(),
        key_bindings=_build_key_bindings(),
        style=Style.from_dict({"prompt": "ansicyan bold", "scope": "ansiyellow", "arrow": "ansigreen bold"}),
    )

    global _IN_SHELL
    _print_welcome(total, installed, engagement.load_scope())
    _IN_SHELL = True
    try:
        while True:
            scope = engagement.load_scope()  # re-read per prompt: `run` may have just recorded one
            try:
                line = session.prompt(
                    prompt_fragments(scope),
                    bottom_toolbar=[("", toolbar_text(scope, total, installed))],
                )
            except KeyboardInterrupt:
                continue  # cancel the current line
            except EOFError:
                break  # Ctrl-D
            if not dispatch_line(cmd, line):
                break
    finally:
        _IN_SHELL = False


if __name__ == "__main__":
    app()
