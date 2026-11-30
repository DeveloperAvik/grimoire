"""Catalog health checks behind `grimoire doctor`.

Pure functions with injectable I/O so they are testable offline. Nothing here
executes a cataloged binary.
"""

from __future__ import annotations

import ipaddress
import re
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from .models import KNOWN_CATEGORY_ORDER, Tool

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8")]
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# Binaries that are intentionally shared by two entries.
SHARED_BINARIES = {("nmap", "nmap-nse")}


def example_uses_binary(cmd: str, binary: str) -> bool:
    """True if any stage of a (possibly piped) example command runs `binary`."""
    for stage in cmd.split("|"):
        words = re.sub(r"^\s*sudo\s+", "", stage).split()
        first = words[0].rsplit("/", 1)[-1] if words else ""
        if first and (first.startswith(binary) or binary.startswith(first)):
            return True
    return False


@dataclass(frozen=True)
class Issue:
    tool: str
    problem: str


def lint(tools: dict[str, Tool]) -> list[Issue]:
    """Static checks on catalog entries. Example/install rules apply to curated entries only."""
    issues: list[Issue] = []
    seen: dict[str, str] = {}
    for t in tools.values():
        def bad(msg: str, name: str = t.name) -> None:
            issues.append(Issue(name, msg))

        if not t.description.strip():
            bad("empty description")
        if " " in t.binary or not t.binary.strip():
            bad(f"invalid binary {t.binary!r}")
        if t.category not in KNOWN_CATEGORY_ORDER:
            bad(f"unknown category {t.category!r}")
        if t.cheatsheet_url and not t.cheatsheet_url.startswith("https://"):
            bad("cheatsheet_url is not https")
        prior = seen.setdefault(t.binary, t.name)
        if prior != t.name and (prior, t.name) not in SHARED_BINARIES and (t.name, prior) not in SHARED_BINARIES:
            bad(f"shares binary {t.binary!r} with {prior}")
        for alt in t.alternatives:
            if alt.lower() not in tools:
                bad(f"alternative {alt!r} is not in the catalog")
            elif alt.lower() == t.name.lower():
                bad("lists itself as an alternative")
        if t.source == "generated":
            continue
        if not t.tags:
            bad("no tags")
        if not t.install.strip():
            bad("no install command")
        if not t.examples:
            bad("no examples")
        for e in t.examples:
            if not example_uses_binary(e.cmd, t.binary):
                bad(f"example does not use {t.binary}: {e.cmd}")
            for raw in _IPV4.findall(e.cmd):
                try:
                    ip = ipaddress.ip_address(raw)
                except ValueError:
                    continue
                if not any(ip in net for net in DOC_NETS):
                    bad(f"example targets a non-documentation address {raw}")
    return issues


def fetch_status(url: str, timeout: float = 8.0) -> int | None:
    """HTTP status for url (HEAD, falling back to GET), or None when unreachable."""
    for method in ("HEAD", "GET"):
        req = urllib.request.Request(url, method=method, headers={"User-Agent": "grimoire-doctor"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            if method == "HEAD" and exc.code in (403, 405, 501):
                continue
            return exc.code
        except (urllib.error.URLError, OSError, ValueError):
            return None
    return None


def check_urls(tools: Iterable[Tool], fetch: Callable[[str], int | None] = fetch_status) -> list[Issue]:
    """Report cheatsheet URLs that are unreachable or return an error status."""
    issues: list[Issue] = []
    cache: dict[str, int | None] = {}
    for t in tools:
        if not t.cheatsheet_url:
            continue
        if t.cheatsheet_url not in cache:
            cache[t.cheatsheet_url] = fetch(t.cheatsheet_url)
        status = cache[t.cheatsheet_url]
        if status is None:
            issues.append(Issue(t.name, f"cheatsheet unreachable: {t.cheatsheet_url}"))
        elif status >= 400:
            issues.append(Issue(t.name, f"cheatsheet returned {status}: {t.cheatsheet_url}"))
    return issues
