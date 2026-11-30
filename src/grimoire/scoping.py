"""Check the targets in a command line against the active engagement scope.

This is a guardrail against typos and scope creep, not a security boundary: it
reads targets out of argv heuristically and cannot see what a tool resolves or
follows. Pure functions, no I/O.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network

# Dotted tokens ending in these are files, not hostnames.
FILE_EXTENSIONS = {
    "txt", "lst", "list", "dic", "dict", "csv", "tsv", "json", "xml", "yaml", "yml", "toml", "ini", "conf",
    "cfg", "log", "out", "md", "html", "htm", "php", "asp", "aspx", "jsp", "js", "py", "sh", "rb", "pl", "ps1",
    "bat", "exe", "dll", "so", "bin", "raw", "img", "iso", "dmp", "mem", "pcap", "pcapng", "cap", "hccapx",
    "jpg", "jpeg", "png", "gif", "bmp", "wav", "pdf", "doc", "docx", "xls", "xlsx", "zip", "gz", "tgz", "tar",
    "bz2", "7z", "rar", "db", "sqlite", "sql", "key", "pem", "crt", "cer", "pfx", "kdbx", "hash", "hashes",
    "pot", "rule", "rules", "gnmap", "nmap", "state", "dat", "bak", "tmp", "lock", "sock",
}
_HOST = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$")
_RANGE = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})$")
_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*://([^/?#]*)", re.I)


@dataclass(frozen=True)
class Verdict:
    target: str
    status: str  # "ok" | "not_in_scope" | "out_of_scope"
    detail: str = ""


def _strip_authority(authority: str) -> str:
    host = authority.rsplit("@", 1)[-1]
    if host.startswith("["):
        return host[1:].split("]")[0]
    if host.count(":") == 1 and host.rsplit(":", 1)[1].isdigit():
        host = host.rsplit(":", 1)[0]
    return host


def _classify(host: str, strict_tld: bool) -> str | None:
    host = host.strip().strip(".").lower()
    if not host:
        return None
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if not _HOST.match(host):
        return None
    if strict_tld and host.rsplit(".", 1)[1] in FILE_EXTENSIONS:
        return None
    return host


def extract_targets(args: list[str]) -> list[str]:
    """Hosts, IPs and CIDRs found in argv. Flags, paths and filenames are ignored."""
    found: list[str] = []
    for raw in args:
        token = raw.strip().strip("'\"")
        if token.startswith("-"):
            if "=" not in token:
                continue
            token = token.split("=", 1)[1]
        if not token:
            continue
        m = _SCHEME.match(token)
        if m:
            host = _classify(_strip_authority(m.group(1)), strict_tld=False)
            if host:
                found.append(host)
            continue
        if token.startswith("//"):
            host = _classify(_strip_authority(token[2:].split("/")[0]), strict_tld=False)
            if host:
                found.append(host)
            continue
        for part in token.split(","):
            if "/" in part:
                try:
                    ipaddress.ip_network(part, strict=False)
                    found.append(part)
                except ValueError:
                    pass  # a filesystem path
                continue
            r = _RANGE.match(part)
            if r:
                found += [r.group(1) + r.group(2), r.group(1) + r.group(3)]
                continue
            host = _classify(_strip_authority(part), strict_tld=True)
            if host:
                found.append(host)
    seen: dict[str, None] = {}
    for t in found:
        seen.setdefault(t, None)
    return list(seen)


def parse_entry(entry: str) -> IPNet | str | None:
    """A scope entry as a network, a bare domain, or None when unparseable."""
    entry = entry.strip().lower()
    if not entry:
        return None
    try:
        return ipaddress.ip_network(entry, strict=False)
    except ValueError:
        pass
    domain = entry.removeprefix("*.").strip(".")
    return domain if _HOST.match(domain) else None


def split_entries(text: str) -> list[str]:
    return [p for p in re.split(r"[,;\s]+", text) if p]


def scope_entries(scope: dict) -> tuple[list[IPNet | str], list[IPNet | str]]:
    """(in_scope, out_of_scope) parsed entries. Legacy scopes carry only free text."""
    raw_in = scope.get("in_scope") or split_entries(scope.get("targets", ""))
    raw_out = scope.get("out_of_scope") or []
    parse = lambda items: [e for e in (parse_entry(i) for i in items) if e is not None]  # noqa: E731
    return parse(raw_in), parse(raw_out)


def _matches(target: str, entries: list[IPNet | str]) -> bool:
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        net = None
    for entry in entries:
        if net is not None:
            if not isinstance(entry, str) and entry.version == net.version and net.subnet_of(entry):
                return True
        elif isinstance(entry, str) and (target == entry or target.endswith("." + entry)):
            return True
    return False


def _overlaps(target: str, entries: list[IPNet | str]) -> bool:
    """Does a network target touch an excluded range (even partly)?"""
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return False
    return any(not isinstance(e, str) and e.version == net.version and net.overlaps(e) for e in entries)


def evaluate(args: list[str], scope: dict) -> list[Verdict]:
    """Verdict per target found in args. Empty when scope cannot be enforced or no targets found."""
    allowed, excluded = scope_entries(scope)
    if not allowed:
        return []
    verdicts = []
    for target in extract_targets(args):
        if _matches(target, excluded) or _overlaps(target, excluded):
            verdicts.append(Verdict(target, "out_of_scope", "matches an excluded entry"))
        elif _matches(target, allowed):
            verdicts.append(Verdict(target, "ok"))
        else:
            verdicts.append(Verdict(target, "not_in_scope", "not covered by any in-scope entry"))
    return verdicts
