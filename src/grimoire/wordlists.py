"""Registry of common wordlists and where they live on a typical Kali/Debian host.

Metadata only: names, kinds and candidate paths. Nothing is downloaded, and
nothing is read beyond a stat call.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

PREFIX = "@wordlist:"


@dataclass(frozen=True)
class Wordlist:
    name: str
    kind: str
    desc: str
    paths: tuple[str, ...]


REGISTRY: tuple[Wordlist, ...] = (
    Wordlist("dirb-common", "web-content", "Small list of common web paths (dirb)",
             ("/usr/share/wordlists/dirb/common.txt", "/usr/share/dirb/wordlists/common.txt")),
    Wordlist("seclists-web-common", "web-content", "Common web content (SecLists)",
             ("/usr/share/seclists/Discovery/Web-Content/common.txt",)),
    Wordlist("dirb-big", "web-content", "Larger web path list (dirb)",
             ("/usr/share/wordlists/dirb/big.txt", "/usr/share/dirb/wordlists/big.txt")),
    Wordlist("dirbuster-medium", "web-content", "DirBuster medium directory list",
             ("/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
              "/usr/share/dirbuster/wordlists/directory-list-2.3-medium.txt")),
    Wordlist("raft-medium-directories", "web-content", "Raft medium directories (SecLists)",
             ("/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",)),
    Wordlist("subdomains-top5000", "subdomains", "Top 5000 subdomain names (SecLists)",
             ("/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",)),
    Wordlist("subdomains-top20000", "subdomains", "Top 20000 subdomain names (SecLists)",
             ("/usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt",)),
    Wordlist("rockyou", "passwords", "Leaked-password list shipped with Kali (may be gzip-compressed)",
             ("/usr/share/wordlists/rockyou.txt",)),
    Wordlist("common-passwords-10k", "passwords", "10k most common passwords (SecLists)",
             ("/usr/share/seclists/Passwords/Common-Credentials/10k-most-common.txt",)),
    Wordlist("fasttrack", "passwords", "Small Fast-Track password list",
             ("/usr/share/wordlists/fasttrack.txt",)),
    Wordlist("names", "usernames", "Common first names (SecLists)",
             ("/usr/share/seclists/Usernames/Names/names.txt",)),
    Wordlist("xato-usernames-top1000", "usernames", "Most common usernames (SecLists)",
             ("/usr/share/seclists/Usernames/xato-net-10-million-usernames-dup.txt",)),
    Wordlist("unix-users", "usernames", "Common Unix account names (Metasploit)",
             ("/usr/share/metasploit-framework/data/wordlists/unix_users.txt",)),
)


def kinds() -> list[str]:
    return sorted({w.kind for w in REGISTRY})


def _extra_dirs() -> list[Path]:
    env = os.environ.get("GRIMOIRE_WORDLISTS")
    return [Path(p) for p in env.split(os.pathsep) if p] if env else []


def _candidates(wl: Wordlist) -> list[Path]:
    found = [Path(p) for p in wl.paths]
    # a user directory can supply a same-named file (rockyou.txt, common.txt, ...)
    for d in _extra_dirs():
        found += [d / Path(p).name for p in wl.paths]
    return found


def locate(wl: Wordlist, exists: Callable[[Path], bool] = Path.is_file) -> Path | None:
    for path in _candidates(wl):
        if exists(path):
            return path
    return None


def compressed(wl: Wordlist, exists: Callable[[Path], bool] = Path.is_file) -> Path | None:
    """A .gz sibling when only the compressed form exists (rockyou on a fresh Kali)."""
    if locate(wl, exists):
        return None
    for path in _candidates(wl):
        gz = path.with_name(path.name + ".gz")
        if exists(gz):
            return gz
    return None


def resolve(ref: str, exists: Callable[[Path], bool] = Path.is_file) -> Path | None:
    """First available wordlist for a name (`rockyou`) or a kind (`web-content`)."""
    ref = ref.strip().lower()
    for wl in REGISTRY:
        if wl.name == ref:
            return locate(wl, exists)
    for wl in REGISTRY:
        if wl.kind == ref:
            hit = locate(wl, exists)
            if hit:
                return hit
    return None


def expected(ref: str) -> str | None:
    """The first registry path for a name or kind, for dry runs where nothing exists yet."""
    ref = ref.strip().lower()
    for wl in REGISTRY:
        if ref in (wl.name, wl.kind):
            return wl.paths[0]
    return None


def is_reference(value: str) -> bool:
    return value.startswith(PREFIX)
