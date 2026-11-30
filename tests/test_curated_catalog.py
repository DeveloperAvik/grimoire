"""Quality gates for the hand-curated catalog (catalog/*.yaml, not generated/)."""

import ipaddress
import re
from pathlib import Path

import pytest

from grimoire.catalog import load_catalog
from grimoire.doctor import example_uses_binary
from grimoire.models import KNOWN_CATEGORY_ORDER

CATALOG = Path(__file__).resolve().parents[1] / "catalog"

# Tools that never touch a third party's systems (offline analysis, local GUIs,
# note-taking, public-data lookups). Every other curated tool must set
# requires_auth_scope. Adding a tool forces an explicit decision here.
NO_SCOPE_NEEDED = {
    "autopsy", "binwalk", "cherrytree", "crunch", "exiftool", "frida", "ghidra",
    "gau", "hashcat", "john", "lynis", "radare2", "searchsploit", "steghide", "sublist3r",
    "theharvester", "tshark", "volatility3", "waybackurls", "whois", "wireshark",
}

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8")]
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


@pytest.fixture(scope="module")
def curated():
    return load_catalog(CATALOG)


def test_catalog_not_empty(curated):
    assert len(curated) >= 80


def test_categories_are_known(curated):
    unknown = {t.category for t in curated.values()} - set(KNOWN_CATEGORY_ORDER)
    assert not unknown


def test_required_text_fields(curated):
    for t in curated.values():
        assert t.description.strip() == t.description and t.description, t.name
        assert "\n" not in t.description, t.name
        assert t.install.strip(), f"{t.name}: missing install command"
        assert t.binary.strip() and " " not in t.binary, t.name


def test_every_tool_has_an_example(curated):
    assert [t.name for t in curated.values() if not t.examples] == []


def test_example_commands_use_the_tools_binary(curated):
    for t in curated.values():
        for e in t.examples:
            assert example_uses_binary(e.cmd, t.binary), f"{t.name}: {e.cmd}"
            assert e.desc.strip(), t.name


def test_flags_have_meanings(curated):
    for t in curated.values():
        for flag, meaning in t.common_flags.items():
            assert str(meaning).strip(), f"{t.name}: {flag}"


def test_examples_only_target_documentation_addresses(curated):
    for t in curated.values():
        for e in t.examples:
            for raw in IPV4.findall(e.cmd):
                ip = ipaddress.ip_address(raw)
                assert any(ip in net for net in DOC_NETS), f"{t.name}: {raw} in {e.cmd}"


def test_cheatsheet_urls_are_https(curated):
    for t in curated.values():
        if t.cheatsheet_url:
            assert t.cheatsheet_url.startswith("https://"), t.name


def test_scope_flag_matches_explicit_passive_list(curated):
    without_scope = {n for n, t in curated.items() if not t.requires_auth_scope}
    assert without_scope == NO_SCOPE_NEEDED, (
        f"unexpected unscoped: {sorted(without_scope - NO_SCOPE_NEEDED)}; "
        f"unexpectedly scoped: {sorted(NO_SCOPE_NEEDED - without_scope)}")


def test_interactive_frameworks_are_flagged(curated):
    for name in ("metasploit", "sliver", "burpsuite", "zaproxy", "wireshark", "ghidra", "recon-ng", "bettercap"):
        assert curated[name].interactive, name


def test_no_duplicate_binaries_unless_intentional(curated):
    seen: dict[str, str] = {}
    allowed = {("nmap", "nmap-nse")}
    for t in curated.values():
        prior = seen.setdefault(t.binary, t.name)
        if prior != t.name:
            assert (prior, t.name) in allowed, f"{prior} and {t.name} share binary {t.binary}"


def test_every_tool_is_tagged_and_tags_are_consistent(curated):
    assert [t.name for t in curated.values() if not t.tags] == []
    used = sorted({tag for t in curated.values() for tag in t.tags})
    # near-identical tags are almost always a typo or a split vocabulary
    from rapidfuzz import fuzz

    twins = [(x, y) for i, x in enumerate(used) for y in used[i + 1:] if fuzz.ratio(x, y) >= 88]
    assert twins == []


def test_alternatives_exist_and_are_mutual(curated):
    for t in curated.values():
        for alt in t.alternatives:
            assert alt in curated, f"{t.name}: unknown alternative {alt}"
            assert alt != t.name
            assert t.name in curated[alt].alternatives, f"{t.name} -> {alt} is not mutual"
