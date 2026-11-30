import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from grimoire import catalog, cli, export, wordlists
from grimoire.models import Tool

runner = CliRunner()
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def host(monkeypatch, tmp_path):
    """Pretend only nmap and ffuf are installed."""
    monkeypatch.setenv("GRIMOIRE_HOME", str(tmp_path / "home"))
    present = {"nmap", "ffuf"}
    monkeypatch.setattr(cli.shutil, "which", lambda n: f"/usr/bin/{n}" if n in present else None)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no subprocess")))
    return tmp_path


# ---- model ---------------------------------------------------------------------------
def test_tags_are_normalised_and_validated():
    t = Tool(name="x", category="web", binary="x", description="d", tags=[" Recon ", "recon", "web-app"])
    assert t.tags == ["recon", "web-app"]
    with pytest.raises(ValueError):
        Tool(name="x", category="web", binary="x", description="d", tags=["bad tag"])


# ---- list filters --------------------------------------------------------------------
def test_list_by_tag(host):
    out = runner.invoke(cli.app, ["list", "-t", "sqli"]).output
    assert "sqlmap" in out and "ghauri" in out and "nmap" not in out


def test_list_installed_and_missing(host):
    inst = runner.invoke(cli.app, ["list", "--installed"]).output
    assert "nmap" in inst and "ffuf" in inst and "sqlmap" not in inst
    miss = runner.invoke(cli.app, ["list", "--missing"]).output
    assert "sqlmap" in miss and "│ nmap " not in miss and "│ ffuf " not in miss


def test_list_filters_combine_with_category(host):
    out = runner.invoke(cli.app, ["list", "-c", "web", "--installed"]).output
    assert "ffuf" in out and "nikto" not in out


def test_list_filter_errors(host):
    assert runner.invoke(cli.app, ["list", "-t", "nonsense"]).exit_code == 1
    assert runner.invoke(cli.app, ["list", "--installed", "--missing"]).exit_code == 1
    empty = runner.invoke(cli.app, ["list", "-t", "sqli", "--installed"])
    assert empty.exit_code == 0 and "No tools match" in empty.output
    assert runner.invoke(cli.app, ["list", "-c", "zzz"]).exit_code == 1


# ---- info / search / export ----------------------------------------------------------
def test_info_shows_tags_and_alternatives_with_install_state(host):
    out = runner.invoke(cli.app, ["info", "gobuster"]).output
    assert "Tags:" in out and "content-discovery" in out
    assert "Alternatives:" in out and "ffuf (installed)" in out and "feroxbuster" in out


def test_search_matches_tags():
    tools = catalog.load_catalog(ROOT / "catalog")
    names = {t.name for t in catalog.search(tools, "kerberos")}
    assert {"kerbrute", "impacket"} <= names


def test_export_includes_tags_and_alternatives():
    tools = catalog.load_catalog(ROOT / "catalog")
    md = export.to_markdown(tools, "passwords")
    assert "- Tags: passwords, hash-cracking" in md and "- Alternatives: john" in md


# ---- wordlists -----------------------------------------------------------------------
def fake_fs(*present):
    have = {Path(p) for p in present}
    return lambda p: Path(p) in have


def test_resolve_by_name_and_kind_prefers_registry_order():
    fs = fake_fs("/usr/share/seclists/Discovery/Web-Content/common.txt", "/usr/share/wordlists/dirb/big.txt")
    assert wordlists.resolve("web-content", fs) == Path("/usr/share/seclists/Discovery/Web-Content/common.txt")
    assert wordlists.resolve("dirb-big", fs) == Path("/usr/share/wordlists/dirb/big.txt")
    assert wordlists.resolve("rockyou", fs) is None
    assert wordlists.resolve("nonsense", fs) is None


def test_compressed_wordlist_is_detected():
    rock = next(w for w in wordlists.REGISTRY if w.name == "rockyou")
    fs = fake_fs("/usr/share/wordlists/rockyou.txt.gz")
    assert wordlists.locate(rock, fs) is None
    assert wordlists.compressed(rock, fs) == Path("/usr/share/wordlists/rockyou.txt.gz")


def test_user_directory_supplies_wordlists(monkeypatch, tmp_path):
    (tmp_path / "rockyou.txt").write_text("x\n")
    monkeypatch.setenv("GRIMOIRE_WORDLISTS", str(tmp_path))
    assert wordlists.resolve("rockyou") == tmp_path / "rockyou.txt"


def test_registry_is_well_formed():
    names = [w.name for w in wordlists.REGISTRY]
    assert len(names) == len(set(names))
    assert all(w.paths and all(p.startswith("/") for p in w.paths) for w in wordlists.REGISTRY)
    assert {"web-content", "passwords", "subdomains", "usernames"} <= set(wordlists.kinds())


def test_wordlists_command_lists_only_present_by_default(host, monkeypatch, tmp_path):
    (tmp_path / "rockyou.txt").write_text("a\nb\n")
    monkeypatch.setenv("GRIMOIRE_WORDLISTS", str(tmp_path))
    out = runner.invoke(cli.app, ["wordlists"]).output
    assert "rockyou" in out and "dirb-big" not in out
    assert "missing" in runner.invoke(cli.app, ["wordlists", "--all"]).output
    assert runner.invoke(cli.app, ["wordlists", "-k", "nonsense"]).exit_code == 1


def test_wordlists_path_prints_bare_path_or_fails(host, monkeypatch, tmp_path):
    (tmp_path / "rockyou.txt").write_text("a\n")
    monkeypatch.setenv("GRIMOIRE_WORDLISTS", str(tmp_path))
    r = runner.invoke(cli.app, ["wordlists", "--path", "rockyou"])
    assert r.exit_code == 0 and r.output.strip() == str(tmp_path / "rockyou.txt")
    assert runner.invoke(cli.app, ["wordlists", "--path", "usernames"]).exit_code == 1


# ---- playbook integration ------------------------------------------------------------
def test_playbook_resolves_wordlist_reference(host, monkeypatch, tmp_path):
    from grimoire import engagement

    engagement.record_acceptance()
    engagement.save_scope("T", name="t", in_scope=["example.com"])
    present = {"whatweb", "nikto", "ffuf", "nuclei"}
    monkeypatch.setattr(cli.shutil, "which", lambda n: f"/usr/bin/{n}" if n in present else None)
    lst = tmp_path / "words.txt"
    lst.write_text("a\n")
    monkeypatch.setattr(wordlists, "resolve", lambda ref, exists=None: lst if ref == "web-content" else None)
    r = runner.invoke(cli.app, ["playbook", "run", "web-recon", "-v", "target=http://example.com", "--dry-run"])
    assert r.exit_code == 0, r.output
    assert str(lst) in r.output.replace("\n", "")


def test_playbook_without_wordlist_fails_clearly_but_dry_run_assumes_one(host, monkeypatch):
    from grimoire import engagement

    engagement.record_acceptance()
    engagement.save_scope("T", name="t", in_scope=["example.com"])
    present = {"whatweb", "nikto", "ffuf", "nuclei"}
    monkeypatch.setattr(cli.shutil, "which", lambda n: f"/usr/bin/{n}" if n in present else None)
    monkeypatch.setattr(wordlists, "resolve", lambda ref, exists=None: None)
    args = ["playbook", "run", "web-recon", "-v", "target=http://example.com"]
    real = runner.invoke(cli.app, [*args, "-y"])
    assert real.exit_code == 1 and "No wordlist found" in real.output and "-v wordlist=" in real.output
    dry = runner.invoke(cli.app, [*args, "--dry-run"])
    assert dry.exit_code == 0 and "assumes" in dry.output
