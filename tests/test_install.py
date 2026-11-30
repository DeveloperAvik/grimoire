import json
import subprocess

import pytest
from typer.testing import CliRunner

from grimoire import cli, installer

runner = CliRunner()


# ---- planning -----------------------------------------------------------------------
def test_plan_apt_and_sudo():
    p = installer.plan("sudo apt install nmap")
    assert p.runnable and p.steps == [["sudo", "apt", "install", "nmap"]] and p.managers == {"apt"}


def test_plan_chain_of_allowed_steps():
    assert installer.plan("sudo apt update && sudo apt install nmap").steps == [
        ["sudo", "apt", "update"], ["sudo", "apt", "install", "nmap"]]


@pytest.mark.parametrize("cmd", [
    "Download from https://example.com and install the .deb",
    "sudo apt install gvm && sudo gvm-setup",
    "curl https://x | sh",
    "sudo apt install a; rm -rf /",
    "apt install a > /etc/x",
    "apt install $(whoami)",
    "apt install a &",
    "rm -rf /",
    "",
])
def test_plan_refuses_anything_not_a_plain_package_manager_call(cmd):
    assert not installer.plan(cmd).runnable


def test_plan_unbalanced_quote():
    assert installer.plan("apt install 'x").manual


def test_every_catalog_install_is_either_runnable_or_deliberately_manual():
    from pathlib import Path

    from grimoire.catalog import load_catalog

    tools = load_catalog(Path(__file__).resolve().parents[1] / "catalog")
    manual = {n for n, t in tools.items() if not installer.plan(t.install).runnable}
    assert manual == {"gvm", "nessus"}


# ---- command ------------------------------------------------------------------------
@pytest.fixture
def env(monkeypatch, tmp_path):
    monkeypatch.setenv("GRIMOIRE_HOME", str(tmp_path / "home"))
    state = {"present": set(), "apt": True, "calls": [], "rc": 0}

    def which(name):
        if name in ("apt", "apt-get"):
            return "/usr/bin/apt" if state["apt"] else None
        return f"/usr/bin/{name}" if name in state["present"] else None

    def fake_run(argv, **kw):
        state["calls"].append(argv)
        if state["rc"] == 0 and argv[-1] in ("nmap", "ffuf"):
            state["present"].add(argv[-1])
        return subprocess.CompletedProcess(argv, state["rc"])

    monkeypatch.setattr(cli.shutil, "which", which)
    monkeypatch.setattr(subprocess, "run", fake_run)
    state["home"] = tmp_path / "home"
    return state


def audit(env):
    p = env["home"] / "audit.jsonl"
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


def test_install_runs_plan_after_confirm_and_audits(env):
    r = runner.invoke(cli.app, ["install", "nmap"], input="y\n")
    assert r.exit_code == 0 and "installed" in r.output
    assert env["calls"] == [["sudo", "apt", "install", "nmap"]]
    assert [a["outcome"] for a in audit(env)] == ["install_executed"]


def test_install_declined_does_nothing(env):
    r = runner.invoke(cli.app, ["install", "nmap"], input="n\n")
    assert r.exit_code == 0 and env["calls"] == []
    assert [a["outcome"] for a in audit(env)] == ["install_aborted"]


def test_install_dry_run(env):
    r = runner.invoke(cli.app, ["install", "nmap", "--dry-run"])
    assert r.exit_code == 0 and env["calls"] == []
    assert audit(env)[0]["outcome"] == "install_dry_run" and audit(env)[0]["dry_run"] is True


def test_already_installed_is_skipped(env):
    env["present"].add("nmap")
    r = runner.invoke(cli.app, ["install", "nmap", "-y"])
    assert "already installed" in r.output and env["calls"] == []


def test_manual_install_is_never_executed(env):
    r = runner.invoke(cli.app, ["install", "nessus", "-y"])
    assert "manual install" in r.output and env["calls"] == []
    assert audit(env)[0]["outcome"] == "install_manual"


def test_failure_exit_code_and_stops_chain(env):
    env["rc"] = 100
    r = runner.invoke(cli.app, ["install", "nmap", "-y"])
    assert r.exit_code == 1 and "install failed" in r.output
    assert audit(env)[0]["outcome"] == "install_failed" and audit(env)[0]["exit_code"] == 100


def test_wrong_binary_name_is_reported(env):
    # command "succeeds" but the catalog binary never appears on PATH
    r = runner.invoke(cli.app, ["install", "amass", "-y"])
    assert r.exit_code == 1 and "not on PATH" in r.output


def test_apt_missing_on_this_system(env):
    env["apt"] = False
    r = runner.invoke(cli.app, ["install", "nmap", "-y"])
    assert "apt is not available" in r.output and env["calls"] == []
    assert audit(env)[0]["outcome"] == "install_unavailable"


def test_missing_with_category_only_touches_that_category(env):
    r = runner.invoke(cli.app, ["install", "--missing", "-c", "c2", "-y"])
    assert env["calls"] == [["sudo", "apt", "install", "sliver"]]
    assert r.exit_code == 1  # sliver binary never appears in the fake


def test_usage_errors(env):
    assert runner.invoke(cli.app, ["install"]).exit_code == 1
    assert runner.invoke(cli.app, ["install", "zzzzqqqq"]).exit_code == 1
    assert runner.invoke(cli.app, ["install", "--missing", "-c", "nope"]).exit_code == 1
