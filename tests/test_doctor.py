import subprocess

import pytest
from typer.testing import CliRunner

from grimoire import cli, doctor
from grimoire.models import Example, Tool

runner = CliRunner()


def tool(name="x", **kw):
    base = dict(name=name, category="web", binary=name, description="d", install="apt install x", tags=["recon"],
                examples=[Example(cmd=f"{name} 192.0.2.1", desc="e")])
    base.update(kw)
    return Tool(**base)


def problems(*tools):
    return [i.problem for i in doctor.lint({t.name: t for t in tools})]


def test_clean_tool_has_no_issues():
    assert problems(tool()) == []


def test_lint_flags_missing_pieces():
    p = problems(tool(install="", examples=[], description=" ", category="nonsense"))
    assert any("install" in m for m in p)
    assert any("no examples" in m for m in p)
    assert any("description" in m for m in p)
    assert any("category" in m for m in p)


def test_lint_flags_wrong_binary_and_real_ip_and_http():
    p = problems(tool(examples=[Example(cmd="other 8.8.8.8", desc="e")], cheatsheet_url="http://x"))
    assert any("does not use" in m for m in p)
    assert any("8.8.8.8" in m for m in p)
    assert any("https" in m for m in p)


def test_lint_flags_shared_binary_except_allowed_pair():
    assert any("shares binary" in m for m in problems(tool("a", binary="z"), tool("b", binary="z")))
    assert problems(tool("nmap"), tool("nmap-nse", binary="nmap",
                                       examples=[Example(cmd="nmap 192.0.2.1", desc="e")])) == []


def test_generated_entries_skip_example_rules():
    assert problems(tool(source="generated", install="", examples=[])) == []


def test_check_urls_uses_injected_fetcher_and_caches():
    calls = []

    def fetch(url):
        calls.append(url)
        return {"https://ok": 200, "https://gone": 404}.get(url)

    tools = [tool("a", cheatsheet_url="https://ok"), tool("b", cheatsheet_url="https://gone"),
             tool("c", cheatsheet_url="https://down"), tool("d", cheatsheet_url="https://ok"), tool("e")]
    got = {i.tool: i.problem for i in doctor.check_urls(tools, fetch)}
    assert set(got) == {"b", "c"}
    assert "404" in got["b"] and "unreachable" in got["c"]
    assert calls.count("https://ok") == 1


@pytest.fixture
def isolated(monkeypatch):
    monkeypatch.setattr(cli.shutil, "which", lambda name: None)

    def boom(*a, **k):
        raise AssertionError("subprocess must not run")

    monkeypatch.setattr(subprocess, "run", boom)


def test_doctor_command_clean_catalog_exits_zero_and_lists_missing(isolated):
    result = runner.invoke(cli.app, ["doctor", "--missing"])
    assert result.exit_code == 0, result.output
    assert "0 catalog issue(s)" in result.output
    assert "sudo apt install nmap" in result.output


def test_doctor_exits_one_on_issues(isolated, monkeypatch):
    monkeypatch.setattr(cli.doctor_checks, "lint", lambda tools: [doctor.Issue("nmap", "boom")])
    result = runner.invoke(cli.app, ["doctor"])
    assert result.exit_code == 1
    assert "boom" in result.output


def test_doctor_urls_flag_runs_url_check(isolated, monkeypatch):
    monkeypatch.setattr(cli.doctor_checks, "check_urls", lambda tools: [doctor.Issue("nmap", "dead link")])
    result = runner.invoke(cli.app, ["doctor", "--urls"])
    assert result.exit_code == 1 and "dead link" in result.output


def test_piped_example_counts_if_any_stage_uses_the_binary():
    assert doctor.example_uses_binary("echo example.com | gau", "gau")
    assert doctor.example_uses_binary("sudo /opt/x/tool --a", "tool")
    assert not doctor.example_uses_binary("echo a | grep b", "gau")


def test_lint_flags_bad_alternatives_and_missing_tags():
    p = problems(tool("a", alternatives=["ghost", "a"], tags=[]))
    assert any("'ghost' is not in the catalog" in m for m in p)
    assert any("itself" in m for m in p)
    assert any("no tags" in m for m in p)
    assert problems(tool("a", alternatives=["b"]), tool("b")) == []
