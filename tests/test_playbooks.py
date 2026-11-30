import io
import json
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from grimoire import cli, engagement, playbooks
from grimoire.catalog import load_catalog

runner = CliRunner()
ROOT = Path(__file__).resolve().parents[1]


# ---- bundled playbooks are valid -----------------------------------------------------
def test_bundled_playbooks_validate_against_the_catalog():
    tools = load_catalog(ROOT / "catalog")
    books = playbooks.load_playbooks(ROOT / "playbooks")
    assert {"subdomain-recon", "web-recon", "network-discovery", "smb-enum"} <= set(books)
    for pb in books.values():
        assert playbooks.validate(pb, tools) == [], pb.name


def test_bundled_playbooks_declare_a_required_target():
    for pb in playbooks.load_playbooks(ROOT / "playbooks").values():
        assert pb.vars["target"].required


# ---- parsing / rendering -------------------------------------------------------------
def make(**kw):
    base = dict(name="demo", description="d", vars={"target": {"desc": "t"}},
                steps=[{"tool": "nmap", "args": "-sV {target} -oN {out}/n.txt"}])
    base.update(kw)
    return playbooks.Playbook.model_validate(base)


def test_render_substitutes_after_splitting_so_values_cannot_inject_arguments():
    step = make().steps[0]
    got = playbooks.render_step(step, {"target": "192.0.2.1 -p- --script x; rm -rf /", "out": "/o"})
    assert got == ["-sV", "192.0.2.1 -p- --script x; rm -rf /", "-oN", "/o/n.txt"]


def test_render_unknown_variable():
    with pytest.raises(KeyError):
        playbooks.render_step(playbooks.Step(tool="nmap", args="{nope}"), {})


def test_resolve_values_defaults_unknown_and_required():
    pb = make(vars={"target": {"desc": "t"}, "w": {"default": "x"}})
    assert playbooks.resolve_values(pb, {"target": "a"}) == {"w": "x", "target": "a"}
    assert playbooks.missing_required(pb, {"w": "x"}) == ["target"]
    with pytest.raises(KeyError):
        playbooks.resolve_values(pb, {"zzz": "1"})


def test_validate_reports_problems():
    tools = load_catalog(ROOT / "catalog")
    pb = make(steps=[{"tool": "nope", "args": ""}, {"tool": "metasploit", "args": ""},
                     {"tool": "nmap", "args": "{undeclared} 'x"}], vars={"out": {"default": "x"}})
    text = "\n".join(playbooks.validate(pb, tools))
    for needle in ("unknown tool", "interactive", "undeclared variable", "bad args", "reserved"):
        assert needle in text


def test_model_rejects_bad_name_and_empty_steps():
    with pytest.raises(Exception):
        make(name="Bad Name")
    with pytest.raises(Exception):
        make(steps=[])


def test_user_directory_overrides_bundled(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    one = "name: x\ndescription: first\nsteps:\n  - {tool: nmap}\n"
    (tmp_path / "a" / "x.yaml").write_text(one)
    (tmp_path / "b" / "x.yaml").write_text(one.replace("first", "second"))
    assert playbooks.load_playbooks(tmp_path / "a", tmp_path / "b")["x"].description == "second"


def test_invalid_file_names_the_file(tmp_path):
    (tmp_path / "bad.yaml").write_text("name: x\ndescription: d\nsteps: []\n")
    with pytest.raises(ValueError, match="bad.yaml"):
        playbooks.load_playbooks(tmp_path)


# ---- command -------------------------------------------------------------------------
class FakePopen:
    codes: dict[str, int] = {}
    ran: list[list[str]] = []

    def __init__(self, argv, **kw):
        FakePopen.ran.append(argv)
        self.argv = argv
        self.stdout = io.BytesIO(f"ran {argv[0]}\n".encode())

    def wait(self):
        return FakePopen.codes.get(self.argv[0], 0)

    def terminate(self):
        pass


@pytest.fixture
def env(monkeypatch, tmp_path):
    monkeypatch.setenv("GRIMOIRE_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(cli.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no run")))
    FakePopen.codes, FakePopen.ran = {}, []
    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    engagement.record_acceptance()
    engagement.save_scope("T-1", name="t", in_scope=["192.0.2.0/24"])
    return tmp_path / "home"


def audit(home):
    p = home / "audit.jsonl"
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


def test_list_and_show(env):
    assert "web-recon" in runner.invoke(cli.app, ["playbook", "list"]).output
    shown = runner.invoke(cli.app, ["playbook", "show", "network-discovery"]).output
    assert "var target" in shown and "nmap -sn {target}" in shown
    assert runner.invoke(cli.app, ["playbook", "show", "nope"]).exit_code == 1


def test_dry_run_executes_nothing_and_creates_no_files(env):
    r = runner.invoke(cli.app, ["playbook", "run", "network-discovery", "-v", "target=192.0.2.0/24", "--dry-run"])
    assert r.exit_code == 0, r.output
    assert FakePopen.ran == []
    assert [a["outcome"] for a in audit(env)] == ["dry_run", "dry_run"]
    assert not list((env / "runs" / "t").iterdir())


def test_full_run_saves_each_step_and_a_summary(env):
    r = runner.invoke(cli.app, ["playbook", "run", "network-discovery", "-v", "target=192.0.2.0/24", "-y"])
    assert r.exit_code == 0, r.output
    assert [a[0] for a in FakePopen.ran] == ["nmap", "nmap"]
    (pbdir,) = (env / "runs" / "t").iterdir()
    assert (pbdir / "01-nmap" / "output.log").exists() and (pbdir / "02-nmap" / "meta.json").exists()
    summary = json.loads((pbdir / "playbook.json").read_text())
    assert [s["status"] for s in summary["steps"]] == ["ok", "ok"]
    assert summary["values"] == {"target": "192.0.2.0/24"}
    assert str(pbdir) in " ".join(FakePopen.ran[0])  # {out} was substituted
    assert all(a["outcome"] == "executed" for a in audit(env))


def test_failing_step_stops_the_rest_with_its_exit_code(env):
    FakePopen.codes = {"nmap": 4}
    r = runner.invoke(cli.app, ["playbook", "run", "network-discovery", "-v", "target=192.0.2.0/24", "-y"])
    assert r.exit_code == 4 and len(FakePopen.ran) == 1
    (pbdir,) = (env / "runs" / "t").iterdir()
    assert [s["status"] for s in json.loads((pbdir / "playbook.json").read_text())["steps"]] == ["failed", "skipped"]


def test_continue_on_error_step_does_not_stop_or_fail_the_run(env):
    FakePopen.codes = {"smbclient": 1}
    r = runner.invoke(cli.app, ["playbook", "run", "smb-enum", "-v", "target=192.0.2.10", "-y"])
    assert r.exit_code == 0 and [a[0] for a in FakePopen.ran] == ["nmap", "smbclient", "enum4linux"]


def test_out_of_scope_target_refuses_before_any_step_runs(env):
    r = runner.invoke(cli.app, ["playbook", "run", "network-discovery", "-v", "target=198.51.100.0/24", "-y"])
    assert r.exit_code == 1 and "Refusing to start" in r.output
    assert FakePopen.ran == []
    assert audit(env)[-1]["outcome"] == "target_not_in_scope"


def test_missing_tool_blocks_the_run_even_as_a_dry_run(env, monkeypatch):
    monkeypatch.setattr(cli.shutil, "which", lambda name: None if name == "nmap" else f"/usr/bin/{name}")
    args = ["playbook", "run", "network-discovery", "-v", "target=192.0.2.0/24"]
    blocked = runner.invoke(cli.app, [*args, "-y"])
    assert blocked.exit_code == 1 and "Missing tools" in blocked.output
    dry = runner.invoke(cli.app, [*args, "--dry-run"])
    assert dry.exit_code == 1 and "not installed" in dry.output and FakePopen.ran == []


def test_declining_the_plan_runs_nothing(env):
    r = runner.invoke(cli.app, ["playbook", "run", "network-discovery", "-v", "target=192.0.2.0/24"], input="n\n")
    assert r.exit_code == 0 and FakePopen.ran == []
    assert audit(env)[-1]["outcome"] == "aborted"


def test_variable_errors(env):
    base = ["playbook", "run", "network-discovery", "--dry-run"]
    assert runner.invoke(cli.app, [*base, "-v", "bogus=1"]).exit_code == 1
    assert runner.invoke(cli.app, [*base, "-v", "novalue"]).exit_code == 1
    assert runner.invoke(cli.app, base, input="\n").exit_code == 1  # required var left empty
    assert runner.invoke(cli.app, base, input="192.0.2.0/24\n").exit_code == 0  # prompted


def test_excluded_target_cannot_be_overridden(env):
    engagement.save_scope("T-1", name="t", in_scope=["192.0.2.0/24"], out_of_scope=["192.0.2.99"])
    r = runner.invoke(cli.app, ["playbook", "run", "smb-enum", "-v", "target=192.0.2.99", "-y", "--ignore-scope"])
    assert r.exit_code == 1 and FakePopen.ran == []
    assert audit(env)[-1]["outcome"] == "out_of_scope"
