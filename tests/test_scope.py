import io
import json
import subprocess
from datetime import date, timedelta

import pytest
from typer.testing import CliRunner

from grimoire import cli, engagement, scoping

runner = CliRunner()


# ---- pure target parsing / matching -------------------------------------------------
def test_extract_targets_ignores_flags_paths_and_files():
    args = ["-sV", "192.0.2.10", "http://example.com:8080/x", "-w", "/usr/share/w.txt", "rockyou.txt",
            "//192.0.2.5/share", "user@host.example.org", "192.0.2.0/24", "192.0.2.1-20",
            "--target=sub.example.com", "2.4", "capture.pcap"]
    assert scoping.extract_targets(args) == [
        "192.0.2.10", "example.com", "192.0.2.5", "host.example.org", "192.0.2.0/24",
        "192.0.2.1", "192.0.2.20", "sub.example.com"]


def verdicts(args, **scope):
    scope.setdefault("targets", "")
    return {v.target: v.status for v in scoping.evaluate(args, scope)}


def test_evaluate_in_scope_subdomain_and_cidr():
    sc = {"targets": "192.0.2.0/24, example.com"}
    assert verdicts(["192.0.2.10", "www.example.com", "192.0.2.0/25"], **sc) == {
        "192.0.2.10": "ok", "www.example.com": "ok", "192.0.2.0/25": "ok"}


def test_evaluate_outside_scope_and_lookalike_domain():
    sc = {"targets": "192.0.2.0/24, example.com"}
    assert verdicts(["198.51.100.1", "badexample.com", "192.0.2.0/23"], **sc) == {
        "198.51.100.1": "not_in_scope", "badexample.com": "not_in_scope", "192.0.2.0/23": "not_in_scope"}


def test_exclusions_win_and_overlapping_ranges_are_refused():
    sc = {"targets": "192.0.2.0/24, example.com", "out_of_scope": ["192.0.2.99", "admin.example.com"]}
    got = verdicts(["192.0.2.99", "admin.example.com", "192.0.2.0/24", "192.0.2.10"], **sc)
    assert got == {"192.0.2.99": "out_of_scope", "admin.example.com": "out_of_scope",
                   "192.0.2.0/24": "out_of_scope", "192.0.2.10": "ok"}


def test_free_text_scope_is_not_enforced():
    assert scoping.evaluate(["198.51.100.1"], {"targets": "the client lab network"}) == []


def test_ipv6_and_version_mismatch():
    sc = {"targets": "2001:db8::/32"}
    assert verdicts(["2001:db8::1", "192.0.2.1"], **sc) == {"2001:db8::1": "ok", "192.0.2.1": "not_in_scope"}


# ---- engagement store ---------------------------------------------------------------
@pytest.fixture
def home(monkeypatch, tmp_path):
    monkeypatch.setenv("GRIMOIRE_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(cli.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no subprocess")))
    return tmp_path / "home"


def audit(home):
    p = home / "audit.jsonl"
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


def test_named_engagements_switch(home):
    engagement.save_scope("T-1", name="alpha", in_scope=["192.0.2.0/24"])
    engagement.save_scope("T-2", name="beta", in_scope=["example.com"])
    assert engagement.load_scope()["name"] == "beta"
    assert [s["name"] for s in engagement.list_scopes()] == ["alpha", "beta"]
    assert engagement.use_scope("alpha")["authorization_ref"] == "T-1"
    assert engagement.load_scope()["name"] == "alpha"
    assert engagement.use_scope("nope") is None
    assert engagement.clear_scope() and engagement.load_scope() is None


def test_expiry():
    yesterday = (date.today() - timedelta(days=2)).isoformat()
    tomorrow = (date.today() + timedelta(days=2)).isoformat()
    assert engagement.scope_expired({"expires": yesterday})
    assert not engagement.scope_expired({"expires": tomorrow})
    assert not engagement.scope_expired({})
    with pytest.raises(ValueError):
        engagement.parse_expiry("tomorrow")


# ---- scope commands -----------------------------------------------------------------
def test_scope_set_show_check(home):
    r = runner.invoke(cli.app, ["scope", "set", "--ref", "T-9", "--in", "192.0.2.0/24,example.com",
                                "--out", "192.0.2.99", "--expires", "2999-01-01", "--name", "Acme Q4"])
    assert r.exit_code == 0, r.output
    sc = engagement.load_scope()
    assert sc["name"] == "acme-q4" and sc["out_of_scope"] == ["192.0.2.99"] and sc["expires"] == "2999-01-01"
    assert runner.invoke(cli.app, ["scope", "show"]).exit_code == 0
    assert runner.invoke(cli.app, ["scope", "check", "192.0.2.10"]).exit_code == 0
    bad = runner.invoke(cli.app, ["scope", "check", "192.0.2.99", "198.51.100.1"])
    assert bad.exit_code == 1 and "out_of_scope" in bad.output and "not_in_scope" in bad.output


def test_scope_set_rejects_garbage(home):
    assert runner.invoke(cli.app, ["scope", "set", "--ref", "T", "--in", "not a target!"]).exit_code == 1
    assert runner.invoke(cli.app, ["scope", "set", "--ref", "T", "--in", "192.0.2.1", "--expires", "soon"]).exit_code == 1
    assert engagement.load_scope() is None


def test_scope_list_use_clear(home):
    runner.invoke(cli.app, ["scope", "set", "--ref", "A", "--in", "192.0.2.1", "--name", "a"])
    runner.invoke(cli.app, ["scope", "set", "--ref", "B", "--in", "192.0.2.2", "--name", "b"])
    assert "a" in runner.invoke(cli.app, ["scope", "list"]).output
    assert runner.invoke(cli.app, ["scope", "use", "a"]).exit_code == 0
    assert engagement.load_scope()["authorization_ref"] == "A"
    assert runner.invoke(cli.app, ["scope", "use", "zzz"]).exit_code == 1
    assert runner.invoke(cli.app, ["scope", "clear"]).exit_code == 0
    assert engagement.load_scope() is None


# ---- enforcement inside run ---------------------------------------------------------
def start(**kw):
    engagement.record_acceptance()
    engagement.save_scope("T-1", name="t", in_scope=["192.0.2.0/24"], **kw)


def test_run_refuses_target_outside_scope(home):
    start()
    r = runner.invoke(cli.app, ["run", "nmap", "-sV", "198.51.100.7", "-y"])
    assert r.exit_code == 1 and "outside the engagement scope" in r.output
    (rec,) = audit(home)
    assert rec["outcome"] == "target_not_in_scope" and rec["engagement"] == "t"


def test_run_allows_in_scope_target(home, monkeypatch):
    start()
    monkeypatch.setattr(subprocess, "run", lambda argv, **k: subprocess.CompletedProcess(argv, 0))
    assert runner.invoke(cli.app, ["run", "nmap", "-sV", "192.0.2.10", "-y"]).exit_code == 0
    assert audit(home)[0]["outcome"] == "executed"


def test_ignore_scope_overrides_but_is_logged(home):
    start()
    r = runner.invoke(cli.app, ["run", "nmap", "198.51.100.7", "--dry-run", "--ignore-scope"])
    assert r.exit_code == 0
    rec = audit(home)[0]
    assert rec["outcome"] == "dry_run" and rec["scope_override"] is True


def test_exclusions_cannot_be_overridden(home):
    start(out_of_scope=["192.0.2.99"])
    r = runner.invoke(cli.app, ["run", "nmap", "192.0.2.99", "--dry-run", "--ignore-scope"])
    assert r.exit_code == 1
    assert audit(home)[0]["outcome"] == "out_of_scope"


def test_expired_scope_blocks_scoped_tools_only(home):
    start(expires=(date.today() - timedelta(days=1)).isoformat())
    r = runner.invoke(cli.app, ["run", "nmap", "192.0.2.10", "--dry-run"])
    assert r.exit_code == 1 and "expired" in r.output
    assert audit(home)[0]["outcome"] == "scope_expired"
    # passive tools are not gated by scope
    assert runner.invoke(cli.app, ["run", "whois", "example.com", "--dry-run"]).exit_code == 0


# ---- output capture -----------------------------------------------------------------
class FakePopen:
    def __init__(self, argv, **kw):
        self.argv = argv
        self.stdout = io.BytesIO(b"line one\nline two\n")

    def wait(self):
        return 3

    def terminate(self):
        pass


def test_save_captures_output_and_metadata(home, monkeypatch, tmp_path):
    start()
    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    out = tmp_path / "evidence"
    r = runner.invoke(cli.app, ["run", "nmap", "192.0.2.10", "-y", "--out", str(out)])
    assert r.exit_code == 3, r.output
    assert "line one" in r.output
    assert (out / "output.log").read_bytes() == b"line one\nline two\n"
    meta = json.loads((out / "meta.json").read_text())
    assert meta["exit_code"] == 3 and meta["tool"] == "nmap" and meta["output_bytes"] == 18
    assert len(meta["output_sha256"]) == 64 and meta["engagement"] == "t"
    assert oct((out / "output.log").stat().st_mode & 0o777) == "0o600"
    rec = audit(home)[0]
    assert rec["output_dir"] == str(out) and rec["exit_code"] == 3


def test_save_default_dir_and_runs_listing(home, monkeypatch):
    start()
    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    runner.invoke(cli.app, ["run", "nmap", "192.0.2.10", "-y", "--save"])
    listing = runner.invoke(cli.app, ["runs"])
    assert listing.exit_code == 0 and "nmap" in listing.output
    assert (home / "runs" / "t").is_dir()


def test_dry_run_with_save_creates_nothing(home):
    start()
    r = runner.invoke(cli.app, ["run", "nmap", "192.0.2.10", "--dry-run", "--save"])
    assert r.exit_code == 0 and "Output will be saved" in r.output
    assert not list((home / "runs" / "t").iterdir())
