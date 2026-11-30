import json
import subprocess

import pytest
from typer.testing import CliRunner

from grimoire import cli, export
from grimoire.models import Example, Tool

runner = CliRunner()


def sample():
    a = Tool(name="alpha", category="web", binary="alpha", description="A | tool", install="apt install alpha",
             common_flags={"-x": "a|b"}, examples=[Example(cmd="alpha 192.0.2.1", desc="demo")],
             cheatsheet_url="https://example.com", interactive=True, requires_auth_scope=True)
    b = Tool(name="beta", category="information-gathering", binary="beta", description="B")
    return {"alpha": a, "beta": b}


def test_markdown_structure_and_order():
    md = export.to_markdown(sample())
    assert md.index("## information-gathering") < md.index("## web")
    assert "### alpha _(interactive, needs scope)_" in md
    assert "- Install: `apt install alpha`" in md
    assert "| `-x` | a\\|b |" in md
    assert "```sh\nalpha 192.0.2.1\n```" in md
    assert "2 tools in 2 categories." in md


def test_json_round_trips_and_filters():
    data = json.loads(export.to_json(sample(), "web"))
    assert [d["name"] for d in data] == ["alpha"]
    assert data[0]["examples"][0]["cmd"] == "alpha 192.0.2.1"


def test_render_rejects_unknown_format():
    with pytest.raises(ValueError):
        export.render(sample(), "yaml")


@pytest.fixture(autouse=True)
def no_subprocess(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("subprocess must not run")

    monkeypatch.setattr(subprocess, "run", boom)


def test_cli_markdown_to_stdout():
    r = runner.invoke(cli.app, ["export"])
    assert r.exit_code == 0
    assert "### nmap" in r.output


def test_cli_json_to_file(tmp_path):
    out = tmp_path / "c.json"
    r = runner.invoke(cli.app, ["export", "-f", "json", "-c", "web", "-o", str(out)])
    assert r.exit_code == 0
    data = json.loads(out.read_text())
    assert data and {d["category"] for d in data} == {"web"}


def test_cli_bad_format_and_category_exit_one():
    assert runner.invoke(cli.app, ["export", "-f", "yaml"]).exit_code == 1
    assert runner.invoke(cli.app, ["export", "-c", "nope"]).exit_code == 1


def test_cli_unwritable_output_exits_one(tmp_path):
    r = runner.invoke(cli.app, ["export", "-o", str(tmp_path / "missing" / "x.md")])
    assert r.exit_code == 1
