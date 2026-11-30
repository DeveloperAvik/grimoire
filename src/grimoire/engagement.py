"""Local engagement state: banner acceptance, scope and audit log.

Everything lives under GRIMOIRE_HOME (or the user config dir). Only non-secret
metadata is stored; never put credentials in the scope fields.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def base_dir() -> Path:
    env = os.environ.get("GRIMOIRE_HOME")
    if env:
        path = Path(env)
    else:
        try:
            from platformdirs import user_config_dir

            path = Path(user_config_dir("grimoire"))
        except ImportError:
            path = Path.home() / ".config" / "grimoire"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _write_json(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, indent=2) + "\n")
    path.chmod(0o600)


def _read_json(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def history_path() -> Path:
    """REPL history file. Distinctive name so it can be gitignored precisely; may contain typed targets."""
    return base_dir() / "shell_history"


def has_accepted() -> bool:
    data = _read_json(base_dir() / "accepted.json")
    return bool(data and data.get("accepted") is True)


def record_acceptance() -> None:
    _write_json(base_dir() / "accepted.json", {"accepted": True, "ts": _now()})


def slug(text: str, fallback: str = "engagement") -> str:
    """Filesystem-safe lowercase name."""
    out = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return out[:60] or fallback


def engagements_dir() -> Path:
    path = base_dir() / "engagements"
    path.mkdir(parents=True, exist_ok=True)
    return path


def load_scope() -> dict | None:
    """The active scope, or None when none is recorded."""
    data = _read_json(base_dir() / "scope.json")
    if data and data.get("authorization_ref") and data.get("targets"):
        return data
    return None


def save_scope(
    authorization_ref: str,
    targets: str = "",
    *,
    name: str | None = None,
    in_scope: list[str] | None = None,
    out_of_scope: list[str] | None = None,
    expires: str | None = None,
) -> dict:
    """Record the active scope and keep a named copy so engagements can be switched.

    `targets` is the human-readable description; `in_scope`/`out_of_scope` are the
    machine-checked lists (IPs, CIDRs, domains). With only `targets` (the original
    behaviour) in-scope entries are parsed out of that text.
    """
    if in_scope and not targets:
        targets = ", ".join(in_scope)
    scope: dict = {
        "name": slug(name or authorization_ref),
        "authorization_ref": authorization_ref,
        "targets": targets,
        "ts": _now(),
    }
    if in_scope:
        scope["in_scope"] = list(in_scope)
    if out_of_scope:
        scope["out_of_scope"] = list(out_of_scope)
    if expires:
        scope["expires"] = expires
    _write_json(base_dir() / "scope.json", scope)
    _write_json(engagements_dir() / f"{scope['name']}.json", scope)
    return scope


def list_scopes() -> list[dict]:
    out = []
    for path in sorted(engagements_dir().glob("*.json")):
        data = _read_json(path)
        if data and data.get("authorization_ref"):
            out.append(data)
    return out


def use_scope(name: str) -> dict | None:
    """Make a saved engagement the active one. None if it does not exist."""
    data = _read_json(engagements_dir() / f"{slug(name)}.json")
    if not data or not data.get("authorization_ref"):
        return None
    _write_json(base_dir() / "scope.json", data)
    return data


def clear_scope() -> bool:
    path = base_dir() / "scope.json"
    if path.exists():
        path.unlink()
        return True
    return False


def parse_expiry(text: str) -> str:
    """Validate YYYY-MM-DD and return it; raises ValueError otherwise."""
    return datetime.strptime(text.strip(), "%Y-%m-%d").date().isoformat()


def scope_expired(scope: dict) -> bool:
    """True once the day after `expires` begins (UTC)."""
    exp = scope.get("expires")
    if not exp:
        return False
    try:
        return datetime.now(timezone.utc).date().isoformat() > parse_expiry(exp)
    except ValueError:
        return False


def runs_dir(scope: dict | None) -> Path:
    """Where captured output for the active engagement lives."""
    env = os.environ.get("GRIMOIRE_RUNS")
    root = Path(env) if env else base_dir() / "runs"
    path = root / (scope.get("name") or slug(scope["authorization_ref"]) if scope else "no-scope")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def append_audit(record: dict) -> None:
    path = base_dir() / "audit.jsonl"
    new = not path.exists()
    with path.open("a") as fh:
        fh.write(json.dumps(record, separators=(",", ":")) + "\n")
    if new:
        path.chmod(0o600)


def now() -> str:
    return _now()
