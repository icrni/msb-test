"""Shared fixtures for rl-appsec-agent script tests."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"

_ENV = {**os.environ, "PYTHONIOENCODING": "utf-8"}


@pytest.fixture
def scripts_dir():
    return SCRIPTS_DIR


@pytest.fixture
def run(scripts_dir):
    """Run a script by name with the given CLI args.  Returns CompletedProcess."""
    def _run(script, *args):
        cmd = [sys.executable, str(scripts_dir / script), *[str(a) for a in args]]
        return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", env=_ENV)
    return _run


@pytest.fixture
def run_json(run):
    """Run a script with --json and return (parsed_json, CompletedProcess)."""
    def _run_json(script, *args):
        r = run(script, *args, "--json")
        assert r.returncode != 2, f"Script error (exit 2): {r.stderr}"
        data = json.loads(r.stdout)
        return data, r
    return _run_json
