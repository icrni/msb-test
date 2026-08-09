"""Tests for layout.py — the canonical on-disk artifact layout."""

import importlib.util
import os
from pathlib import Path
from unittest.mock import patch


def _load_layout():
    """Import layout.py fresh so its module-level RL_DIRNAME env read re-evaluates."""
    spec = importlib.util.spec_from_file_location(
        "_layout_module", Path(__file__).resolve().parent.parent / "scripts" / "layout.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestArtifactRoot:
    def test_default_dirname(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("RL_PROTECT_DIRNAME", None)
            lay = _load_layout()
        assert lay.RL_DIRNAME == ".rl-protect"
        assert lay.plan_db("/proj") == Path("/proj/.rl-protect/plan/remediation-plan.db")
        assert lay.reports_dir("/proj") == Path("/proj/.rl-protect/reports")

    def test_env_override_relocates_every_path(self):
        with patch.dict(os.environ, {"RL_PROTECT_DIRNAME": ".rl-protect-new"}):
            lay = _load_layout()
        assert lay.RL_DIRNAME == ".rl-protect-new"
        assert lay.plan_db("/proj") == Path("/proj/.rl-protect-new/plan/remediation-plan.db")
        assert lay.reports_dir("/proj") == Path("/proj/.rl-protect-new/reports")
        assert lay.queue_file("/proj") == Path("/proj/.rl-protect-new/plan/actions.jsonl")
        # project_root must recognise the overridden dir name when walking back up
        assert lay.project_root("/proj/.rl-protect-new/reports/x.html") == Path("/proj").resolve()

    def test_empty_env_falls_back_to_default(self):
        with patch.dict(os.environ, {"RL_PROTECT_DIRNAME": ""}):
            lay = _load_layout()
        assert lay.RL_DIRNAME == ".rl-protect"   # empty string -> default, not a blank dir name
