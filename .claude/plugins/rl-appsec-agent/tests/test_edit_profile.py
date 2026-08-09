"""Tests for edit-profile.py — deterministic add/update/remove of any rl-profile setting."""

import importlib.util
import json
import os
from pathlib import Path

import pytest

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"


def _load(project: Path):
    """Load edit-profile bound to an isolated project (via the bridge queue env)."""
    os.environ["RL_BRIDGE_QUEUE"] = str(project / ".rl-protect" / "plan" / "actions.jsonl")
    os.environ.setdefault("RL_BRIDGE_DWELL", "0")
    spec = importlib.util.spec_from_file_location("_edit_profile_mod", SCRIPTS_DIR / "edit-profile.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def proj(tmp_path):
    (tmp_path / ".rl-protect" / "plan").mkdir(parents=True)
    ep = _load(tmp_path)
    prof = {"rl-profile": ep.bridge.default_profile()}
    (tmp_path / ".rl-protect" / "rl-profile.json").write_text(json.dumps(prof), encoding="utf-8")
    return tmp_path, ep


def _policy(project: Path) -> dict:
    doc = json.loads((project / ".rl-protect" / "rl-profile.json").read_text(encoding="utf-8"))
    return doc["rl-profile"]["configuration"]["policy"]


class TestGenericSet:
    def test_set_scalar_short_path(self, proj):
        p, ep = proj
        assert ep.main(["set", "--set", "governance.community.min_version_age=30"]) == 0
        assert _policy(p)["governance"]["community"]["min_version_age"] == 30

    def test_set_full_path_and_int_parsing(self, proj):
        p, ep = proj
        assert ep.main(["set", "--set", "configuration.policy.min_catalogue=7"]) == 0
        assert _policy(p)["min_catalogue"] == 7        # parsed as int, not "7"

    def test_set_bool_parsing(self, proj):
        p, ep = proj
        ep.main(["set", "--set", "assessments.malware.ignored=true"])
        assert _policy(p)["assessments"]["malware"]["ignored"] is True

    def test_set_string_fallback(self, proj):
        p, ep = proj
        ep.main(["set", "--set", "name=My hardened profile"])
        doc = json.loads((p / ".rl-protect" / "rl-profile.json").read_text())
        assert doc["rl-profile"]["name"] == "My hardened profile"

    def test_unset(self, proj):
        p, ep = proj
        ep.main(["set", "--set", "governance.community.min_version_age=15"])
        ep.main(["set", "--unset", "governance.community.min_version_age"])
        assert "min_version_age" not in _policy(p)["governance"]["community"]

    def test_append_and_remove_item(self, proj):
        p, ep = proj
        rule = json.dumps({"pattern": "pkg:pypi/x@*", "audit": {"author": "me@x.com"}})
        ep.main(["set", "--append", f"governance.community.allow={rule}"])
        assert len(_policy(p)["governance"]["community"]["allow"]) == 1
        ep.main(["set", "--remove-item", f"governance.community.allow={rule}"])
        assert _policy(p)["governance"]["community"]["allow"] == []

    def test_set_requires_an_op(self, proj):
        _, ep = proj
        assert ep.main(["set"]) == 1                    # no --set/--unset/... -> refused


class TestStructuredVerbs:
    def test_accept_adds_audited_rule(self, proj):
        p, ep = proj
        ep.main(["accept", "--category", "licenses", "--statement", "Permissive OK",
                 "--reason", "legal reviewed", "--author", "me@x.com"])
        rules = _policy(p)["acceptance"]["licenses"]
        assert len(rules) == 1
        assert rules[0]["enabled"] is True
        assert rules[0]["audit"]["author"] == "me@x.com" and rules[0]["audit"]["timestamp"]

    def test_accept_disabled(self, proj):
        p, ep = proj
        ep.main(["accept", "--category", "hardening", "--statement", "s", "--reason", "r",
                 "--author", "me@x.com", "--disabled"])
        assert _policy(p)["acceptance"]["hardening"][0]["enabled"] is False

    def test_drop_acceptance_by_match(self, proj):
        p, ep = proj
        ep.main(["accept", "--category", "licenses", "--statement", "keep me", "--reason", "r", "--author", "a@x"])
        ep.main(["accept", "--category", "licenses", "--statement", "drop this GPL note", "--reason", "r", "--author", "a@x"])
        ep.main(["drop-acceptance", "--category", "licenses", "--match", "GPL"])
        remaining = _policy(p)["acceptance"]["licenses"]
        assert len(remaining) == 1 and "keep me" in remaining[0]["statement"]

    def test_override_and_drop(self, proj):
        p, ep = proj
        ep.main(["override", "--code", "SQ14101", "--blocker", "fail", "--reason", "n/a linux", "--author", "me@x.com"])
        ov = _policy(p)["overrides"]["SQ14101"]
        assert ov["enabled"] is False and ov["blocker"] == "fail" and ov["audit"]["reason"] == "n/a linux"
        ep.main(["drop-override", "--code", "SQ14101"])
        assert "SQ14101" not in _policy(p)["overrides"]

    def test_govern_add_and_remove(self, proj):
        p, ep = proj
        ep.main(["govern-add", "--list", "block", "--pattern", "pkg:npm/left-pad@*",
                 "--comment", "banned", "--author", "me@x.com"])
        block = _policy(p)["governance"]["community"]["block"]
        assert block and block[0]["pattern"] == "pkg:npm/left-pad@*"
        ep.main(["govern-remove", "--list", "block", "--pattern", "pkg:npm/left-pad@*"])
        assert _policy(p)["governance"]["community"]["block"] == []

    def test_model_set_and_clear(self, proj):
        p, ep = proj
        assert ep.main(["model-set", "--text", "Internal tool; config is operator-controlled."]) == 0
        assert _policy(p)["modeling"] == "Internal tool; config is operator-controlled."
        assert ep.main(["model-clear"]) == 0
        assert "modeling" not in _policy(p)

    def test_model_set_empty_refused(self, proj):
        p, ep = proj
        assert ep.main(["model-set", "--text", "   "]) == 1     # blank text rejected
        assert (_policy(p).get("modeling") or "") == ""         # unchanged (default carries "")


class TestValidationGate:
    def test_invalid_is_refused_and_not_written(self, proj):
        p, ep = proj
        before = _policy(p)["assessments"]["malware"]["ignored"]
        rc = ep.main(["set"] + sum(
            [["--set", f"assessments.{c}.ignored=true"]
             for c in ("secrets", "licenses", "vulnerabilities", "hardening", "tampering", "malware")], []))
        assert rc == 1                                              # ignore-all-six rejected
        assert _policy(p)["assessments"]["malware"]["ignored"] == before   # unchanged on disk

    def test_override_bad_code_refused(self, proj):
        p, ep = proj
        assert ep.main(["override", "--code", "NOPE1", "--reason", "r", "--author", "a@x"]) == 1
        assert "NOPE1" not in _policy(p).get("overrides", {})


class TestSourceAndAnswer:
    def test_builds_on_action_draft(self, proj):
        p, ep = proj
        draft = ep.bridge.default_profile()
        draft["name"] = "DRAFTY"
        draft["configuration"]["policy"]["governance"]["community"]["min_version_age"] = 99
        rec = ep.bridge.enqueue_action("ask", kind="profile", note="bump", profile=draft)
        ep.main(["set", "--from-action", rec["id"], "--set", "governance.community.min_version_age=30"])
        doc = json.loads((p / ".rl-protect" / "rl-profile.json").read_text())
        # edit applied to the DRAFT (name carried through), not the seeded on-disk file
        assert doc["rl-profile"]["name"] == "DRAFTY"
        assert doc["rl-profile"]["configuration"]["policy"]["governance"]["community"]["min_version_age"] == 30

    def test_answer_emits_applied_payload(self, proj):
        _, ep = proj
        rec = ep.bridge.enqueue_action("ask", kind="profile", note="q", profile=ep.bridge.default_profile())
        ep.main(["set", "--from-action", rec["id"], "--answer", rec["id"],
                 "--set", "governance.community.min_version_age=30"])
        st = ep.bridge.load_state()[rec["id"]]
        assert st["status"] == "answered"
        payload = json.loads(st["answer"])
        assert payload["applied"] is True and "min_version_age" in payload["summary"]

    def test_answer_reports_failure(self, proj):
        _, ep = proj
        rec = ep.bridge.enqueue_action("ask", kind="profile", note="q", profile=ep.bridge.default_profile())
        rc = ep.main(["override", "--from-action", rec["id"], "--answer", rec["id"],
                      "--code", "BAD", "--reason", "r", "--author", "a@x"])
        assert rc == 1
        payload = json.loads(ep.bridge.load_state()[rec["id"]]["answer"])
        assert payload["applied"] is False and "Not applied" in payload["summary"]
