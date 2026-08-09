"""Tests for bridge.py — the HTML report <-> Claude Code bridge."""

import importlib.util
import json
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"


def _load_bridge(queue_path):
    """Fresh module instance bound to an isolated queue file via env."""
    import os
    os.environ["RL_BRIDGE_QUEUE"] = str(queue_path)
    os.environ.setdefault("RL_BRIDGE_DWELL", "0")   # no real-time sleep in tests unless a test opts in
    spec = importlib.util.spec_from_file_location("_bridge_module", SCRIPTS_DIR / "bridge.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def bridge(tmp_path):
    # Queue lives at <project>/.rl-protect/plan/actions.jsonl; the bridge walks up out of
    # .rl-protect to recover the project root (here tmp_path).
    return _load_bridge(tmp_path / ".rl-protect" / "plan" / "actions.jsonl")


# ---------------------------------------------------------------------------
# Queue — append-only event log
# ---------------------------------------------------------------------------

class TestQueue:
    def test_empty_queue(self, bridge):
        assert bridge.pending_actions() == []
        assert bridge.load_state() == {}

    def test_paths_resolve_under_rl_protect(self, bridge, tmp_path):
        # With the queue at <project>/.rl-protect/plan/actions.jsonl, every derived path
        # lands in the canonical categorized layout.
        assert bridge.project_dir() == tmp_path
        assert bridge.plan_path() == tmp_path / ".rl-protect" / "plan" / "remediation-plan.db"
        assert bridge.token_path() == tmp_path / ".rl-protect" / "plan" / "bridge-token"
        assert bridge.profile_path() == tmp_path / ".rl-protect" / "rl-profile.json"

    def test_enqueue_then_pending(self, bridge):
        rec = bridge.enqueue_action("triage", target="CVE-2024-1", purl="pkg:pypi/a@1.0")
        assert rec["status"] == "pending"
        pend = bridge.pending_actions()
        assert len(pend) == 1
        assert pend[0]["id"] == rec["id"]
        assert pend[0]["target"] == "CVE-2024-1"

    def test_add_version_action_enqueues(self, bridge):
        # the dropdown's "Add another version" emits action=add-version, kind=version,
        # target=<version or purl>, purl=<package>
        assert "add-version" in bridge.ACTIONS and "version" in bridge.KINDS
        rec = bridge.enqueue_action("add-version", kind="version", target="3.2.1",
                                    purl="pkg:npm/x@1.0.0")
        assert any(r["action"] == "add-version" and r["target"] == "3.2.1"
                   for r in bridge.pending_actions())
        assert rec["purl"] == "pkg:npm/x@1.0.0"

    def test_remove_version_is_bridge_direct(self, bridge):
        # remove-version is handled in the bridge itself (no scan) -- the action is known and the
        # direct-run helper exists; it is NOT meant to ride the queue like add-version.
        assert "remove-version" in bridge.ACTIONS and "version" in bridge.KINDS
        assert hasattr(bridge, "run_remove_version") and hasattr(bridge, "regenerate_report")

    def test_run_remove_version_errors_without_plan(self, bridge):
        # no plan in the (isolated) project dir -> a clear error, not a crash
        assert bridge.plan_path() == bridge.project_dir() / ".rl-protect" / "plan" / "remediation-plan.db"
        ok, msg = bridge.run_remove_version("pkg:npm/x@1.0.0", "9.9.9")
        assert ok is False and "plan not found" in msg

    def test_run_remove_version_needs_purl_and_version(self, bridge):
        ok, msg = bridge.run_remove_version("", "9.9.9")
        assert ok is False and "needs purl" in msg

    def test_find_versions_action_enqueues(self, bridge):
        # the per-package "Find upgrade versions" kebab emits action=find-versions, kind=version, purl=pkg
        assert "find-versions" in bridge.ACTIONS and "version" in bridge.KINDS
        rec = bridge.enqueue_action("find-versions", kind="version", purl="pkg:npm/x@1.0.0")
        assert any(r["action"] == "find-versions" and r["purl"] == "pkg:npm/x@1.0.0"
                   for r in bridge.pending_actions())
        assert rec["kind"] == "version"

    def test_codefix_action_enqueues(self, bridge):
        # the "Fix with AI" call-site button emits action=codefix, kind=codefix, target=CVE,
        # note=file:line — a copy-only AI code-hardening request.
        assert "codefix" in bridge.ACTIONS and "codefix" in bridge.KINDS
        rec = bridge.enqueue_action("codefix", kind="codefix", target="CVE-2020-14343",
                                    purl="pkg:pypi/pyyaml@5.3.1", note="config.py:22")
        assert any(r["action"] == "codefix" and r["note"] == "config.py:22"
                   for r in bridge.pending_actions())
        assert rec["kind"] == "codefix"

    def test_run_stage_action_enqueues(self, bridge):
        # the pipeline-strip kebab emits action=run-stage, kind=general, target=<step id>
        assert "run-stage" in bridge.ACTIONS and "general" in bridge.KINDS
        rec = bridge.enqueue_action("run-stage", kind="general", target="triage",
                                    label="Triage findings")
        assert any(r["action"] == "run-stage" and r["target"] == "triage"
                   for r in bridge.pending_actions())
        assert rec["kind"] == "general"

    def test_upgrade_action_enqueues(self, bridge):
        # the report's version switcher emits action=upgrade, kind=version, target=<chosen version>
        assert "upgrade" in bridge.ACTIONS and "version" in bridge.KINDS
        rec = bridge.enqueue_action("upgrade", kind="version", target="2.32.3",
                                    purl="pkg:pypi/requests@2.25.0")
        pend = bridge.pending_actions()
        assert any(r["action"] == "upgrade" and r["kind"] == "version"
                   and r["target"] == "2.32.3" for r in pend)
        assert rec["purl"] == "pkg:pypi/requests@2.25.0"

    def test_resolve_drops_from_pending(self, bridge):
        rec = bridge.enqueue_action("suppress", target="CVE-2024-2", purl="pkg:npm/b@2")
        bridge.resolve_event(rec["id"], "done", "handled")
        assert bridge.pending_actions() == []
        state = bridge.load_state()
        assert state[rec["id"]]["status"] == "done"
        assert state[rec["id"]]["resolution_note"] == "handled"

    def test_last_write_wins(self, bridge):
        rec = bridge.enqueue_action("fix", target="CVE-2024-3", purl="pkg:pypi/c@1")
        bridge.resolve_event(rec["id"], "failed")
        bridge.resolve_event(rec["id"], "done")
        assert bridge.load_state()[rec["id"]]["status"] == "done"

    def test_resolve_not_applicable(self, bridge):
        # A deterministically-ineligible action (e.g. a transitive package's Fix) is closed with the
        # distinct `not_applicable` status carrying the reason — NOT the red `failed`.
        rec = bridge.enqueue_action("fix", kind="package", purl="pkg:pypi/sqlalchemy@2.0")
        bridge.resolve_event(rec["id"], "not_applicable", "transitive - remediate the parent")
        assert bridge.pending_actions() == []
        st = bridge.load_state()[rec["id"]]
        assert st["status"] == "not_applicable"
        assert "transitive" in st["resolution_note"]

    def test_pending_sorted_by_ts(self, bridge):
        a = bridge.enqueue_action("triage", target="CVE-A")
        b = bridge.enqueue_action("triage", target="CVE-B")
        ids = [r["id"] for r in bridge.pending_actions()]
        assert ids == [a["id"], b["id"]]

    def test_corrupt_lines_ignored(self, bridge):
        path = bridge.queue_path()
        bridge.enqueue_action("triage", target="CVE-OK")
        with path.open("a", encoding="utf-8") as fh:
            fh.write("not json at all\n\n")
        assert len(bridge.pending_actions()) == 1

    def test_profile_snapshot_stored_raw(self, bridge):
        # a kind:profile ask carries the editor's draft as a real object (not str-coerced)
        draft = {"schema": 1, "configuration": {"policy": {"min_catalogue": 7}}}
        rec = bridge.enqueue_action("ask", kind="profile", note="bump it", profile=draft)
        stored = bridge.load_state()[rec["id"]]["profile"]
        assert stored == draft
        assert stored["configuration"]["policy"]["min_catalogue"] == 7  # nested, not a string

    def test_profile_absent_when_not_supplied(self, bridge):
        rec = bridge.enqueue_action("ask", kind="cve", target="CVE-1")
        assert "profile" not in bridge.load_state()[rec["id"]]

    def test_enqueue_stores_batch(self, bridge):
        # "Execute plan" tags every action with a shared batch id
        rec = bridge.enqueue_action("fix", kind="package", purl="pkg:pypi/x@1", batch="b9")
        assert bridge.load_state()[rec["id"]]["batch"] == "b9"

    def test_list_pending_flags_batches(self, bridge):
        bridge.enqueue_action("fix", kind="package", purl="pkg:pypi/x@1", batch="b1")
        bridge.enqueue_action("accept", kind="cve", target="CVE-1", batch="b1")
        out = bridge._tool_list_pending({})
        assert "batch=b1" in out and "Execute plan" in out and "re-scan ONCE" in out

    def test_revert_action_known(self, bridge):
        # revert is a first-class action; it stores the reverted-type hint
        rec = bridge.enqueue_action("revert", kind="cve", target="CVE-1",
                                    purl="pkg:pypi/x@1", reverted="accept")
        stored = bridge.load_state()[rec["id"]]
        assert stored["action"] == "revert"
        assert stored["reverted"] == "accept"
        assert "revert" in bridge.ACTIONS

    def test_reverted_defaults_empty(self, bridge):
        rec = bridge.enqueue_action("accept", kind="cve", target="CVE-2")
        assert bridge.load_state()[rec["id"]]["reverted"] == ""

    def test_reapply_carries_rescan_flag(self, bridge):
        # A profile save that changed overrides/an assessment toggle stages a reapply with
        # rescan=True; the flag must survive into the queue so the drainer isn't blind to the
        # required Phase-2 re-scan (regression: it used to be dropped by the fixed record schema).
        rec = bridge.enqueue_action("reapply", kind="profile", batch="bR", rescan=True)
        stored = bridge.load_state()[rec["id"]]
        assert stored["rescan"] is True
        # and pending() surfaces it to the worker
        pend = [a for a in bridge.pending_actions() if a["id"] == rec["id"]]
        assert pend and pend[0].get("rescan") is True

    def test_reapply_carries_retriage_flag(self, bridge):
        # A threat-model change stages a reapply with retriage=True (re-triage, no scanner)
        rec = bridge.enqueue_action("reapply", kind="profile", batch="bR", retriage=True)
        assert bridge.load_state()[rec["id"]]["retriage"] is True

    def test_rescan_retriage_absent_when_unset(self, bridge):
        # Keep the schema clean: the flags are stored only when set, so ordinary actions
        # (and an acceptance-only reapply) carry no stray rescan/retriage keys.
        rec = bridge.enqueue_action("reapply", kind="profile", batch="bR")
        stored = bridge.load_state()[rec["id"]]
        assert "rescan" not in stored and "retriage" not in stored


# ---------------------------------------------------------------------------
# MCP tools
# ---------------------------------------------------------------------------

class TestMcpTools:
    def test_list_empty(self, bridge):
        assert "No pending actions" in bridge._tool_list_pending({})

    def test_list_and_get(self, bridge):
        rec = bridge.enqueue_action("triage", target="CVE-2024-9", purl="pkg:pypi/x@1")
        listing = bridge._tool_list_pending({})
        assert rec["id"] in listing and "CVE-2024-9" in listing
        got = json.loads(bridge._tool_get_action({"id": rec["id"]}))
        assert got["target"] == "CVE-2024-9"

    def test_get_missing(self, bridge):
        assert "No action" in bridge._tool_get_action({"id": "deadbeef"})

    def test_resolve_tool(self, bridge):
        rec = bridge.enqueue_action("accept", target="CVE-2024-10")
        out = bridge._tool_resolve({"id": rec["id"], "status": "done", "note": "ok"})
        assert "done" in out
        assert bridge.pending_actions() == []

    def test_resolve_bad_status(self, bridge):
        rec = bridge.enqueue_action("accept", target="CVE-2024-11")
        assert "Invalid status" in bridge._tool_resolve({"id": rec["id"], "status": "nope"})

    def test_resolve_not_applicable_tool(self, bridge):
        rec = bridge.enqueue_action("fix", kind="package", purl="pkg:pypi/x@1")
        out = bridge._tool_resolve({"id": rec["id"], "status": "not_applicable", "note": "n/a"})
        assert "not_applicable" in out
        assert bridge.load_state()[rec["id"]]["status"] == "not_applicable"
        assert bridge.pending_actions() == []

    def test_resolve_unknown_id(self, bridge):
        assert "No action" in bridge._tool_resolve({"id": "ffff", "status": "done"})


# ---------------------------------------------------------------------------
# MCP JSON-RPC dispatch
# ---------------------------------------------------------------------------

class TestRpc:
    def test_initialize_echoes_protocol(self, bridge):
        resp = bridge.handle_rpc({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18"},
        })
        assert resp["result"]["protocolVersion"] == "2025-06-18"
        assert resp["result"]["serverInfo"]["name"] == "rl-protect-bridge"

    def test_initialize_default_protocol(self, bridge):
        resp = bridge.handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert resp["result"]["protocolVersion"] == bridge.MCP_PROTOCOL_VERSION

    def test_notification_returns_none(self, bridge):
        assert bridge.handle_rpc({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None

    def test_tools_list(self, bridge):
        resp = bridge.handle_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = {t["name"] for t in resp["result"]["tools"]}
        assert names == {"list_pending_actions", "get_action", "resolve_action",
                         "answer_action", "progress_action", "get_thread"}

    def test_tools_call(self, bridge):
        bridge.enqueue_action("triage", target="CVE-2024-50")
        resp = bridge.handle_rpc({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "list_pending_actions", "arguments": {}},
        })
        assert resp["result"]["isError"] is False
        assert "CVE-2024-50" in resp["result"]["content"][0]["text"]

    def test_unknown_tool(self, bridge):
        resp = bridge.handle_rpc({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "nope", "arguments": {}},
        })
        assert resp["error"]["code"] == -32602

    def test_unknown_method(self, bridge):
        resp = bridge.handle_rpc({"jsonrpc": "2.0", "id": 5, "method": "bogus"})
        assert resp["error"]["code"] == -32601


# ---------------------------------------------------------------------------
# Idle auto-shutdown — the serve daemon stops itself when the report tab closes
# ---------------------------------------------------------------------------

class TestIdleShutdown:
    def test_default_timeout(self, bridge, monkeypatch):
        monkeypatch.delenv("RL_BRIDGE_IDLE_TIMEOUT", raising=False)
        assert bridge.idle_timeout() == float(bridge.IDLE_SHUTDOWN_SECONDS)

    def test_env_override(self, bridge, monkeypatch):
        monkeypatch.setenv("RL_BRIDGE_IDLE_TIMEOUT", "45")
        assert bridge.idle_timeout() == 45.0

    def test_zero_disables(self, bridge, monkeypatch):
        monkeypatch.setenv("RL_BRIDGE_IDLE_TIMEOUT", "0")
        assert bridge.idle_timeout() == 0.0

    def test_bad_value_falls_back_to_default(self, bridge, monkeypatch):
        monkeypatch.setenv("RL_BRIDGE_IDLE_TIMEOUT", "soon")
        assert bridge.idle_timeout() == float(bridge.IDLE_SHUTDOWN_SECONDS)

    def test_watchdog_shuts_down_when_silent(self, bridge, monkeypatch):
        calls = {"shut": 0}

        class FakeHttpd:
            def shutdown(self):
                calls["shut"] += 1

        monkeypatch.setattr(bridge.time, "sleep", lambda s: None)
        monkeypatch.setattr(bridge, "_seconds_since_ping", lambda: 999.0)
        bridge._idle_watchdog(FakeHttpd(), 120.0)
        assert calls["shut"] == 1  # crossed the threshold -> stopped exactly once

    def test_watchdog_stays_up_while_pinged(self, bridge, monkeypatch):
        calls = {"shut": 0}

        class FakeHttpd:
            def shutdown(self):
                calls["shut"] += 1

        # the report keeps pinging (counter stays low), then the tab finally closes
        seq = iter([0.1, 0.2, 0.3, 999.0])
        monkeypatch.setattr(bridge.time, "sleep", lambda s: None)
        monkeypatch.setattr(bridge, "_seconds_since_ping", lambda: next(seq))
        bridge._idle_watchdog(FakeHttpd(), 120.0)
        assert calls["shut"] == 1  # only after the pings stopped, not before


# ---------------------------------------------------------------------------
# HTTP side — bound to a real loopback port
# ---------------------------------------------------------------------------

_GHSA_REPORT = {
    "analysis": {
        "schema": 1, "timestamp": "2026-05-08T12:02:00+00:00",
        "report": {"packages": [{
            "purl": "pkg:pypi/pillow@8.0.0",
            "analysis": {
                "recommendation": "REJECT",
                "assessment": {"vulnerabilities": {"status": "fail", "count": 1, "label": "", "override": None}},
                "vulnerabilities": {"GHSA-test-ghsa": {
                    "summary": "x", "cvss": {"version": 3, "baseScore": 7.5},
                    "exploit": ["UNPROVEN", "FIXABLE"]}},
                "policy": {"violations": {}},
            },
        }]},
    }
}


def _seed_exportable_plan(tmp_path, plan_path):
    """Create a plan with one triaged (hence VEX-exportable) CVE at the bridge's plan location."""
    import subprocess
    report = tmp_path / "rl-protect.report.json"
    report.write_text(json.dumps(_GHSA_REPORT), encoding="utf-8")
    mid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    subprocess.run([sys.executable, str(SCRIPTS_DIR / "plan.py"), "create",
                    "--report", str(report), "--manifest-id", mid],
                   check=True, capture_output=True)
    subprocess.run([sys.executable, str(SCRIPTS_DIR / "plan.py"), "triage",
                    "--plan", str(plan_path), "--manifest", mid,
                    "--purl", "pillow", "--cve", "GHSA-test-ghsa",
                    "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED"],
                   check=True, capture_output=True)


class TestProfileReload:
    """save_profile keeps the plan's cached acceptance rules + threat model in lockstep with the
    profile on every write (a pure reload — no re-apply), so a later action never reads a stale
    snapshot. This is the shared write path for the gear editor, edit-profile.py and apply-action.py."""

    def _acc(self, plan_path):
        import subprocess
        r = subprocess.run([sys.executable, str(SCRIPTS_DIR / "plan.py"), "acceptance",
                            "--plan", str(plan_path)], capture_output=True, text=True)
        return json.loads(r.stdout)

    def _model(self, plan_path):
        import subprocess
        r = subprocess.run([sys.executable, str(SCRIPTS_DIR / "plan.py"), "modeling",
                            "--plan", str(plan_path)], capture_output=True, text=True)
        return json.loads(r.stdout)

    def _rule(self, s):
        return {"enabled": True, "statement": s, "audit": {"author": "a@b.com"}}

    def test_save_reloads_plan_meta(self, bridge, tmp_path):
        plan = bridge.plan_path()
        _seed_exportable_plan(tmp_path, plan)
        ok, _ = bridge.save_profile({"schema": 1, "configuration": {"policy": {
            "acceptance": {"secrets": [self._rule("accept secrets")]}, "modeling": "internal tool"}}})
        assert ok
        assert "secrets" in self._acc(plan)          # rule reloaded into the plan
        assert self._model(plan) == "internal tool"  # threat model reloaded

    def test_save_reflects_removed_rule(self, bridge, tmp_path):
        plan = bridge.plan_path()
        _seed_exportable_plan(tmp_path, plan)
        bridge.save_profile({"schema": 1, "configuration": {"policy": {
            "acceptance": {"secrets": [self._rule("accept secrets")]}, "modeling": "internal tool"}}})
        assert "secrets" in self._acc(plan)
        # user removes the rule + clears the model, saves again -> plan must mirror (no stale copy)
        bridge.save_profile({"schema": 1, "configuration": {"policy": {"acceptance": {}}}})
        assert self._acc(plan) == {}                 # removal reflected
        assert self._model(plan) == ""               # model cleared


class TestHttp:
    _tok = ""

    @pytest.fixture
    def server(self, bridge):
        type(self)._tok = bridge.bridge_token()  # legit clients echo the capability token
        httpd = bridge.make_http_server(0)  # port 0 -> OS picks a free port
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        time.sleep(0.1)
        yield bridge, f"http://127.0.0.1:{port}"
        httpd.shutdown()

    @classmethod
    def _call(cls, base, method, path, body=None, token=None, ctype="application/json"):
        data = json.dumps(body).encode() if body is not None else None
        hdrs = {}
        if ctype:
            hdrs["Content-Type"] = ctype
        tok = cls._tok if token is None else token  # token="" forces an unauthenticated call
        if tok:
            hdrs["X-RL-Bridge-Token"] = tok
        req = urllib.request.Request(base + path, data=data, method=method, headers=hdrs)
        with urllib.request.urlopen(req, timeout=3) as r:
            return r.status, json.loads(r.read()), dict(r.headers)

    def test_ping(self, server):
        _, base = server
        status, body, headers = self._call(base, "GET", "/ping")
        assert status == 200 and body["ok"] is True
        assert body["bridge"] == "rl-protect-bridge"
        assert headers.get("Access-Control-Allow-Origin") == "*"

    def test_ping_carries_report_version(self, server):
        # the open report polls report_version (served file mtime) to offer a reload banner
        _, base = server
        _, body, _ = self._call(base, "GET", "/ping")
        assert "report_version" in body
        assert isinstance(body["report_version"], (int, float))

    def test_ping_feeds_idle_heartbeat(self, server):
        # a /ping resets the idle watchdog's clock (closed tab -> no pings -> shutdown)
        bridge, base = server
        with bridge._last_ping_lock:
            bridge._last_ping = bridge.time.monotonic() - 1000  # pretend long silence
        assert bridge._seconds_since_ping() > 100
        self._call(base, "GET", "/ping")
        assert bridge._seconds_since_ping() < 5

    def test_post_action_enqueues(self, server):
        bridge, base = server
        status, body, _ = self._call(base, "POST", "/action",
                                     {"action": "triage", "target": "CVE-2024-77",
                                      "purl": "pkg:pypi/z@1"})
        assert status == 200 and body["ok"] is True
        pend = bridge.pending_actions()
        assert len(pend) == 1 and pend[0]["target"] == "CVE-2024-77"
        assert body["id"] == pend[0]["id"]

    def test_post_reapply_forwards_rescan_flag(self, server):
        # The report POSTs rescan/retriage on a reapply; the HTTP handler must forward them to
        # enqueue_action so the drainer sees the required Phase-2 re-scan (regression guard).
        bridge, base = server
        status, body, _ = self._call(base, "POST", "/action",
                                     {"action": "reapply", "kind": "profile",
                                      "batch": "bP", "rescan": True})
        assert status == 200 and body["ok"] is True
        pend = [a for a in bridge.pending_actions() if a["id"] == body["id"]]
        assert pend and pend[0].get("rescan") is True

    def test_vex_route_exports_and_serves(self, server, tmp_path):
        # GET /vex re-exports the VEX fresh into .rl-protect/reports/ and serves it as a download.
        bridge, base = server
        _seed_exportable_plan(tmp_path, bridge.plan_path())
        status, body, headers = self._call(base, "GET", "/vex")
        assert status == 200
        assert body["@context"].startswith("https://openvex.dev")
        assert body["statements"]                          # served bytes are the VEX document
        assert "attachment" in headers.get("Content-Disposition", "")
        # ...and it was persisted into the report folder, not just streamed
        assert (tmp_path / ".rl-protect" / "reports" / "rl-protect.vex.json").exists()

    def test_vex_requires_token(self, server):
        bridge, base = server
        with pytest.raises(urllib.error.HTTPError) as e:
            self._call(base, "GET", "/vex", token="")   # no capability token
        assert e.value.code == 403

    def test_stages_reports_live_counts(self, server, tmp_path):
        # GET /stages lets the ribbon tick the Triaged/Remediated chips (per PACKAGE) while a
        # run-stage agent works
        bridge, base = server
        _seed_exportable_plan(tmp_path, bridge.plan_path())   # 1 package (pillow), 1 CVE, CONFIRMED
        status, body, _ = self._call(base, "GET", "/stages")
        assert status == 200 and body["ok"] is True
        assert body["pkg_total"] == 1
        assert body["pkg_triaged"] == 1
        assert body["pkg_closed"] == 0        # CONFIRMED is triaged but still an open risk
        assert "current" in body               # names the package the agent is on (empty here: all done)
        # the ?scope=important param is accepted (scopes `current` for a 'triage important' run)
        _, body2, _ = self._call(base, "GET", "/stages?scope=important")
        assert body2["ok"] is True and "current" in body2

    def test_stages_no_plan_reports_not_ok(self, server):
        # no plan created yet -> ok:false (the ribbon just skips the update, no crash)
        bridge, base = server
        _, body, _ = self._call(base, "GET", "/stages")
        assert body["ok"] is False

    def test_stages_requires_token(self, server):
        _, base = server
        with pytest.raises(urllib.error.HTTPError) as e:
            self._call(base, "GET", "/stages", token="")   # token-gated project data
        assert e.value.code == 403

    def test_actions_expose_ts_and_label_for_reattach(self, server):
        # the ribbon re-attaches to an in-flight run-stage after a reload -> needs ts (elapsed) +
        # label (title) on /actions
        bridge, base = server
        self._call(base, "POST", "/action",
                   {"action": "run-stage", "kind": "general", "target": "triage-all",
                    "label": "Triage every finding"})
        _, body, _ = self._call(base, "GET", "/actions")
        a = [x for x in body["actions"] if x["action"] == "run-stage"][0]
        assert a["target"] == "triage-all" and a["label"] == "Triage every finding"
        assert a["ts"]                              # non-empty timestamp (for elapsed-time restore)

    def test_control_stop_run_writes_signal(self, server, tmp_path):
        # the ribbon Stop button posts /control stop-run -> the bridge writes the stop-signal file
        # the running agent polls at each package boundary (cooperative, not a kill)
        bridge, base = server
        sig = bridge.stop_signal_path()
        if sig.exists():
            sig.unlink()
        status, body, _ = self._call(base, "POST", "/control", {"op": "stop-run"})
        assert status == 200 and body["ok"] is True and body["stopping"] is True
        assert sig.exists()                       # flag written beside the plan
        assert sig.name == "stop-signal"

    def test_control_stop_run_requires_token(self, server):
        _, base = server
        with pytest.raises(urllib.error.HTTPError) as e:
            self._call(base, "POST", "/control", {"op": "stop-run"}, token="")   # mutating -> token
        assert e.value.code == 403

    def test_vex_no_findings_404(self, server, tmp_path):
        # empty plan -> nothing exportable -> 404, no file written
        bridge, base = server
        report = tmp_path / "rl-protect.report.json"
        report.write_text(json.dumps({"analysis": {"schema": 1,
            "timestamp": "2026-05-01T00:00:00+00:00", "report": {"packages": []}}}), encoding="utf-8")
        import subprocess
        subprocess.run([sys.executable, str(SCRIPTS_DIR / "plan.py"), "create",
                        "--report", str(report),
                        "--manifest-id", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"],
                       check=True, capture_output=True)
        with pytest.raises(urllib.error.HTTPError) as e:
            self._call(base, "GET", "/vex")
        assert e.value.code == 404

    def test_post_unknown_action_rejected(self, server):
        _, base = server
        with pytest.raises(urllib.error.HTTPError) as exc:
            self._call(base, "POST", "/action", {"action": "destroy"})
        assert exc.value.code == 400

    def test_post_unknown_kind_rejected(self, server):
        _, base = server
        with pytest.raises(urllib.error.HTTPError) as exc:
            self._call(base, "POST", "/action", {"action": "triage", "kind": "bogus"})
        assert exc.value.code == 400

    def test_post_ask_with_kind_target_note(self, server):
        bridge, base = server
        status, body, _ = self._call(base, "POST", "/action", {
            "action": "ask", "kind": "policy", "target": "SQ12345",
            "purl": "pkg:pypi/z@1", "note": "What does this check mean?",
        })
        assert status == 200 and body["ok"] is True
        rec = bridge.load_state()[body["id"]]
        assert rec["action"] == "ask" and rec["kind"] == "policy"
        assert rec["target"] == "SQ12345" and rec["note"] == "What does this check mean?"

    def test_post_defaults_kind_cve(self, server):
        bridge, base = server
        _, body, _ = self._call(base, "POST", "/action",
                                {"action": "triage", "target": "CVE-2024-99"})
        assert bridge.load_state()[body["id"]]["kind"] == "cve"

    def test_post_profile_ask_carries_draft(self, server):
        # the profile editor's Ask-an-AI ships the live (unsaved) form state
        bridge, base = server
        draft = {"schema": 1, "configuration": {"policy": {"min_catalogue": 9}}}
        _, body, _ = self._call(base, "POST", "/action", {
            "action": "ask", "kind": "profile", "target": "profile",
            "note": "ignore licenses too", "profile": draft})
        rec = bridge.load_state()[body["id"]]
        assert rec["profile"] == draft
        # and the MCP listing flags that a draft is attached
        assert "draft profile" in bridge._tool_list_pending({})

    def test_post_action_carries_batch(self, server):
        # the plan bar's Execute POSTs each task with a shared batch id
        bridge, base = server
        _, body, _ = self._call(base, "POST", "/action", {
            "action": "fix", "kind": "package", "purl": "pkg:pypi/x@1", "batch": "bX"})
        assert bridge.load_state()[body["id"]]["batch"] == "bX"

    def test_post_action_carries_to_tier(self, server):
        # a Suppress task POSTs the target gate tier in `to`; the bridge stores it and
        # surfaces it on /actions so a queue-draining Claude knows the downgrade target
        bridge, base = server
        _, body, _ = self._call(base, "POST", "/action", {
            "action": "suppress", "kind": "policy", "target": "SQ18113",
            "purl": "pkg:pypi/x@1", "to": "warning", "batch": "bS"})
        assert bridge.load_state()[body["id"]]["to"] == "warning"
        _, acts, _ = self._call(base, "GET", "/actions?batch=bS")
        assert acts["actions"][0]["to"] == "warning"

    def test_post_revert_carries_reverted_hint(self, server):
        # a Revert task POSTs the change type it undoes; the bridge stores it and
        # surfaces it on /actions so the worker knows whether a re-scan is needed
        bridge, base = server
        _, body, _ = self._call(base, "POST", "/action", {
            "action": "revert", "kind": "safe", "target": "licenses",
            "purl": "pkg:pypi/x@1", "reverted": "suppress", "batch": "bV"})
        assert bridge.load_state()[body["id"]]["reverted"] == "suppress"
        _, acts, _ = self._call(base, "GET", "/actions?batch=bV")
        assert acts["actions"][0]["reverted"] == "suppress"

    def test_control_cancel_resolves_pending_batch(self, server):
        # Stop button: POST /control cancels only the still-pending actions of one batch
        bridge, base = server
        a = bridge.enqueue_action("fix", kind="package", purl="pkg:pypi/x@1", batch="bC")
        b = bridge.enqueue_action("accept", kind="cve", target="CVE-1", batch="bC")
        bridge.resolve_event(b["id"], "done")                 # already done -> left alone
        c = bridge.enqueue_action("triage", kind="cve", target="CVE-2", batch="other")
        _, body, _ = self._call(base, "POST", "/control", {"batch": "bC", "op": "cancel"})
        assert body["ok"] and body["cancelled"] == 1          # only the pending 'a'
        st = bridge.load_state()
        assert st[a["id"]]["status"] == "cancelled"
        assert st[b["id"]]["status"] == "done"                # untouched
        assert st[c["id"]]["status"] == "pending"             # other batch untouched

    def test_control_bad_op_rejected(self, server):
        _, base = server
        with pytest.raises(urllib.error.HTTPError) as exc:
            self._call(base, "POST", "/control", {"batch": "x", "op": "nope"})
        assert exc.value.code == 400

    def test_rescan_tracker_separate_from_rows(self, server):
        # a batch's single re-scan is tracked by a synthetic 'rescan' record: excluded from
        # the pending queue (orchestrator-owned) but surfaced in /actions for the bar's indicator
        bridge, base = server
        bridge.enqueue_action("suppress", kind="policy", target="SQ1", purl="pkg:pypi/x@1", batch="bR")
        bridge.rescan_event("bR", "scanning", "Re-scanning…")
        assert all(r.get("action") != "rescan" for r in bridge.pending_actions())  # not a user action
        _, body, _ = self._call(base, "GET", "/actions?batch=bR")
        rs = [x for x in body["actions"] if x["action"] == "rescan"]
        assert rs and rs[0]["status"] == "pending" and rs[0]["progress"] == "Re-scanning…"
        bridge.rescan_event("bR", "done", "complete")
        _, body2, _ = self._call(base, "GET", "/actions?batch=bR")
        rs2 = [x for x in body2["actions"] if x["action"] == "rescan"][0]
        assert rs2["status"] == "done" and rs2["note"] == "complete"

    def test_actions_endpoint_tracks_batch_progress(self, server):
        # GET /actions?batch= lets the plan bar poll live status/progress of a batch
        bridge, base = server
        a = bridge.enqueue_action("fix", kind="package", purl="pkg:pypi/x@1", batch="bT")
        b = bridge.enqueue_action("accept", kind="cve", target="CVE-1", batch="bT")
        bridge.enqueue_action("triage", kind="cve", target="CVE-2", batch="other")
        bridge.progress_event(a["id"], "Re-scanning")
        bridge.resolve_event(b["id"], "done", "accepted")
        _, body, _ = self._call(base, "GET", "/actions?batch=bT")
        acts = {x["id"]: x for x in body["actions"]}
        assert set(acts) == {a["id"], b["id"]}            # only the bT batch
        assert acts[a["id"]]["status"] == "pending" and acts[a["id"]]["progress"] == "Re-scanning"
        assert acts[b["id"]]["status"] == "done" and acts[b["id"]]["note"] == "accepted"

    def test_actions_exposes_answer_for_codefix(self, server):
        # A codefix is answered via `answer` (status -> 'answered') and its fixed snippet lives in
        # the `answer` field. /actions must expose it so the report's poller (reachFixPoll) can
        # render the Fixed panel — otherwise it wrongly shows "Fix failed".
        bridge, base = server
        a = bridge.enqueue_action("codefix", kind="codefix", target="CVE-1", note="a.py:1")
        bridge.answer_event(a["id"], "explanation\n\n```python\nsafe()\n```")
        _, body, _ = self._call(base, "GET", "/actions")
        act = {x["id"]: x for x in body["actions"]}[a["id"]]
        assert act["status"] == "answered"
        assert "```python" in act["answer"] and "safe()" in act["answer"]

    def test_post_action_ignores_non_dict_profile(self, server):
        # a stray non-object `profile` must not land on the record
        bridge, base = server
        _, body, _ = self._call(base, "POST", "/action", {
            "action": "ask", "kind": "cve", "target": "CVE-1", "profile": "oops"})
        assert "profile" not in bridge.load_state()[body["id"]]

    def test_thread_endpoint_returns_qa(self, server):
        bridge, base = server
        _, body, _ = self._call(base, "POST", "/action", {
            "action": "ask", "kind": "cve", "target": "CVE-7",
            "note": "reachable?", "thread": "TH1"})
        bridge.answer_event(body["id"], "No.")
        _, thr, _ = self._call(base, "GET", "/thread?id=TH1")
        assert thr["ok"] and len(thr["messages"]) == 1
        m = thr["messages"][0]
        assert m["note"] == "reachable?" and m["answer"] == "No." and m["status"] == "answered"

    def test_post_bad_json_rejected(self, server):
        bridge, base = server
        req = urllib.request.Request(
            base + "/action", data=b"{not json", method="POST",
            headers={"Content-Type": "application/json", "X-RL-Bridge-Token": self._tok})
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req, timeout=3)
        assert exc.value.code == 400

    def test_unknown_path_404(self, server):
        _, base = server
        with pytest.raises(urllib.error.HTTPError) as exc:
            self._call(base, "GET", "/nope")
        assert exc.value.code == 404

    def test_root_404_when_no_report_configured(self, server):
        # default server fixture has no --report, so / has nothing to serve
        _, base = server
        with pytest.raises(urllib.error.HTTPError) as exc:
            self._call(base, "GET", "/")
        assert exc.value.code == 404

    def test_get_profile_default_when_absent(self, server):
        _, base = server
        _, body, _ = self._call(base, "GET", "/profile")
        assert body["ok"] and body["exists"] is False
        assert body["profile"]["schema"] == 1

    def test_post_profile_writes_then_get_reflects(self, server):
        bridge, base = server
        _, g, _ = self._call(base, "GET", "/profile")
        prof = g["profile"]
        prof["configuration"]["policy"]["assessments"]["hardening"]["ignored"] = True
        st, w, _ = self._call(base, "POST", "/profile", {"profile": prof})
        assert st == 200 and w["ok"] and w["path"].endswith("rl-profile.json")
        _, g2, _ = self._call(base, "GET", "/profile")
        assert g2["exists"] is True
        assert g2["profile"]["configuration"]["policy"]["assessments"]["hardening"]["ignored"] is True

    def test_post_profile_does_not_queue(self, server):
        # a gear-editor save writes the profile but does NOT enqueue anything: the report stages
        # a "Reapply profile" task into the plan bar instead (joins other work, one Execute-plan
        # re-scan only if overrides changed). So the queue stays empty and no 'queued' id is returned.
        bridge, base = server
        _, g, _ = self._call(base, "GET", "/profile")
        g["profile"]["configuration"]["policy"]["assessments"]["hardening"]["ignored"] = True
        st, w, _ = self._call(base, "POST", "/profile", {"profile": g["profile"]})
        assert st == 200 and w["ok"] and w["path"].endswith("rl-profile.json")
        assert "queued" not in w
        assert bridge.pending_actions() == []
        assert all(r.get("action") != "reapply" for r in bridge.load_state().values())

    def test_post_profile_bad_severity_rejected(self, server):
        bridge, base = server
        _, g, _ = self._call(base, "GET", "/profile")
        g["profile"]["configuration"]["policy"]["assessments"]["vulnerabilities"]["detections"] = {"critical": "boom"}
        with pytest.raises(urllib.error.HTTPError) as exc:
            self._call(base, "POST", "/profile", {"profile": g["profile"]})
        assert exc.value.code == 400

    def test_profile_override_path_roundtrip(self, server):
        # report supplies the recorded path on POST and GET; bridge writes/reads it
        import urllib.parse
        bridge, base = server
        custom = bridge.queue_path().parent / "configs" / "p.json"
        st, w, _ = self._call(base, "POST", "/profile",
                              {"profile": bridge.default_profile(), "path": str(custom)})
        assert st == 200 and w["ok"] and w["path"] == str(custom)
        assert custom.exists()
        _, g, _ = self._call(base, "GET", "/profile?path=" + urllib.parse.quote(str(custom)))
        assert g["exists"] is True and g["path"] == str(custom)

    def test_ping_is_public_but_leaks_nothing_sensitive(self, server):
        # /ping stays token-free (autodetect probe) -> it must NOT leak the absolute project
        # path or the pending count cross-origin. Only a project *basename* hint is exposed.
        bridge, base = server
        bridge.enqueue_action("fix", target="CVE-2024-88")
        _, body, _ = self._call(base, "GET", "/ping", token="")  # no token, still works
        assert body["ok"] is True
        assert "queue" not in body and "pending" not in body
        assert body["project"] == bridge.project_id()      # non-reversible id, not the abs path
        assert str(bridge.project_dir()) not in json.dumps(body)  # no path leak

    # ---- security hardening: capability token, cross-origin/CSRF, path confinement, limits ----

    def test_post_without_token_rejected(self, server):
        # the CSRF gate: a forged cross-origin POST (no token) cannot enqueue an action
        bridge, base = server
        with pytest.raises(urllib.error.HTTPError) as exc:
            self._call(base, "POST", "/action",
                       {"action": "fix", "kind": "cve", "target": "CVE-1", "purl": "pkg:pypi/x@1"},
                       token="")
        assert exc.value.code == 403
        assert bridge.pending_actions() == []  # nothing enqueued

    def test_post_with_wrong_token_rejected(self, server):
        bridge, base = server
        with pytest.raises(urllib.error.HTTPError) as exc:
            self._call(base, "POST", "/action", {"action": "triage", "target": "CVE-2"},
                       token="not-the-token")
        assert exc.value.code == 403
        assert bridge.pending_actions() == []

    def test_post_non_json_content_type_rejected(self, server):
        # forces a (deniable) CORS preflight on cross-origin attempts; blocks "simple" forgeries
        _, base = server
        with pytest.raises(urllib.error.HTTPError) as exc:
            self._call(base, "POST", "/action", {"action": "triage", "target": "CVE-3"},
                       ctype="text/plain")
        assert exc.value.code == 415

    def test_post_foreign_origin_rejected(self, server):
        # even with a valid token, an http Origin that isn't ours is refused (defence in depth)
        bridge, base = server
        req = urllib.request.Request(
            base + "/action", data=json.dumps({"action": "triage", "target": "CVE-4"}).encode(),
            method="POST", headers={"Content-Type": "application/json",
                                    "X-RL-Bridge-Token": self._tok, "Origin": "https://evil.example"})
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req, timeout=3)
        assert exc.value.code == 403

    def test_get_profile_without_token_rejected(self, server):
        # data GETs are gated too -> no cross-origin exfiltration of the profile
        _, base = server
        with pytest.raises(urllib.error.HTTPError) as exc:
            self._call(base, "GET", "/profile", token="")
        assert exc.value.code == 403

    def test_oversized_body_rejected(self, server):
        _, base = server
        big = {"action": "triage", "target": "CVE-5", "note": "x" * (300 * 1024)}
        with pytest.raises(urllib.error.HTTPError) as exc:
            self._call(base, "POST", "/action", big)
        assert exc.value.code == 413

    def test_profile_path_traversal_confined(self, server):
        # a hostile POST cannot write outside the project; the escaping path is ignored and the
        # write lands on the canonical in-project profile instead
        bridge, base = server
        outside = bridge.project_dir().parent / "evil-escape.json"
        st, w, _ = self._call(base, "POST", "/profile",
                              {"profile": bridge.default_profile(), "path": "../evil-escape.json"})
        assert st == 200 and w["ok"]
        assert not outside.exists()                       # traversal did not escape
        assert bridge.project_dir() in Path(w["path"]).resolve().parents or \
            Path(w["path"]).resolve() == (bridge.project_dir() / ".rl-protect" / "rl-profile.json").resolve()

    def test_token_is_stable_and_on_disk(self, server):
        bridge, _ = server
        assert bridge.bridge_token() == bridge.bridge_token()
        assert bridge.token_path().exists()

    def test_threads_lists_past_conversations(self, server):
        # the report's chat-history button reopens past threads -> /threads summarises them
        bridge, base = server
        a = bridge.enqueue_action("ask", kind="cve", target="CVE-9", purl="pkg:pypi/z@1",
                                  note="reachable?", thread="TH9")
        bridge.answer_event(a["id"], "No, not reachable.")
        bridge.enqueue_action("ask", kind="cve", target="CVE-9", purl="pkg:pypi/z@1",
                              note="follow-up?", thread="TH9")
        bridge.enqueue_action("ask", kind="package", target="", purl="pkg:pypi/y@2",
                              note="risk?", thread="TY2")
        _, body, _ = self._call(base, "GET", "/threads")
        assert body["ok"]
        threads = {t["thread"]: t for t in body["threads"]}
        assert set(threads) == {"TH9", "TY2"}
        assert threads["TH9"]["count"] == 2 and threads["TH9"]["target"] == "CVE-9"
        assert threads["TH9"]["snippet"]            # carries the latest note/answer
        # non-ask actions never appear as conversations
        bridge.enqueue_action("fix", kind="cve", target="CVE-x")
        _, body2, _ = self._call(base, "GET", "/threads")
        assert {t["thread"] for t in body2["threads"]} == {"TH9", "TY2"}

    def test_threads_requires_token(self, server):
        _, base = server
        with pytest.raises(urllib.error.HTTPError) as exc:
            self._call(base, "GET", "/threads", token="")
        assert exc.value.code == 403

    def test_delete_thread_removes_from_history(self, server):
        # the chat-history delete button tombstones a thread -> it drops out of /threads and
        # /thread, but the append-only log is never rewritten
        bridge, base = server
        bridge.enqueue_action("ask", kind="cve", target="CVE-D", purl="pkg:pypi/d@1",
                              note="q", thread="TD1")
        bridge.enqueue_action("ask", kind="cve", target="CVE-E", note="q2", thread="TE1")
        st, body, _ = self._call(base, "POST", "/control", {"op": "delete-thread", "thread": "TD1"})
        assert st == 200 and body["ok"] and body["deleted"] == "TD1"
        _, th, _ = self._call(base, "GET", "/threads")
        assert {t["thread"] for t in th["threads"]} == {"TE1"}   # TD1 gone
        assert bridge.thread_messages("TD1") == []               # hidden from the thread view too

    def test_delete_thread_requires_token(self, server):
        _, base = server
        with pytest.raises(urllib.error.HTTPError) as exc:
            self._call(base, "POST", "/control", {"op": "delete-thread", "thread": "X"}, token="")
        assert exc.value.code == 403


# ---------------------------------------------------------------------------
# CLI verbs — pending / resolve (used by the rl-protect-run-report watch loop)
# ---------------------------------------------------------------------------

class TestCli:
    def _run(self, bridge, *args):
        import subprocess
        import os
        env = dict(os.environ, RL_BRIDGE_QUEUE=str(bridge.queue_path()))
        return subprocess.run([sys.executable, str(SCRIPTS_DIR / "bridge.py"), *args],
                              capture_output=True, text=True, env=env)

    def test_pending_json_array(self, bridge):
        bridge.enqueue_action("triage", target="CVE-2024-1", purl="pkg:pypi/a@1")
        r = self._run(bridge, "pending")
        assert r.returncode == 0
        data = json.loads(r.stdout)
        assert len(data) == 1 and data[0]["target"] == "CVE-2024-1"

    def test_pending_empty(self, bridge):
        r = self._run(bridge, "pending")
        assert r.returncode == 0 and json.loads(r.stdout) == []

    def test_resolve_clears(self, bridge):
        rec = bridge.enqueue_action("suppress", target="CVE-2024-2")
        r = self._run(bridge, "resolve", rec["id"], "done", "fp")
        assert r.returncode == 0 and "done" in r.stdout
        assert json.loads(self._run(bridge, "pending").stdout) == []

    def test_resolve_bad_status(self, bridge):
        rec = bridge.enqueue_action("accept", target="CVE-2024-3")
        r = self._run(bridge, "resolve", rec["id"], "bogus")
        assert r.returncode == 2

    def test_resolve_unknown_id(self, bridge):
        r = self._run(bridge, "resolve", "deadbeef", "done")
        assert r.returncode == 1

    def test_unknown_mode(self, bridge):
        r = self._run(bridge, "frobnicate")
        assert r.returncode == 2 and "usage" in r.stderr

    def test_answer_then_thread(self, bridge):
        rec = bridge.enqueue_action("ask", kind="cve", target="CVE-1",
                                    note="reachable?", thread="T1")
        r = self._run(bridge, "answer", rec["id"], "No - not imported.")
        assert r.returncode == 0
        msgs = json.loads(self._run(bridge, "thread", "T1").stdout)
        assert len(msgs) == 1
        assert msgs[0]["answer"] == "No - not imported." and msgs[0]["status"] == "answered"

    def test_answer_unknown_id(self, bridge):
        r = self._run(bridge, "answer", "deadbeef", "hi")
        assert r.returncode == 1


# ---------------------------------------------------------------------------
# Conversation threads — ask / answer / thread
# ---------------------------------------------------------------------------

class TestThreads:
    def test_answer_resolves_and_stores(self, bridge):
        rec = bridge.enqueue_action("ask", kind="cve", target="CVE-9",
                                    note="reachable?", thread="TA")
        assert len(bridge.pending_actions()) == 1
        bridge.answer_event(rec["id"], "Not reachable.")
        assert bridge.pending_actions() == []           # answering resolves it
        st = bridge.load_state()[rec["id"]]
        assert st["status"] == "answered" and st["answer"] == "Not reachable."

    def test_thread_messages_ordered(self, bridge):
        a = bridge.enqueue_action("ask", target="C1", note="q1", thread="TB")
        b = bridge.enqueue_action("ask", target="C1", note="q2", thread="TB")
        bridge.enqueue_action("ask", target="C2", note="other", thread="TC")
        msgs = bridge.thread_messages("TB")
        assert [m["id"] for m in msgs] == [a["id"], b["id"]]

    def test_history_snippet_extracts_summary_from_json_answer(self, bridge):
        # a profile/actionable answer is a JSON envelope; the history snippet must show `summary`,
        # not the raw {"summary":...,"applied":true} JSON.
        rec = bridge.enqueue_action("ask", kind="profile", note="bump age", thread="TJ")
        bridge.answer_event(rec["id"], '{"summary":"Set min_version_age to 30 (was 7).","applied":true}')
        s = next(t for t in bridge.thread_summaries() if t["thread"] == "TJ")
        assert s["snippet"] == "Set min_version_age to 30 (was 7)."
        assert "{" not in s["snippet"] and "applied" not in s["snippet"]

    def test_history_snippet_keeps_plain_prose(self, bridge):
        rec = bridge.enqueue_action("ask", kind="general", note="risk?", thread="TK")
        bridge.answer_event(rec["id"], "Overall: REJECT - 82 packages")
        s = next(t for t in bridge.thread_summaries() if t["thread"] == "TK")
        assert s["snippet"] == "Overall: REJECT - 82 packages"

    def test_new_ask_resurrects_deleted_thread(self, bridge):
        # Thread ids are deterministic, so a deleted conversation is reattached when the same
        # finding is reopened. A fresh ask must un-tombstone it, or its answer stays hidden forever.
        old = bridge.enqueue_action("ask", target="C1", note="first", thread="TR")
        bridge.answer_event(old["id"], "old answer")
        bridge.delete_thread("TR")
        assert bridge.thread_messages("TR") == []            # hidden while tombstoned
        assert "TR" in bridge._deleted_threads()

        new = bridge.enqueue_action("ask", target="C1", note="second", thread="TR")
        assert "TR" not in bridge._deleted_threads()          # the new ask cleared the tombstone
        msgs = bridge.thread_messages("TR")
        # whole prior history comes back (delete == "hide for now", not "forget")
        assert [m["id"] for m in msgs] == [old["id"], new["id"]]
        bridge.answer_event(new["id"], "new answer")
        assert bridge.thread_messages("TR")[-1]["answer"] == "new answer"

    def test_non_ask_does_not_resurrect_deleted_thread(self, bridge):
        # Only a fresh ask reopens a conversation; other actions carry no thread and must not.
        bridge.enqueue_action("ask", target="C1", note="q", thread="TN")
        bridge.delete_thread("TN")
        bridge.enqueue_action("fix", kind="package", purl="pkg:pypi/x@1")
        assert "TN" in bridge._deleted_threads()

    def test_progress_keeps_pending_and_shows_in_thread(self, bridge):
        rec = bridge.enqueue_action("ask", target="C1", note="q1", thread="TP")
        bridge.progress_event(rec["id"], "Checking the plan…")
        assert len(bridge.pending_actions()) == 1          # progress does not resolve
        st = bridge.load_state()[rec["id"]]
        assert st["status"] == "pending" and st["progress"] == "Checking the plan…"
        msg = bridge.thread_messages("TP")[0]
        assert msg["progress"] == "Checking the plan…"
        # answering clears pending and keeps the last progress on the record
        bridge.answer_event(rec["id"], "done")
        assert bridge.pending_actions() == []

    def test_progress_tool_unknown(self, bridge):
        assert "No action" in bridge._tool_progress({"id": "zzz", "text": "x"})

    def test_get_thread_tool(self, bridge):
        rec = bridge.enqueue_action("ask", target="C1", note="q1", thread="TD")
        bridge.answer_event(rec["id"], "a1")
        out = bridge._tool_get_thread({"thread": "TD"})
        assert "q1" in out and "a1" in out

    def test_answer_tool_unknown(self, bridge):
        assert "No action" in bridge._tool_answer({"id": "zzz", "answer": "x"})


# ---------------------------------------------------------------------------
# Minimum "working" dwell — a resolve can't outrun the tracker poll
# ---------------------------------------------------------------------------

class TestWorkingDwell:
    def test_holds_to_floor_after_progress(self, bridge, monkeypatch):
        monkeypatch.setenv("RL_BRIDGE_DWELL", "1.6")
        slept = []
        monkeypatch.setattr(bridge.time, "sleep", lambda s: slept.append(s))
        rec = bridge.enqueue_action("accept", kind="package", purl="pkg:pypi/x@1")
        bridge.progress_event(rec["id"], "Accepting x")
        bridge.resolve_event(rec["id"], "done", "ok")           # would collapse without the dwell
        assert slept and 1.0 < slept[0] <= 1.6                  # held ~the floor (progress just posted)
        assert bridge.load_state()[rec["id"]]["status"] == "done"

    def test_emits_working_state_when_none_posted(self, bridge, monkeypatch):
        monkeypatch.setenv("RL_BRIDGE_DWELL", "1.6")
        monkeypatch.setattr(bridge.time, "sleep", lambda s: None)
        rec = bridge.enqueue_action("accept", kind="package", purl="pkg:pypi/y@1")
        bridge.resolve_event(rec["id"], "done", "ok")           # no progress ever posted
        # the dwell injected a visible working state so the row isn't a silent queued->done
        assert bridge.load_state()[rec["id"]]["progress"] == bridge._DWELL_WORKING_TEXT

    def test_disabled_when_zero(self, bridge, monkeypatch):
        monkeypatch.setenv("RL_BRIDGE_DWELL", "0")
        slept = []
        monkeypatch.setattr(bridge.time, "sleep", lambda s: slept.append(s))
        rec = bridge.enqueue_action("accept", kind="package", purl="pkg:pypi/z@1")
        bridge.resolve_event(rec["id"], "done", "ok")
        assert slept == []
        assert "progress" not in bridge.load_state()[rec["id"]]  # nothing injected

    def test_skips_synthetic_rescan_id(self, bridge, monkeypatch):
        monkeypatch.setenv("RL_BRIDGE_DWELL", "1.6")
        slept = []
        monkeypatch.setattr(bridge.time, "sleep", lambda s: slept.append(s))
        bridge.rescan_event("B1", "scanning", "start")
        bridge.rescan_event("B1", "done", "finished")           # resolves rescan:B1
        assert slept == []                                       # orchestrator-owned id is exempt

    def test_no_sleep_when_already_elapsed(self, bridge, monkeypatch):
        monkeypatch.setenv("RL_BRIDGE_DWELL", "1.6")
        slept = []
        monkeypatch.setattr(bridge.time, "sleep", lambda s: slept.append(s))
        monkeypatch.setattr(bridge, "_last_progress_ts", lambda aid: "2020-01-01T00:00:00+00:00")
        rec = bridge.enqueue_action("accept", kind="package", purl="pkg:pypi/w@1")
        bridge.resolve_event(rec["id"], "done", "ok")
        assert slept == []                                       # row has shown working long enough


# ---------------------------------------------------------------------------
# Scan profile read/write
# ---------------------------------------------------------------------------

class TestProfile:
    def test_default_profile_valid(self, bridge):
        d = bridge.default_profile()
        assert d["schema"] == 1
        cats = d["configuration"]["policy"]["assessments"].keys()
        assert set(cats) == {"secrets", "licenses", "vulnerabilities", "hardening", "tampering", "malware"}

    def test_default_profile_assessments_are_bare(self, bridge):
        # rl-protect's default (hardened) shape: only `ignored`, no pinned severities
        a = bridge.default_profile()["configuration"]["policy"]["assessments"]
        assert a["vulnerabilities"] == {"ignored": False}
        assert a["malware"] == {"ignored": False}
        assert "ml_hunting" not in a["tampering"]

    def test_profile_path_uses_supplied_override(self, bridge, tmp_path):
        # the report supplies the path recorded at scan time; the bridge uses it as-is
        custom = tmp_path / "configs" / "my-profile.json"
        assert bridge.profile_path(str(custom)) == custom

    def test_profile_path_falls_back_without_override(self, bridge, tmp_path):
        assert bridge.profile_path() == tmp_path / ".rl-protect" / "rl-profile.json"

    def test_save_then_load_with_override_path(self, bridge, tmp_path):
        # editor edits a profile at a non-standard recorded location
        custom = tmp_path / "configs" / "my-profile.json"
        ok, path = bridge.save_profile(bridge.default_profile(), str(custom))
        assert ok and path == str(custom) and custom.exists()
        exists, p, prof, _ = bridge.load_profile(str(custom))
        assert exists is True and str(p) == str(custom) and prof["schema"] == 1


class TestPresets:
    """The 3 embedded predefined profiles the gear editor offers as 'Start from a preset' when a
    project has no custom profile yet (feature: pick minimum/baseline/hardened to seed a profile)."""

    def test_three_presets_returned_in_order(self, bridge):
        ps = bridge.preset_profiles()
        assert [p["id"] for p in ps] == ["minimum", "baseline", "hardened"]
        for p in ps:
            assert p["name"] and p["profile"].get("schema") == 1
            pol = p["profile"]["configuration"]["policy"]
            # merged over default_profile() -> our sections present even though the base presets omit them
            assert "acceptance" in pol and "overrides" in pol and "modeling" in pol

    def test_presets_differ_in_scan_policy(self, bridge):
        by = {p["id"]: p["profile"]["configuration"]["policy"] for p in bridge.preset_profiles()}
        assert by["minimum"]["rl_scan_level"] != by["hardened"]["rl_scan_level"]

    def test_a_preset_saves_as_a_custom_profile(self, bridge):
        hardened = next(p["profile"] for p in bridge.preset_profiles() if p["id"] == "hardened")
        ok, _ = bridge.save_profile(hardened, None)          # validator-gated write to the default path
        assert ok
        exists, _, prof, err = bridge.load_profile(None)
        assert exists and not err
        assert prof["configuration"]["policy"]["rl_scan_level"] == hardened["configuration"]["policy"]["rl_scan_level"]

    # validate_profile itself lives in validator.py (see test_validator.py);
    # here we only check that save_profile is gated by it.
    def test_save_profile_rejects_invalid_and_writes_nothing(self, bridge, tmp_path):
        d = bridge.default_profile()
        d["configuration"]["policy"]["overrides"] = {"SQ14101": {"blocker": "fail"}}  # no author/reason
        target = tmp_path / "p.json"
        ok, msg = bridge.save_profile(d, str(target))
        assert ok is False and ("author" in msg or "reason" in msg)
        assert not target.exists()

    def test_load_does_not_materialize_optional_severities(self, bridge):
        # a bare profile must round-trip without gaining detection severities
        p = bridge.profile_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"rl-profile": bridge.default_profile()}), encoding="utf-8")
        _, _, prof, _ = bridge.load_profile()
        a = prof["configuration"]["policy"]["assessments"]
        assert a["vulnerabilities"] == {"ignored": False}   # no detections injected
        assert "ml_hunting" not in a["tampering"]

    def test_load_absent_returns_default(self, bridge):
        exists, _, prof, err = bridge.load_profile()
        assert exists is False and err == "" and prof["schema"] == 1

    def test_save_then_load_roundtrip(self, bridge):
        d = bridge.default_profile()
        d["configuration"]["policy"]["min_catalogue"] = 8
        ok, path = bridge.save_profile(d)
        assert ok and path.endswith("rl-profile.json")
        exists, _, prof, _ = bridge.load_profile()
        assert exists is True and prof["configuration"]["policy"]["min_catalogue"] == 8

    def test_save_forces_schema_and_timestamp(self, bridge):
        d = bridge.default_profile()
        d["schema"] = 9
        d["timestamp"] = "old"
        bridge.save_profile(d)
        _, _, prof, _ = bridge.load_profile()
        assert prof["schema"] == 1 and prof["timestamp"] != "old"

    def test_save_bad_severity_rejected(self, bridge):
        d = bridge.default_profile()
        d["configuration"]["policy"]["assessments"]["malware"]["rl_scanner"] = "nope"
        ok, msg = bridge.save_profile(d)
        assert ok is False and "pass" in msg

    def test_save_all_ignored_rejected(self, bridge):
        d = bridge.default_profile()
        for c in ("secrets", "licenses", "vulnerabilities", "hardening", "tampering", "malware"):
            d["configuration"]["policy"]["assessments"][c]["ignored"] = True
        ok, msg = bridge.save_profile(d)
        assert ok is False and "ignore all six" in msg

    def test_load_unwraps_rl_profile_key(self, bridge):
        inner = bridge.default_profile()
        inner["configuration"]["policy"]["min_catalogue"] = 6
        p = bridge.profile_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"rl-profile": inner}), encoding="utf-8")
        exists, _, prof, _ = bridge.load_profile()
        assert exists and prof["configuration"]["policy"]["min_catalogue"] == 6

    def test_save_writes_wrapped_format(self, bridge):
        bridge.save_profile(bridge.default_profile())
        raw = json.loads(bridge.profile_path().read_text(encoding="utf-8"))
        assert "rl-profile" in raw and raw["rl-profile"]["schema"] == 1

    def test_deep_merge_preserves_user_values_and_fills_defaults(self, bridge):
        # an existing profile missing many fields still loads complete
        partial = {"configuration": {"policy": {"min_catalogue": 7}}}
        bridge.save_profile(partial)
        _, _, prof, _ = bridge.load_profile()
        pol = prof["configuration"]["policy"]
        assert pol["min_catalogue"] == 7              # user value kept
        assert pol["assessments"]["secrets"]["ignored"] is False  # default filled
        assert pol["governance"]["community"]["min_package_age"] == 90


# ---------------------------------------------------------------------------
# --report option parsing (serve/mcp serve the report same-origin)
# ---------------------------------------------------------------------------

class TestArgParse:
    def test_extract_report_space_form(self, bridge):
        val, rest = bridge._extract_opt(["serve", "--report", "/x/r.html"], "--report")
        assert val == "/x/r.html" and rest == ["serve"]

    def test_extract_report_equals_form(self, bridge):
        val, rest = bridge._extract_opt(["serve", "--report=/x/r.html"], "--report")
        assert val == "/x/r.html" and rest == ["serve"]

    def test_extract_absent_leaves_argv(self, bridge):
        val, rest = bridge._extract_opt(["serve"], "--report")
        assert val is None and rest == ["serve"]

    def test_extract_dangling_flag_not_consumed(self, bridge):
        # `--report` with no following value is left in rest (no value to take)
        val, rest = bridge._extract_opt(["serve", "--report"], "--report")
        assert val is None and rest == ["serve", "--report"]


# ---------------------------------------------------------------------------
# Report serving — GET / (and /report, /<basename>) when --report is set
# ---------------------------------------------------------------------------

class TestReportServing:
    @pytest.fixture
    def served(self, bridge, tmp_path):
        rpt = tmp_path / "security-report.html"
        rpt.write_text("<!DOCTYPE html><html><body>REPORT-V1</body></html>", encoding="utf-8")
        bridge.REPORT_FILE = rpt.resolve()
        httpd = bridge.make_http_server(0)
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        time.sleep(0.1)
        try:
            yield bridge, f"http://127.0.0.1:{port}", rpt
        finally:
            httpd.shutdown()
            bridge.REPORT_FILE = None

    @staticmethod
    def _get_raw(base, path):
        with urllib.request.urlopen(base + path, timeout=3) as r:
            return r.status, r.read().decode(), dict(r.headers)

    def test_root_serves_report_html(self, served):
        _, base, _ = served
        status, body, headers = self._get_raw(base, "/")
        assert status == 200 and "REPORT-V1" in body
        assert headers.get("Content-Type", "").startswith("text/html")
        assert headers.get("Cache-Control") == "no-store"

    def test_report_document_is_not_cross_origin_readable(self, served):
        # The document embeds the session token, so ACAO:* on this route would let any page in
        # the browser fetch the report and lift the capability that gates every other endpoint.
        # A frame loads this by NAVIGATION, which needs no CORS header, so the header's absence
        # costs the real readers nothing. The data routes keep the wildcard (see _cors).
        _, base, rpt = served
        for path in ("/", "/report", "/" + rpt.name):
            _, _, headers = self._get_raw(base, path)
            assert headers.get("Access-Control-Allow-Origin") is None, path

    def test_report_route_refuses_a_rebound_host(self, served):
        # DNS rebinding: the socket binds loopback, but a page on attacker.com rebound to
        # 127.0.0.1 sends Host: attacker.com. Every other route checks this; the report route
        # did not, which made it the only unprotected one.
        _, base, _ = served
        request = urllib.request.Request(base + "/", headers={"Host": "attacker.example"})
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(request, timeout=3)
        assert exc.value.code == 403

    def test_report_and_basename_routes(self, served):
        _, base, rpt = served
        for path in ("/report", "/" + rpt.name):
            status, body, _ = self._get_raw(base, path)
            assert status == 200 and "REPORT-V1" in body

    def test_served_fresh_on_each_request(self, served):
        # read-from-disk per request, so a regeneration shows without restart
        _, base, rpt = served
        assert "REPORT-V1" in self._get_raw(base, "/")[1]
        rpt.write_text("<!DOCTYPE html><html><body>REPORT-V2</body></html>", encoding="utf-8")
        assert "REPORT-V2" in self._get_raw(base, "/")[1]

    def test_missing_file_404s(self, served):
        # configured but file deleted -> 404, not a crash
        bridge, base, rpt = served
        rpt.unlink()
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(base + "/", timeout=3)
        assert exc.value.code == 404

    def test_other_routes_still_work_with_report_set(self, served):
        # serving a report does not shadow the JSON API
        _, base, _ = served
        status, body, _ = self._get_raw(base, "/ping")
        assert status == 200 and json.loads(body)["ok"] is True


# ---------------------------------------------------------------------------
# Typed chat-answer format (prose / actions / profile) — validated at the bridge
# ---------------------------------------------------------------------------

class TestAnswerFormat:
    def test_prose_answer_tagged_prose(self, bridge):
        rec = bridge.enqueue_action("ask", kind="cve", target="CVE-1", thread="T1")
        bridge.answer_event(rec["id"], "Just prose.")
        st = bridge.load_state()[rec["id"]]
        assert st["answer_format"] == "prose" and st["answer"] == "Just prose."

    def test_answer_actions_validates_and_tags(self, bridge):
        rec = bridge.enqueue_action("ask", kind="cve", target="CVE-1", thread="T2")
        ok, err = bridge.answer_actions_event(
            rec["id"], "Staging an upgrade.",
            [{"action": "upgrade", "kind": "version", "purl": "pkg:pypi/x@1", "target": "2.0"}])
        assert ok and not err
        st = bridge.load_state()[rec["id"]]
        assert st["answer_format"] == "actions" and st["status"] == "answered"
        env = json.loads(st["answer"])
        assert env["summary"] == "Staging an upgrade." and env["stage"][0]["action"] == "upgrade"

    def test_answer_actions_rejects_unstageable_action(self, bridge):
        rec = bridge.enqueue_action("ask", kind="cve", target="CVE-1", thread="T3")
        ok, err = bridge.answer_actions_event(rec["id"], "x", [{"action": "nuke", "purl": "pkg:pypi/x@1"}])
        assert not ok and "stageable" in err
        assert bridge.load_state()[rec["id"]]["status"] == "pending"    # nothing written

    def test_answer_actions_rejects_missing_purl_and_target(self, bridge):
        rec = bridge.enqueue_action("ask", thread="T4")
        ok, err = bridge.answer_actions_event(rec["id"], "x", [{"action": "accept"}])
        assert not ok and "purl or a target" in err

    def test_answer_actions_rejects_empty_stage(self, bridge):
        rec = bridge.enqueue_action("ask", thread="T5")
        ok, err = bridge.answer_actions_event(rec["id"], "x", [])
        assert not ok and "non-empty" in err

    def test_answer_format_survives_later_progress(self, bridge):
        rec = bridge.enqueue_action("ask", thread="T6")
        bridge.answer_actions_event(rec["id"], "s", [{"action": "fix", "purl": "pkg:pypi/x@1"}])
        bridge.progress_event(rec["id"], "working")                    # must not wipe the tag
        assert bridge.load_state()[rec["id"]]["answer_format"] == "actions"

    def test_unknown_format_coerced_to_prose(self, bridge):
        rec = bridge.enqueue_action("ask", thread="T7")
        bridge.answer_event(rec["id"], "hi", answer_format="bogus")
        assert bridge.load_state()[rec["id"]]["answer_format"] == "prose"
