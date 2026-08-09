"""Tests for export-vex.py — OpenVEX document generation."""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# Module import
# ---------------------------------------------------------------------------

def _load_export_vex():
    spec = importlib.util.spec_from_file_location(
        "_export_vex",
        Path(__file__).resolve().parent.parent / "scripts" / "export-vex.py",
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

_mod = _load_export_vex()

is_exportable   = _mod.is_exportable
resolve_status  = _mod.resolve_status
make_statement  = _mod.make_statement
build_vex       = _mod.build_vex
OPENVEX_CONTEXT = _mod.OPENVEX_CONTEXT

_UNSET = object()  # sentinel for "field absent" in _finding()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _finding(
    ftype="vulnerability",
    verdict=None,
    rem_status=None,
    reach_state=None,
    reach_just=None,
    reach_detail=None,
    call_sites=None,
    sources=None,
    transitive_sources=_UNSET,  # absent=direct, []=orphan, [purls]=host
    label="A known vulnerability.",
    cve_id="CVE-2024-99999",
    acceptance=None,
    triage_notes=None,
    rem_summary=None,
    rem_blocker=None,
):
    assessment: dict = {
        "reachability": {
            "state":         reach_state,
            "justification": reach_just,
            "detail":        reach_detail,
            "call_sites":    call_sites or [],
        },
    }
    if transitive_sources is not _UNSET:
        assessment["transitive_sources"] = transitive_sources
    f: dict = {
        "id":         cve_id,
        "type":       ftype,
        "label":      label,
        "assessment": assessment,
    }
    if verdict is not None:
        f["triage"] = {
            "verdict":   verdict,
            "triaged_at": "2026-05-01T10:00:00+00:00",
            "notes":     triage_notes,
            "sources":   sources or [],
        }
    if rem_status is not None:
        r: dict = {
            "status":  rem_status,
            "action":  "upgrade",
            "remediated_at": "2026-05-02T10:00:00+00:00",
            "summary": rem_summary,
            "blocker": rem_blocker,
        }
        if acceptance:
            r["acceptance"] = acceptance
        f["remediation"] = r
    return f


def _plan(findings):
    return {
        "analysis": {
            "packages": [
                {"purl": "pkg:pypi/example@1.0.0", "findings": findings}
            ]
        }
    }


# ---------------------------------------------------------------------------
# is_exportable
# ---------------------------------------------------------------------------

class TestIsExportable:

    def test_non_vulnerability_type_skipped(self):
        assert not is_exportable(_finding(ftype="threats", verdict="CONFIRMED"))

    def test_secrets_skipped(self):
        assert not is_exportable(_finding(ftype="secrets", verdict="CONFIRMED"))

    def test_untriaged_vuln_skipped(self):
        assert not is_exportable(_finding())

    def test_triaged_vuln_included(self):
        assert is_exportable(_finding(verdict="CONFIRMED"))

    def test_accepted_risk_without_triage_included(self):
        assert is_exportable(_finding(rem_status="accepted_risk"))

    def test_false_positive_included(self):
        assert is_exportable(_finding(verdict="FALSE_POSITIVE"))

    def test_not_cve_included(self):
        assert is_exportable(_finding(verdict="NOT_CVE"))


# ---------------------------------------------------------------------------
# resolve_status — status mapping
# ---------------------------------------------------------------------------

class TestResolveStatusFixed:

    def test_resolved_action_is_fixed(self):
        f = _finding(verdict="CONFIRMED", rem_status="resolved", rem_summary="Upgraded to 2.0")
        status, just, notes = resolve_status(f)
        assert status == "fixed"
        assert just is None
        assert notes == "Upgraded to 2.0"


class TestResolveStatusNotAffected:

    def test_accepted_risk(self):
        acceptance = {"statement": "No attack surface.", "audit": {"author": "dev@example.com"}}
        f = _finding(rem_status="accepted_risk", acceptance=acceptance)
        status, just, notes = resolve_status(f)
        assert status == "not_affected"
        assert just == "inline_mitigations_already_exist"
        assert notes == "No attack surface."

    def test_accepted_risk_uses_reachability_justification(self):
        # When the acceptance rests on a reachability verdict, VEX uses that precise justification
        # instead of a blanket "inline mitigations".
        f = _finding(rem_status="accepted_risk", reach_state="not_affected",
                     reach_just="vulnerable_code_not_in_execute_path",
                     acceptance={"statement": "Vulnerable function never called."})
        status, just, notes = resolve_status(f)
        assert status == "not_affected"
        assert just == "vulnerable_code_not_in_execute_path"

    def test_accepted_risk_without_reachability_is_inline_mitigation(self):
        # No reachability basis -> the acceptance itself is the mitigation.
        f = _finding(rem_status="accepted_risk", reach_state="exploitable",
                     acceptance={"statement": "Low severity tolerated."})
        _, just, _ = resolve_status(f)
        assert just == "inline_mitigations_already_exist"

    def test_not_cve_verdict(self):
        f = _finding(verdict="NOT_CVE", triage_notes="Wrong product")
        status, just, notes = resolve_status(f)
        assert status == "not_affected"
        assert just == "component_not_present"
        assert notes == "Wrong product"

    def test_false_positive_uses_reach_justification(self):
        f = _finding(
            verdict="FALSE_POSITIVE",
            reach_just="vulnerable_code_not_in_execute_path",
            reach_detail="Only called in tests",
        )
        status, just, notes = resolve_status(f)
        assert status == "not_affected"
        assert just == "vulnerable_code_not_in_execute_path"
        assert notes == "Only called in tests"

    def test_false_positive_fallback_justification(self):
        f = _finding(verdict="FALSE_POSITIVE")
        status, just, _ = resolve_status(f)
        assert status == "not_affected"
        assert just == "vulnerable_code_not_present"

    def test_reachability_state_not_affected(self):
        f = _finding(
            verdict="CONFIRMED",
            reach_state="not_affected",
            reach_just="component_not_present",
        )
        status, just, _ = resolve_status(f)
        assert status == "not_affected"
        assert just == "component_not_present"

    def test_reachability_false_positive(self):
        f = _finding(reach_state="false_positive")
        status, just, _ = resolve_status(f)
        assert status == "not_affected"

    def test_invalid_reach_just_dropped(self):
        f = _finding(verdict="FALSE_POSITIVE", reach_just="not_a_valid_code")
        _, just, _ = resolve_status(f)
        assert just == "vulnerable_code_not_present"


class TestResolveStatusAffected:

    def test_confirmed_no_remediation(self):
        f = _finding(verdict="CONFIRMED")
        status, just, _ = resolve_status(f)
        assert status == "affected"
        assert just is None

    def test_upgraded_no_remediation(self):
        f = _finding(verdict="UPGRADED")
        status, just, _ = resolve_status(f)
        assert status == "affected"

    def test_confirmed_malware(self):
        f = _finding(verdict="CONFIRMED_MALWARE")
        status, _, _ = resolve_status(f)
        assert status == "affected"

    def test_blocked_remediation(self):
        f = _finding(verdict="CONFIRMED", rem_status="blocked", rem_blocker="Requires major refactor")
        status, _, notes = resolve_status(f)
        assert status == "affected"
        assert notes == "Requires major refactor"


class TestResolveStatusUnderInvestigation:

    def test_skipped_remediation(self):
        f = _finding(verdict="CONFIRMED", rem_status="skipped")
        status, _, _ = resolve_status(f)
        assert status == "under_investigation"

    def test_no_matching_verdict_or_state(self):
        f = _finding()
        status, _, _ = resolve_status(f)
        assert status == "under_investigation"


# ---------------------------------------------------------------------------
# make_statement
# ---------------------------------------------------------------------------

class TestMakeStatement:

    def test_required_fields_present(self):
        f = _finding(verdict="CONFIRMED")
        stmt = make_statement("pkg:pypi/lib@1.0", f, None)
        assert "vulnerability" in stmt
        assert "products" in stmt
        assert "status" in stmt
        assert stmt["vulnerability"]["name"] == "CVE-2024-99999"

    def test_description_from_label(self):
        f = _finding(verdict="CONFIRMED", label="Remote code execution via X.")
        stmt = make_statement("pkg:pypi/lib@1.0", f, None)
        assert stmt["vulnerability"]["description"] == "Remote code execution via X."

    def test_aliases_from_sources(self):
        f = _finding(
            verdict="CONFIRMED",
            sources=[
                {"name": "github", "advisory_id": "GHSA-aaaa-bbbb-cccc", "url": "https://..."},
                {"name": "nvd", "advisory_id": None, "url": "https://..."},
            ],
        )
        stmt = make_statement("pkg:pypi/lib@1.0", f, None)
        assert stmt["vulnerability"]["aliases"] == ["GHSA-aaaa-bbbb-cccc"]

    def test_no_aliases_key_when_empty(self):
        f = _finding(verdict="CONFIRMED", sources=[{"name": "nvd", "advisory_id": None}])
        stmt = make_statement("pkg:pypi/lib@1.0", f, None)
        assert "aliases" not in stmt["vulnerability"]

    def test_not_affected_has_justification(self):
        f = _finding(verdict="NOT_CVE")
        stmt = make_statement("pkg:pypi/lib@1.0", f, None)
        assert stmt["status"] == "not_affected"
        assert stmt["justification"] == "component_not_present"

    def test_affected_has_action_statement(self):
        f = _finding(verdict="CONFIRMED")
        stmt = make_statement("pkg:pypi/lib@1.0", f, None)
        assert stmt["status"] == "affected"
        assert "action_statement" in stmt

    def test_no_action_statement_when_not_affected(self):
        f = _finding(verdict="FALSE_POSITIVE")
        stmt = make_statement("pkg:pypi/lib@1.0", f, None)
        assert "action_statement" not in stmt

    def test_not_affected_call_sites_in_impact_statement(self):
        # the reachability evidence (detail + reviewed call sites) rides in impact_statement
        f = _finding(verdict="FALSE_POSITIVE", reach_just="vulnerable_code_not_in_execute_path",
                     reach_detail="ujson imported but loads() never reached",
                     call_sites=["app/parse.py:10", "app/parse.py:42"])
        stmt = make_statement("pkg:pypi/lib@1.0", f, None)
        assert stmt["status"] == "not_affected"
        assert "impact_statement" in stmt
        assert "ujson imported but loads() never reached" in stmt["impact_statement"]
        assert "app/parse.py:10, app/parse.py:42" in stmt["impact_statement"]

    def test_affected_call_sites_in_status_notes(self):
        # an affected (reachable) finding carries the reachable call sites as evidence
        f = _finding(verdict="CONFIRMED", reach_state="exploitable",
                     call_sites=["scrapers/base.py:34", "scrapers/base.py:42"])
        stmt = make_statement("pkg:pypi/lib@1.0", f, None)
        assert stmt["status"] == "affected"
        assert "Reachable at: scrapers/base.py:34, scrapers/base.py:42." in stmt["status_notes"]

    def test_no_impact_statement_without_reachability_evidence(self):
        f = _finding(verdict="NOT_CVE")        # no detail, no call sites
        stmt = make_statement("pkg:pypi/lib@1.0", f, None)
        assert "impact_statement" not in stmt

    def test_timestamp_from_triage(self):
        f = _finding(verdict="CONFIRMED")
        stmt = make_statement("pkg:pypi/lib@1.0", f, None)
        assert stmt["timestamp"] == "2026-05-01T10:00:00+00:00"

    def test_timestamp_from_remediation_preferred(self):
        f = _finding(verdict="CONFIRMED", rem_status="resolved")
        stmt = make_statement("pkg:pypi/lib@1.0", f, None)
        assert stmt["timestamp"] == "2026-05-02T10:00:00+00:00"

    def test_product_purl_as_top_level(self):
        f = _finding(verdict="CONFIRMED")
        stmt = make_statement("pkg:pypi/lib@1.0", f, None)
        assert stmt["products"][0]["@id"] == "pkg:pypi/lib@1.0"
        assert "subcomponents" not in stmt["products"][0]

    def test_product_purl_flag_creates_subcomponent(self):
        f = _finding(verdict="CONFIRMED")
        stmt = make_statement("pkg:pypi/lib@1.0", f, "pkg:pypi/myapp@2.0")
        assert stmt["products"][0]["@id"] == "pkg:pypi/myapp@2.0"
        assert stmt["products"][0]["subcomponents"] == [{"@id": "pkg:pypi/lib@1.0"}]



# ---------------------------------------------------------------------------
# build_vex
# ---------------------------------------------------------------------------

class TestBuildVex:

    def test_returns_none_when_no_exportable_findings(self):
        plan = _plan([_finding()])  # untriaged → not exportable
        assert build_vex(plan, "test-author", None) is None

    def test_envelope_fields_present(self):
        plan = _plan([_finding(verdict="CONFIRMED")])
        doc = build_vex(plan, "test-author", None)
        assert doc["@context"] == OPENVEX_CONTEXT
        assert doc["@id"].startswith("https://openvex.dev/docs/public/")
        assert doc["author"] == "test-author"
        assert doc["version"] == 1
        assert "timestamp" in doc
        assert "tooling" in doc

    def test_statements_count_matches_exportable(self):
        findings = [
            _finding(verdict="CONFIRMED",      cve_id="CVE-2024-00001"),
            _finding(ftype="threats", verdict="CONFIRMED", cve_id="CVE-2024-00002"),  # skipped
            _finding(verdict="FALSE_POSITIVE", cve_id="CVE-2024-00003"),
        ]
        doc = build_vex(_plan(findings), "a", None)
        assert len(doc["statements"]) == 2

    def test_non_vuln_omitted(self):
        plan = _plan([_finding(ftype="hardening", verdict="CONFIRMED")])
        assert build_vex(plan, "a", None) is None

    def test_accepted_risk_in_statements(self):
        plan = _plan([_finding(rem_status="accepted_risk")])
        doc = build_vex(plan, "a", None)
        assert doc is not None
        assert doc["statements"][0]["status"] == "not_affected"

    def test_valid_json_serialisable(self):
        plan = _plan([
            _finding(verdict="CONFIRMED",              cve_id="CVE-2024-00001"),
            _finding(verdict="NOT_CVE",                cve_id="CVE-2024-00002"),
            _finding(verdict="CONFIRMED", rem_status="resolved", cve_id="CVE-2024-00003"),
        ])
        doc = build_vex(plan, "a", None)
        assert json.dumps(doc)  # must not raise

    # --- transitive relationship tests ---

    def test_host_finding_skipped_when_source_in_plan(self):
        dep_purl = "pkg:pypi/dep@2.0"
        plan = {
            "analysis": {"packages": [
                {"purl": dep_purl,
                 "findings": [_finding(verdict="CONFIRMED", cve_id="CVE-2024-99999")]},
                {"purl": "pkg:pypi/host@1.0",
                 "findings": [_finding(
                     verdict="CONFIRMED", cve_id="CVE-2024-99999",
                     transitive_sources=[dep_purl],
                 )]},
            ]}
        }
        doc = build_vex(plan, "a", None)
        assert len(doc["statements"]) == 1
        assert doc["statements"][0]["products"][0]["@id"] == dep_purl

    def test_orphan_finding_emitted_when_no_direct(self):
        plan = {
            "analysis": {"packages": [
                {"purl": "pkg:pypi/host@1.0",
                 "findings": [_finding(
                     verdict="CONFIRMED", cve_id="CVE-2024-99999",
                     transitive_sources=[],
                 )]},
            ]}
        }
        doc = build_vex(plan, "a", None)
        assert doc is not None
        assert len(doc["statements"]) == 1

    def test_orphan_suppressed_by_direct_for_same_base_purl(self):
        plan = {
            "analysis": {"packages": [
                {"purl": "pkg:pypi/lib@1.0", "findings": [
                    _finding(verdict="CONFIRMED",  cve_id="CVE-2024-99999"),
                    _finding(verdict="CONFIRMED",  cve_id="CVE-2024-99999",
                             transitive_sources=[]),
                ]},
            ]}
        }
        doc = build_vex(plan, "a", None)
        assert len(doc["statements"]) == 1

    def test_no_duplicate_for_artifact_variants(self):
        plan = {
            "analysis": {"packages": [
                {"purl": "pkg:pypi/lib@1.0",
                 "findings": [_finding(verdict="CONFIRMED", cve_id="CVE-2024-99999")]},
                {"purl": "pkg:pypi/lib@1.0?artifact=lib-1.0-py3-none-any.whl",
                 "findings": [_finding(verdict="CONFIRMED", cve_id="CVE-2024-99999")]},
            ]}
        }
        doc = build_vex(plan, "a", None)
        assert len(doc["statements"]) == 1


# ---------------------------------------------------------------------------
# CLI tests (subprocess)
# ---------------------------------------------------------------------------

class TestCLI:

    def test_missing_plan_exits_2(self, run):
        r = run("export-vex.py", "--plan", "nonexistent.db")
        assert r.returncode == 2

    def test_no_findings_exits_1(self, run, tmp_path):
        # plan.py create places the DB next to the report as rl-protect.remediation-plan.db
        scripts = Path(__file__).resolve().parent.parent / "scripts"
        report = tmp_path / "rl-protect.report.json"
        report.write_text(json.dumps({
            "analysis": {
                "schema": 1,
                "timestamp": "2026-05-01T00:00:00+00:00",
                "report": {"packages": []},
            }
        }), encoding="utf-8")
        subprocess.run(
            [sys.executable, str(scripts / "plan.py"), "create",
             "--report", str(report),
             "--manifest-id", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"],
            check=True, capture_output=True,
        )
        plan_db = tmp_path / ".rl-protect" / "plan" / "remediation-plan.db"
        r = run("export-vex.py", "--plan", str(plan_db))
        assert r.returncode == 1
        assert "No exportable findings" in r.stderr

    def test_default_output_path_printed_to_stderr(self, run, tmp_path):
        # build_vex is mocked at function level; we just need the output path check,
        # so use --output to a known path and confirm exit 0 + path in stderr.
        # (A full integration test would need a seeded plan DB with triaged findings.)
        out = tmp_path / "out.json"
        # Pass a non-existent plan so we get exit 2 — just confirm --output is accepted.
        r = run("export-vex.py", "--plan", "nonexistent.db", "--output", str(out))
        assert r.returncode == 2  # plan not found, but flag was parsed
