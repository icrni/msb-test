"""Tests for make_report.py — Markdown report generation."""

import importlib.util as _ilu
from datetime import datetime, timedelta, timezone
from pathlib import Path

from conftest import (
    CLEAN_PKG, REJECT_VULN_PKG, MALWARE_PKG, INDICATOR_PKG,
    OVERRIDE_PKG, GOVERNANCE_PKG, WARN_PKG, make_package, make_report,
)

_SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "skills" / "rl-protect-report" / "scripts"


def _load_make_report():
    spec = _ilu.spec_from_file_location("rlpr_make_report", _SCRIPTS_DIR / "make_report.py")
    mod = _ilu.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_mr = _load_make_report()


class TestRelativeDate:
    """relative_date() buckets by CALENDAR day, not elapsed 24h periods — once the
    calendar day rolls over a timestamp is 'yesterday' regardless of the hour."""

    def test_same_calendar_day_is_today(self):
        assert _mr.relative_date(
            "2026-07-08T09:00:00+02:00",
            reference=datetime(2026, 7, 8, 22, 0, tzinfo=timezone(timedelta(hours=2))),
        ) == "today"

    def test_next_calendar_day_under_24h_is_yesterday(self):
        # scanned yesterday afternoon, viewed this morning ~23h later -> yesterday
        assert _mr.relative_date(
            "2026-07-07T13:24:36+02:00",
            reference=datetime(2026, 7, 8, 11, 2, 15, tzinfo=timezone.utc),
        ) == "yesterday"

    def test_tz_normalized_to_published_frame(self):
        assert _mr.relative_date(
            "2026-07-07T23:50:00+02:00",  # = 21:50 UTC
            reference=datetime(2026, 7, 8, 0, 30, tzinfo=timezone(timedelta(hours=2))),
        ) == "yesterday"

    def test_future_timestamp_is_today(self):
        assert _mr.relative_date(
            "2026-07-08T15:00:00+02:00",
            reference=datetime(2026, 7, 8, 10, 0, tzinfo=timezone(timedelta(hours=2))),
        ) == "today"

    def test_week_month_year_buckets(self):
        ref = datetime(2026, 7, 8, 12, 0, tzinfo=timezone.utc)
        def mk(d):
            return (ref - timedelta(days=d)).isoformat()
        assert _mr.relative_date(mk(2), reference=ref) == "2 days ago"
        assert _mr.relative_date(mk(7), reference=ref) == "1 week ago"
        assert _mr.relative_date(mk(45), reference=ref) == "1 month ago"
        assert _mr.relative_date(mk(400), reference=ref) == "1 year ago"

    def test_empty_and_bad_input(self):
        assert _mr.relative_date("") is None
        assert _mr.relative_date(None) is None
        assert _mr.relative_date("not-a-date") is None


# ===================================================================
# Basic output
# ===================================================================

class TestBasicOutput:

    def test_file_created(self, run, write_report, tmp_path):
        rp = write_report(make_report([CLEAN_PKG]))
        out = tmp_path / "out.md"
        r = run("make_report.py", "--report", rp, "--output", str(out), "--no-error-code")
        assert out.exists()
        assert r.returncode == 0

    def test_stdout_message(self, run, write_report, tmp_path):
        rp = write_report(make_report([CLEAN_PKG]))
        out = tmp_path / "out.md"
        r = run("make_report.py", "--report", rp, "--output", str(out), "--no-error-code")
        assert "Report written to" in r.stdout

    def test_stdout_flag(self, run, write_report):
        rp = write_report(make_report([CLEAN_PKG]))
        r = run("make_report.py", "--report", rp, "--output", "-", "--no-error-code")
        assert "# Spectra Assure Community Report" in r.stdout

    def test_default_output_filename(self, run, write_report, tmp_path, monkeypatch):
        """Default output is rl-protect.report.md in the working directory."""
        monkeypatch.chdir(tmp_path)
        rp = write_report(make_report([CLEAN_PKG]))
        run("make_report.py", "--report", rp, "--no-error-code")
        assert (tmp_path / "rl-protect.report.md").exists()


# ===================================================================
# Document header
# ===================================================================

class TestDocumentHeader:

    def test_title_present(self, run_md, basic_report):
        md, _ = run_md(basic_report)
        assert "# Spectra Assure Community Report" in md

    def test_scanned_path_in_header(self, run_md, basic_report):
        md, _ = run_md(basic_report)
        assert "report.json" in md

    def test_manifest_overrides_scanned_path(self, run_md, basic_report):
        md, _ = run_md(basic_report, "--manifest", "requirements.txt")
        assert "requirements.txt" in md
        assert "report.json" not in md

    def test_profile_shown_when_present(self, run_md, write_report):
        data = make_report([CLEAN_PKG])
        data["analysis"]["profile"] = {"name": "Open Source [hardened]"}
        rp = write_report(data)
        md, _ = run_md(rp)
        assert "**Profile:** Open Source [hardened]" in md

    def test_scan_time_shown_when_present(self, run_md, write_report):
        data = make_report([CLEAN_PKG])
        data["analysis"]["timestamp"] = "2026-05-05T13:46:54+00:00"
        data["analysis"]["duration"] = "00:00:05.620"
        rp = write_report(data)
        md, _ = run_md(rp)
        assert "**Scan time:**" in md
        assert "2026-05-05" in md
        assert "5.6s" in md

    def test_metadata_absent_when_missing(self, run_md, basic_report):
        md, _ = run_md(basic_report)
        assert "**Profile:**" not in md
        assert "**Scan time:**" not in md

    def test_generated_timestamp_present(self, run_md, basic_report):
        md, _ = run_md(basic_report)
        assert "Generated" in md
        assert "UTC" in md

    def test_pass_status_all_approve(self, run_md, basic_report):
        md, _ = run_md(basic_report)
        assert "✅ PASS" in md

    def test_fail_status_has_reject(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        assert "❌ FAIL" in md

    def test_summary_counts_in_header(self, run_md, mixed_report):
        md, _ = run_md(mixed_report)
        assert "rejected" in md
        assert "warning" in md


# ===================================================================
# Document structure and sections
# ===================================================================

class TestDocumentStructure:

    def test_rejected_section_present(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        assert "## ❌ Rejected packages" in md

    def test_no_rejected_section_when_all_pass(self, run_md, basic_report):
        md, _ = run_md(basic_report)
        assert "## ❌ Rejected packages" not in md

    def test_warnings_section_at_level_warn(self, run_md, write_report):
        rp = write_report(make_report([WARN_PKG]))
        md, _ = run_md(rp, "--level", "warn")
        assert "## ⚠️ Scan warnings" in md

    def test_warnings_hidden_at_level_fail(self, run_md, write_report):
        rp = write_report(make_report([WARN_PKG]))
        md, _ = run_md(rp, "--level", "fail")
        assert "## ⚠️ Scan warnings" not in md

    def test_passing_section_hidden_by_default(self, run_md, basic_report):
        md, _ = run_md(basic_report)
        assert "## ✅ Passing packages" not in md

    def test_passing_section_shown_at_level_pass(self, run_md, basic_report):
        md, _ = run_md(basic_report, "--level", "pass")
        assert "## ✅ Passing packages" in md
        assert "pkg:npm/safe-lib@1.0.0" in md

    def test_scan_errors_section(self, run_md, mixed_report):
        md, _ = run_md(mixed_report)
        assert "## ❓ Scan errors" in md
        assert "pkg:npm/missing@1.0.0" in md
        assert "Package not found in registry" in md

    def test_no_errors_section_when_clean(self, run_md, basic_report):
        md, _ = run_md(basic_report)
        assert "## ❓ Scan errors" not in md

    def test_horizontal_rules_between_packages(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        assert "\n---" in md

    def test_table_of_contents_present(self, run_md, mixed_report):
        md, _ = run_md(mixed_report)
        assert "## Contents" in md


# ===================================================================
# Package headings and counters
# ===================================================================

class TestPackageHeadings:

    def test_package_heading_format(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        assert "#### 📦" in md
        assert "vuln-lib@2.3.0" in md
        assert "REJECT" in md

    def test_package_counter(self, run_md, write_report):
        rp = write_report(make_report([REJECT_VULN_PKG, MALWARE_PKG]))
        md, _ = run_md(rp)
        assert "(1 of 2)" in md
        assert "(2 of 2)" in md

    def test_report_url_link(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        assert "[Full report →](https://example.com/report/vuln-lib)" in md

    def test_no_report_url_no_link(self, run_md, write_report):
        pkg = make_package("pkg:npm/no-url@1.0.0", recommendation="REJECT", assessment_kw={"vulnerabilities": "fail"})
        rp = write_report(make_report([pkg]))
        md, _ = run_md(rp)
        assert "Full report" not in md

    def test_published_date_shown(self, run_md, write_report):
        pkg = make_package("pkg:npm/dated@1.0.0", recommendation="REJECT",
                           assessment_kw={"vulnerabilities": "fail"},
                           published="2020-01-01T00:00:00Z")
        rp = write_report(make_report([pkg]))
        md, _ = run_md(rp)
        assert "📅 Released" in md

    def test_license_shown_with_flag(self, run_md, write_report):
        pkg = make_package("pkg:npm/licensed@1.0.0", recommendation="REJECT",
                           assessment_kw={"vulnerabilities": "fail"},
                           license="Permissive (Apache-2.0)")
        rp = write_report(make_report([pkg]))
        md, _ = run_md(rp, "--license")
        assert "⚖️ Permissive (Apache-2.0)" in md

    def test_license_not_shown_by_default(self, run_md, write_report):
        pkg = make_package("pkg:npm/licensed@1.0.0", recommendation="REJECT",
                           assessment_kw={"vulnerabilities": "fail"},
                           license="Permissive (Apache-2.0)")
        rp = write_report(make_report([pkg]))
        md, _ = run_md(rp)
        assert "⚖️" not in md

    def test_no_license_field_no_output(self, run_md, reject_report):
        """Packages without a license field produce no license line."""
        md, _ = run_md(reject_report)
        assert "⚖️" not in md


# ===================================================================
# Malware block
# ===================================================================

class TestMalwareBlock:

    def test_malware_blockquote_header(self, run_md, write_report):
        rp = write_report(make_report([MALWARE_PKG]))
        md, _ = run_md(rp)
        assert "> **Malware**" in md

    def test_malicious_threat_shown(self, run_md, write_report):
        rp = write_report(make_report([MALWARE_PKG]))
        md, _ = run_md(rp)
        assert "🛑 Threat detected: Trojan.GenericKD" in md

    def test_suspicious_threat_shown(self, run_md, write_report):
        rp = write_report(make_report([MALWARE_PKG]))
        md, _ = run_md(rp)
        assert "🔶 Threat detected: Heuristic.Obfuscated" in md

    def test_known_good_excluded(self, run_md, write_report):
        rp = write_report(make_report([MALWARE_PKG]))
        md, _ = run_md(rp)
        assert "Known good" not in md
        assert "Clean" not in md

    def test_no_malware_no_block(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        assert "🛑 Threat detected" not in md


# ===================================================================
# Governance block
# ===================================================================

class TestGovernanceBlock:

    def test_governance_blockquote_header(self, run_md, write_report):
        rp = write_report(make_report([GOVERNANCE_PKG]))
        md, _ = run_md(rp)
        assert "> **Governance**" in md

    def test_blocked_reason_shown(self, run_md, write_report):
        rp = write_report(make_report([GOVERNANCE_PKG]))
        md, _ = run_md(rp)
        assert "🚫 Blocked by governance: License not approved" in md

    def test_allowed_decision_not_in_block(self, run_md, write_report):
        """Only 'blocked' governance entries appear in the callout."""
        rp = write_report(make_report([GOVERNANCE_PKG]))
        md, _ = run_md(rp)
        assert "Exception granted for Q4" not in md

    def test_malware_pkg_governance(self, run_md, write_report):
        rp = write_report(make_report([MALWARE_PKG]))
        md, _ = run_md(rp)
        assert "Known malware" in md


# ===================================================================
# Assessment display
# ===================================================================

class TestAssessmentDisplay:

    def test_assessment_table_style(self, run_md, reject_report):
        md, _ = run_md(reject_report, "--assessment", "table")
        assert "| Assessment | Result |" in md

    def test_assessment_names_present(self, run_md, reject_report):
        md, _ = run_md(reject_report, "--assessment", "table")
        for name in ["Malware", "Tampering", "Vulnerabilities", "Secrets", "Hardening", "Licenses"]:
            assert name in md

    def test_simplified_style(self, run_md, reject_report):
        md, _ = run_md(reject_report, "--assessment", "simplified")
        assert "| Assessment | Result |" not in md
        assert "> **SAFE Assessment**" in md

    def test_off_style_no_assessment_table(self, run_md, reject_report):
        md, _ = run_md(reject_report, "--assessment", "off")
        assert "| Assessment | Result |" not in md

    def test_status_emoji_in_table(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        assert "❌" in md

    def test_simplified_shows_only_nonpass(self, run_md, write_report):
        """Simplified style should not list passing assessments."""
        pkg = make_package(
            "pkg:npm/mixed-assess@1.0.0",
            recommendation="REJECT",
            assessment_kw={"vulnerabilities": "fail", "secrets": "pass"},
        )
        rp = write_report(make_report([pkg]))
        md, _ = run_md(rp, "--assessment", "simplified")
        assert "Vulnerabilities" in md
        assert "Secrets" not in md


# ===================================================================
# Vulnerability table
# ===================================================================

class TestVulnerabilityTable:

    def test_cve_id_in_output(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        assert "CVE-2024-0001" in md

    def test_cvss_score_shown(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        assert "9.80" in md

    def test_cvss_severity_dot_critical(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        assert "🔴" in md

    def test_signals_shown(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        assert "⚡ exploit" in md
        assert "☠️ malware" in md

    def test_severity_summary_line(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        assert "**Vulnerabilities:**" in md
        assert "critical" in md

    def test_all_vulns_shown(self, run_md, reject_report):
        """No MAX_VULNS cap — all CVEs appear."""
        md, _ = run_md(reject_report)
        assert "CVE-2024-0001" in md
        assert "CVE-2024-0002" in md

    def test_triaged_cve_excluded(self, run_md, write_report):
        pkg = make_package(
            "pkg:npm/triaged@1.0.0",
            recommendation="REJECT",
            assessment_kw={"vulnerabilities": "fail"},
            vulnerabilities={
                "CVE-2024-TRIAGED": {"summary": "Acknowledged", "cvss": {"baseScore": 9.0}, "exploit": ["TRIAGED"]},
                "CVE-2024-ACTIVE": {"summary": "Active issue", "cvss": {"baseScore": 7.0}, "exploit": []},
            },
        )
        rp = write_report(make_report([pkg]))
        md, _ = run_md(rp)
        assert "CVE-2024-ACTIVE" in md
        assert "CVE-2024-TRIAGED" not in md

    def test_no_vuln_flag_omits_table(self, run_md, reject_report):
        md, _ = run_md(reject_report, "--no-vulnerabilities")
        assert "| CVE/GHSA" not in md
        assert "**Vulnerabilities:**" not in md

    def test_no_vuln_table_when_clean(self, run_md, write_report):
        pkg = make_package("pkg:npm/novulns@1.0.0", recommendation="REJECT", assessment_kw={"hardening": "fail"})
        rp = write_report(make_report([pkg]))
        md, _ = run_md(rp)
        assert "| CVE/GHSA" not in md


# ===================================================================
# Override display
# ===================================================================

class TestOverrideDisplay:

    def test_overrides_hidden_by_default(self, run_md, write_report):
        rp = write_report(make_report([OVERRIDE_PKG]))
        md, _ = run_md(rp)
        assert "overridden from" not in md
        assert "bob@corp.com" not in md

    def test_overrides_shown_with_flag(self, run_md, write_report):
        rp = write_report(make_report([OVERRIDE_PKG]))
        md, _ = run_md(rp, "--level", "warn", "--assessment", "table", "--overrides")
        assert "overridden from" in md
        assert "bob@corp.com" in md

    def test_overrides_flag_with_assessment_table(self, run_md, write_report):
        rp = write_report(make_report([OVERRIDE_PKG]))
        md, _ = run_md(rp, "--level", "warn", "--assessment", "table", "--overrides")
        assert "† overridden from" in md


# ===================================================================
# Policy display
# ===================================================================

class TestPolicyDisplay:

    def test_policy_table_hidden_by_default(self, run_md, write_report):
        rp = write_report(make_report([INDICATOR_PKG]))
        md, _ = run_md(rp)
        assert "| Policy | Description | Count |" not in md
        assert "**Policy violations:**" not in md

    def test_policy_shown_with_flag(self, run_md, write_report):
        rp = write_report(make_report([INDICATOR_PKG]))
        md, _ = run_md(rp, "--policy")
        assert "RULE-01" in md
        assert "**Policy violations:**" in md

    def test_policy_fail_count(self, run_md, write_report):
        rp = write_report(make_report([INDICATOR_PKG]))
        md, _ = run_md(rp, "--policy")
        assert "❌" in md

    def test_policy_table_structure(self, run_md, write_report):
        rp = write_report(make_report([INDICATOR_PKG]))
        md, _ = run_md(rp, "--policy")
        assert "| Policy | Description | Count |" in md

    def test_policy_passing_rules_excluded(self, run_md, write_report):
        pkg = make_package(
            "pkg:npm/policy-test@1.0.0",
            recommendation="REJECT",
            assessment_kw={"vulnerabilities": "fail"},
            policy_violations={
                "RULE-FAIL": {"description": "Failing rule", "status": "fail", "violations": 2, "override": None},
                "RULE-PASS": {"description": "Passing rule", "status": "pass", "violations": 0, "override": None},
            },
        )
        rp = write_report(make_report([pkg]))
        md, _ = run_md(rp, "--policy")
        assert "RULE-FAIL" in md
        assert "RULE-PASS" not in md


# ===================================================================
# Version Update Plan
# ===================================================================

class TestVersionUpdatePlan:

    def test_plan_section_present(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        assert "## 📋 Version Update Plan" in md

    def test_plan_table_headers(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        assert "| Priority | Package | Status | Highest CVSS | Deployment Risk | Suggested Action |" in md

    def test_rejected_package_in_plan(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        assert "vuln-lib@2.3.0" in md
        assert "❌ REJECT" in md

    def test_warning_package_in_plan(self, run_md, write_report):
        rp = write_report(make_report([WARN_PKG]))
        md, _ = run_md(rp)
        assert "## 📋 Version Update Plan" in md
        assert "⚠️ WARN" in md

    def test_rejected_before_warnings_in_plan(self, run_md, write_report):
        rp = write_report(make_report([WARN_PKG, REJECT_VULN_PKG]))
        md, _ = run_md(rp)
        plan_start = md.index("## 📋 Version Update Plan")
        reject_pos = md.index("❌ REJECT", plan_start)
        warn_pos = md.index("⚠️ WARN", plan_start)
        assert reject_pos < warn_pos

    def test_malware_first_in_rejected(self, run_md, write_report):
        """Malware packages sort before vulnerability-only packages."""
        rp = write_report(make_report([REJECT_VULN_PKG, MALWARE_PKG]))
        md, _ = run_md(rp)
        plan_start = md.index("## 📋 Version Update Plan")
        malware_pos = md.index("evil-pkg", plan_start)
        vuln_pos = md.index("vuln-lib", plan_start)
        assert malware_pos < vuln_pos

    def test_primary_issue_malware(self, run_md, write_report):
        rp = write_report(make_report([MALWARE_PKG]))
        md, _ = run_md(rp)
        assert "Malware detected" in md

    def test_primary_issue_governance(self, run_md, write_report):
        rp = write_report(make_report([GOVERNANCE_PKG]))
        md, _ = run_md(rp)
        assert "Governance block" in md

    def test_primary_issue_cve(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        assert "CVE-2024-0001" in md

    def test_suggested_action_malware(self, run_md, write_report):
        rp = write_report(make_report([MALWARE_PKG]))
        md, _ = run_md(rp)
        assert "Remove immediately" in md

    def test_suggested_action_governance(self, run_md, write_report):
        rp = write_report(make_report([GOVERNANCE_PKG]))
        md, _ = run_md(rp)
        assert "Policy exception required" in md

    def test_suggested_action_update(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        assert "Update to patched version" in md

    def test_no_plan_when_all_pass(self, run_md, basic_report):
        md, _ = run_md(basic_report)
        assert "## 📋 Version Update Plan" not in md

    def test_cvss_dot_in_plan(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        plan_start = md.index("## 📋 Version Update Plan")
        plan_section = md[plan_start:]
        assert "🔴" in plan_section

    def test_no_cvss_shown_as_dash(self, run_md, write_report):
        pkg = make_package("pkg:npm/no-vuln-reject@1.0.0", recommendation="REJECT",
                           assessment_kw={"hardening": "fail"})
        rp = write_report(make_report([pkg]))
        md, _ = run_md(rp)
        plan_start = md.index("## 📋 Version Update Plan")
        plan_section = md[plan_start:]
        assert "| — |" in plan_section


# ===================================================================
# Inclusion chain (reverse dependency tracking)
# ===================================================================

class TestInclusionChain:

    def test_inclusion_chain_shown_for_transitive_reject(self, run_md, dep_report):
        """child-b is a transitive dep of parent — its inclusion path should appear."""
        md, _ = run_md(dep_report)
        assert "🔗" in md

    def test_inclusion_chain_shows_parent(self, run_md, dep_report):
        md, _ = run_md(dep_report)
        assert "parent@1.0.0" in md

    def test_no_inclusion_for_top_level(self, run_md, reject_report):
        """Top-level package with no parent has no inclusion chain."""
        md, _ = run_md(reject_report)
        assert "🔗" not in md

    def test_inclusion_chain_with_artifact_qualifier(self, run_md, write_report):
        """?artifact= qualifiers in purl fields must not break chain detection."""
        parent = make_package(
            "pkg:pypi/parent@1.0.0?artifact=parent-1.0.0-py3-none-any.whl",
            dependencies=["pkg:pypi/child@2.0.0"],
        )
        child = make_package(
            "pkg:pypi/child@2.0.0?artifact=child-2.0.0-py3-none-any.whl",
            recommendation="REJECT",
            assessment_kw={"vulnerabilities": "fail"},
        )
        rp = write_report(make_report([parent, child]))
        md, _ = run_md(rp)
        assert "parent@1.0.0" in md
        assert "🔗" in md

    def test_summary_cycle_shows_direct_icon(self, run_md, cycle_report):
        """Packages in a mutual dependency cycle have no true parent — show 📦 not 🔗."""
        md, _ = run_md(cycle_report)
        summary_start = md.index("## Summary")
        summary_end = md.index("\n## ", summary_start + 1)
        summary_section = md[summary_start:summary_end]
        assert "📦 [`pkg:pypi/alpha@1.0.0`" in summary_section


# ===================================================================
# Exit codes
# ===================================================================

class TestExitCodes:

    def test_exit_0_all_approve(self, run, write_report, tmp_path):
        rp = write_report(make_report([CLEAN_PKG]))
        r = run("make_report.py", "--report", rp, "--output", str(tmp_path / "out.md"))
        assert r.returncode == 0

    def test_exit_1_has_reject(self, run, write_report, tmp_path):
        rp = write_report(make_report([REJECT_VULN_PKG]))
        r = run("make_report.py", "--report", rp, "--output", str(tmp_path / "out.md"))
        assert r.returncode == 1

    def test_exit_1_suppressed_with_flag(self, run, write_report, tmp_path):
        rp = write_report(make_report([REJECT_VULN_PKG]))
        r = run("make_report.py", "--report", rp, "--output", str(tmp_path / "out.md"), "--no-error-code")
        assert r.returncode == 0

    def test_exit_2_missing_file(self, run, tmp_path):
        r = run("make_report.py", "--report", "/nonexistent/report.json", "--output", str(tmp_path / "out.md"))
        assert r.returncode == 2
        assert "not found" in r.stderr.lower()

    def test_exit_2_invalid_json(self, run, tmp_path):
        bad = tmp_path / "bad.json"
        bad.write_text("{broken json{{", encoding="utf-8")
        r = run("make_report.py", "--report", str(bad), "--output", str(tmp_path / "out.md"))
        assert r.returncode == 2
        assert "invalid json" in r.stderr.lower()

    def test_warn_only_report_exits_0(self, run, write_report, tmp_path):
        """WARN packages do not trigger exit code 1 — only REJECT does."""
        rp = write_report(make_report([WARN_PKG]))
        r = run("make_report.py", "--report", rp, "--output", str(tmp_path / "out.md"))
        assert r.returncode == 0


# ===================================================================
# Edge cases
# ===================================================================

class TestSummaryTable:

    def test_summary_section_present(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        assert "## Summary" in md

    def test_summary_in_toc(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        assert "- [Summary](#summary)" in md

    def test_summary_table_headers(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        assert "| Package | Status | Assessment |" in md

    def test_summary_links_full_purl(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        assert "[`pkg:npm/vuln-lib@2.3.0`](" in md

    def test_summary_anchor_in_heading(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        assert '<a id="pkg-npm-vuln-lib-2-3-0"></a>' in md

    def test_summary_link_matches_anchor(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        assert "(#pkg-npm-vuln-lib-2-3-0)" in md

    def test_summary_assessment_label(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        assert "❌ Critical issues detected" in md

    def test_summary_no_category_name(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        summary_start = md.index("## Summary")
        summary_end = md.index("\n## ", summary_start + 1)
        summary_section = md[summary_start:summary_end]
        assert "Vulnerabilities:" not in summary_section
        assert "Malware:" not in summary_section

    def test_summary_passing_count_row(self, run_md, mixed_report):
        md, _ = run_md(mixed_report)
        assert "✅ PASS" in md
        assert "packages" in md

    def test_summary_absent_when_no_packages(self, run_md, empty_report):
        md, _ = run_md(empty_report)
        assert "## Summary" not in md

    def test_summary_transitive_marker(self, run_md, dep_report):
        md, _ = run_md(dep_report)
        summary_start = md.index("## Summary")
        summary_end = md.index("\n## ", summary_start + 1)
        summary_section = md[summary_start:summary_end]
        assert "🔗" in summary_section

    def test_summary_direct_icon(self, run_md, reject_report):
        md, _ = run_md(reject_report)
        summary_start = md.index("## Summary")
        summary_end = md.index("\n## ", summary_start + 1)
        summary_section = md[summary_start:summary_end]
        assert "📦" in summary_section

    def test_summary_rejected_before_warnings(self, run_md, mixed_report):
        md, _ = run_md(mixed_report)
        summary_start = md.index("## Summary")
        reject_pos = md.index("❌ REJECT", summary_start)
        warn_pos = md.index("⚠️ WARN", summary_start)
        assert reject_pos < warn_pos


class TestEdgeCases:

    def test_empty_report_no_sections(self, run_md, empty_report):
        md, r = run_md(empty_report)
        assert "## ❌ Rejected packages" not in md
        assert "## ⚠️ Scan warnings" not in md
        assert "## 📋 Version Update Plan" not in md
        assert r.returncode == 0

    def test_errors_only_report(self, run_md, errors_only_report):
        md, _ = run_md(errors_only_report)
        assert "## ❓ Scan errors" in md
        assert "pkg:npm/missing@1.0.0" in md
        assert "## ❌ Rejected packages" not in md

    def test_all_triaged_vulns_no_table(self, run_md, write_report):
        """Package where all CVEs are triaged produces no vulnerability table."""
        pkg = make_package(
            "pkg:npm/all-triaged@1.0.0",
            recommendation="REJECT",
            assessment_kw={"vulnerabilities": "warning"},
            vulnerabilities={
                "CVE-2024-T1": {"summary": "Old issue", "cvss": {"baseScore": 9.8}, "exploit": ["TRIAGED"]},
            },
        )
        rp = write_report(make_report([pkg]))
        md, _ = run_md(rp)
        assert "CVE-2024-T1" not in md
        assert "| CVE/GHSA" not in md

    def test_many_packages(self, run_md, write_report):
        pkgs = [make_package(f"pkg:npm/pkg-{i}@1.0.0") for i in range(30)]
        rp = write_report(make_report(pkgs))
        md, r = run_md(rp, "--level", "pass")
        assert r.returncode == 0
        assert "## ✅ Passing packages" in md
        for i in range(30):
            assert f"pkg-{i}@1.0.0" in md

    def test_duplicate_malware_families_deduplicated(self, run_md, write_report):
        pkg = make_package(
            "pkg:npm/duped-malware@1.0.0",
            recommendation="REJECT",
            assessment_kw={"malware": "fail"},
            classifications=[
                {"status": "Malicious", "result": "Trojan.X", "object": "file", "hashes": []},
                {"status": "Malicious", "result": "Trojan.X", "object": "file", "hashes": []},
            ],
        )
        rp = write_report(make_report([pkg]))
        md, _ = run_md(rp)
        assert md.count("🛑 Threat detected: Trojan.X") == 1

    def test_purl_query_string_stripped(self, run_md, write_report):
        """Query strings on PURLs (e.g. ?artifact=...) should not appear in headings."""
        pkg = make_package(
            "pkg:pypi/requests@2.32.1?artifact=requests-2.32.1.tar.gz",
            recommendation="REJECT",
            assessment_kw={"vulnerabilities": "fail"},
        )
        rp = write_report(make_report([pkg]))
        md, _ = run_md(rp)
        assert "?artifact=" not in md
        assert "requests@2.32.1" in md


# ===================================================================
# Templates
# ===================================================================

class TestTemplates:

    def test_concise_no_package_sections(self, run_md, reject_report):
        md, _ = run_md(reject_report, "--template", "concise")
        assert "## ❌ Rejected packages" not in md

    def test_concise_has_summary(self, run_md, reject_report):
        md, _ = run_md(reject_report, "--template", "concise")
        assert "## Summary" in md

    def test_concise_has_update_plan(self, run_md, reject_report):
        md, _ = run_md(reject_report, "--template", "concise")
        assert "## 📋 Version Update Plan" in md

    def test_concise_no_vuln_table(self, run_md, reject_report):
        md, _ = run_md(reject_report, "--template", "concise")
        assert "| CVE/GHSA" not in md

    def test_concise_no_toc(self, run_md, reject_report):
        md, _ = run_md(reject_report, "--template", "concise")
        assert "## Contents" not in md

    def test_expanded_shows_warnings(self, run_md, mixed_report):
        md, _ = run_md(mixed_report, "--template", "expanded")
        assert "## ⚠️ Scan warnings" in md

    def test_expanded_shows_rejected(self, run_md, reject_report):
        md, _ = run_md(reject_report, "--template", "expanded")
        assert "## ❌ Rejected packages" in md

    def test_verbose_shows_passing(self, run_md, mixed_report):
        md, _ = run_md(mixed_report, "--template", "verbose")
        assert "## ✅ Passing packages" in md

    def test_verbose_assessment_table(self, run_md, reject_report):
        md, _ = run_md(reject_report, "--template", "verbose")
        assert "| Assessment | Result |" in md

    def test_verbose_shows_policy(self, run_md, write_report):
        rp = write_report(make_report([INDICATOR_PKG]))
        md, _ = run_md(rp, "--template", "verbose")
        assert "| Policy | Description | Count |" in md

    def test_explicit_level_overrides_template(self, run_md, mixed_report):
        md, _ = run_md(mixed_report, "--template", "expanded", "--level", "fail")
        assert "## ⚠️ Scan warnings" not in md

    def test_explicit_assessment_overrides_template(self, run_md, reject_report):
        md, _ = run_md(reject_report, "--template", "verbose", "--assessment", "simplified")
        assert "| Assessment | Result |" not in md
        assert "> **SAFE Assessment**" in md

    def test_expanded_shows_license_without_flag(self, run_md, write_report):
        pkg = make_package("pkg:npm/licensed@1.0.0", recommendation="REJECT",
                           assessment_kw={"vulnerabilities": "fail"},
                           license="Permissive (MIT)")
        rp = write_report(make_report([pkg]))
        md, _ = run_md(rp, "--template", "expanded")
        assert "⚖️ Permissive (MIT)" in md

    def test_license_flag_works_without_template(self, run_md, write_report):
        pkg = make_package("pkg:npm/licensed@1.0.0", recommendation="REJECT",
                           assessment_kw={"vulnerabilities": "fail"},
                           license="Permissive (MIT)")
        rp = write_report(make_report([pkg]))
        md, _ = run_md(rp, "--license")
        assert "⚖️ Permissive (MIT)" in md
