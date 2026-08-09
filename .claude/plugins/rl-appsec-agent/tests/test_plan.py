"""Tests for plan.py — rl-protect remediation plan manager."""

import argparse as _argparse
import importlib.util
import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

# ---------------------------------------------------------------------------
# Direct module import — used by triage-lookup unit tests
# ---------------------------------------------------------------------------

def _load_plan_module():
    spec = importlib.util.spec_from_file_location(
        "_plan_module",
        Path(__file__).resolve().parent.parent / "scripts" / "plan.py",
    )
    mod = importlib.util.module_from_spec(spec)
    with patch("sys.stdout"):   # suppress sys.stdout.reconfigure at module level
        spec.loader.exec_module(mod)
    return mod

_plan_mod = _load_plan_module()

_PLAN_PY = Path(__file__).resolve().parent.parent / "scripts" / "plan.py"

# ---------------------------------------------------------------------------
# Test manifest IDs — agents generate these; tests use fixed values
# ---------------------------------------------------------------------------

TEST_MANIFEST_ID   = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
TEST_MANIFEST_ID_2 = "bbbbbbbb-cccc-dddd-eeee-ffffffffffff"

# ---------------------------------------------------------------------------
# Minimal rl-protect.report.json fixture data
# ---------------------------------------------------------------------------

MINIMAL_REPORT = {
    "analysis": {
        "schema": 1,
        "timestamp": "2026-05-08T12:00:00+00:00",
        "report": {
            "packages": [
                {
                    "purl": "pkg:pypi/lxml@6.1.0",
                    "analysis": {
                        "recommendation": "REJECT",
                        "assessment": {
                            "vulnerabilities": {
                                "status": "fail", "count": 2,
                                "label": "2 severe vulnerabilities exploited", "override": None,
                            },
                        },
                        "vulnerabilities": {
                            "CVE-2024-56171": {
                                "summary": "Use-after-free in xmlSchemaIDCFillNodeTables.",
                                "cvss": {"version": 3, "baseScore": 9.8},
                                "exploit": ["EXISTS", "FIXABLE"],
                            },
                            "CVE-2025-24928": {
                                "summary": "Stack-based buffer overflow in xmlSnprintfElements.",
                                "cvss": {"version": 3, "baseScore": 7.7},
                                "exploit": ["EXISTS", "FIXABLE"],
                            },
                        },
                        "classifications": [
                            {
                                "object": "file",
                                "status": "Malicious",
                                "result": "Test.Malware.SupplyChain",
                                "hashes": [["sha1", "aabbccdd"], ["sha256", "eeff0011"]],
                            },
                            {
                                "object": "file",
                                "status": "Goodware",
                                "hashes": [["sha1", "11223344"]],
                            },
                        ],
                        "policy": {
                            "violations": {
                                "SQ31102": {
                                    "status": "fail",
                                    "description": "Severe vulnerabilities with active exploitation.",
                                    "violations": 2, "override": None,
                                },
                                "SQ31104": {
                                    "status": "fail",
                                    "description": "Critical severity vulnerabilities.",
                                    "violations": 1, "override": None,
                                },
                                "SQ14125": {
                                    "status": "warning",
                                    "description": "CFG export suppression absent.",
                                    "violations": 7, "override": None,
                                },
                                "SQ34101": {
                                    "status": "fail",
                                    "description": "Sensitive information detected.",
                                    "violations": 1, "override": None,
                                },
                            }
                        },
                    },
                },
                {
                    "purl": "pkg:pypi/requests@2.33.1",
                    "analysis": {
                        "recommendation": "APPROVE",
                        "assessment": {
                            "vulnerabilities": {
                                "status": "warning", "count": 1,
                                "label": "1 high severity vulnerability",
                                "override": {
                                    "to_status": "pass",
                                    "audit": {
                                        "author": "test-author",
                                        "reason": "accepted risk for internal tooling",
                                        "timestamp": "2026-01-01T00:00:00+00:00",
                                    },
                                },
                            },
                        },
                        "vulnerabilities": {
                            "CVE-2024-39689": {
                                "summary": "Certifi removes GLOBALTRUST root certificates.",
                                "cvss": {"version": 3, "baseScore": 7.5},
                                "exploit": ["UNPROVEN", "FIXABLE"],
                            },
                        },
                        "policy": {
                            "violations": {
                                "SQ31105": {
                                    "status": "pass",
                                    "description": "High severity vulnerabilities.",
                                    "violations": 1, "override": None,
                                },
                            }
                        },
                    },
                },
                {
                    "purl": "pkg:pypi/safe-lib@1.0.0",
                    "analysis": {
                        "recommendation": "APPROVE",
                        "assessment": {
                            "vulnerabilities": {
                                "status": "pass", "count": 0,
                                "label": "No known vulnerabilities detected", "override": None,
                            },
                        },
                        "vulnerabilities": {},
                        "policy": {"violations": {}},
                    },
                },
            ]
        },
    }
}

GHSA_REPORT = {
    "analysis": {
        "schema": 1,
        "timestamp": "2026-05-08T12:02:00+00:00",
        "report": {
            "packages": [
                {
                    "purl": "pkg:pypi/pillow@8.0.0",
                    "analysis": {
                        "recommendation": "REJECT",
                        "assessment": {
                            "vulnerabilities": {"status": "fail", "count": 1, "label": "", "override": None},
                        },
                        "vulnerabilities": {
                            "GHSA-test-ghsa": {
                                "summary": "Heap buffer overflow in libwebp.",
                                "cvss": {"version": 3, "baseScore": 7.5},
                                "exploit": ["UNPROVEN", "FIXABLE"],
                            },
                        },
                        "policy": {"violations": {}},
                    },
                },
            ]
        },
    }
}

NPM_REPORT = {
    "analysis": {
        "schema": 1,
        "timestamp": "2026-05-08T12:01:00+00:00",
        "report": {
            "packages": [
                {
                    "purl": "pkg:npm/lodash@4.17.20",
                    "analysis": {
                        "recommendation": "REJECT",
                        "assessment": {
                            "vulnerabilities": {
                                "status": "fail", "count": 1,
                                "label": "1 actively exploited vulnerability", "override": None,
                            },
                        },
                        "vulnerabilities": {
                            "CVE-2021-23337": {
                                "summary": "Command injection via _.template().",
                                "cvss": {"version": 3, "baseScore": 7.2},
                                "exploit": ["EXISTS", "FIXABLE"],
                            },
                        },
                        "classifications": [],
                        "policy": {
                            "violations": {
                                "SQ31102": {
                                    "status": "fail",
                                    "description": "Actively exploited vulnerabilities.",
                                    "violations": 1, "override": None,
                                }
                            }
                        },
                    },
                },
            ]
        },
    }
}

# ---------------------------------------------------------------------------
# Mock HTTP response data for triage-lookup tests
# ---------------------------------------------------------------------------

_NVD_DATA = {
    "vulnerabilities": [{
        "cve": {
            "metrics": {
                "cvssMetricV31": [{
                    "cvssData": {
                        "baseScore": 9.8,
                        "baseSeverity": "CRITICAL",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    }
                }]
            },
            "references": [
                {"url": "https://exploit-db.com/exploits/99999",             "source": "test", "tags": ["Exploit"]},
                {"url": "https://github.com/org/repo/commit/abc123",         "source": "test", "tags": ["Patch"]},
                {"url": "https://access.redhat.com/security/CVE-2024-56171", "source": "test", "tags": ["Vendor Advisory"]},
                {"url": "https://packetstormsecurity.com/files/test.txt",     "source": "test", "tags": []},
                {"url": "https://example.com/discussion",                    "source": "test", "tags": []},
            ],
        }
    }]
}

_OSV_DATA = {
    "aliases": ["GHSA-test-0001", "CVE-2024-56171"],
    "database_specific": {"severity": "critical"},
    "affected": [{
        "package": {"name": "lxml", "ecosystem": "PyPI"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "6.1.1"}]}],
    }],
    "references": [
        {"url": "https://github.com/org/repo/commit/def456", "type": "FIX"},
        {"url": "https://ubuntu.com/security/CVE-2024-56171", "type": "WEB"},
        {"url": "https://example.com/blog-post",              "type": "ARTICLE"},
    ],
}

_GH_DATA = [{
    "ghsa_id": "GHSA-test-0001",
    "severity": "critical",
    "cvss": {"score": 9.8, "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    "vulnerabilities": [{
        "package": {"name": "lxml", "ecosystem": "pip"},
        "vulnerable_version_range": "< 6.1.1",
        "first_patched_version": "6.1.1",
    }],
    "references": [
        {"url": "https://github.com/org/repo/commit/ghi789"},
        {"url": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-56171"},
        {"url": "https://example.com/other-ref"},
    ],
}]

_EPSS_DATA = {
    "data": [{"cve": "CVE-2024-56171", "epss": "0.001234", "percentile": "0.85432"}]
}

# GHSA-primary OSV response: the GHSA is the primary OSV id; CVE appears in aliases
_OSV_GHSA_PRIMARY_DATA = {
    "aliases": ["CVE-2023-4863"],
    "database_specific": {"severity": "high"},
    "affected": [{
        "package": {"name": "pillow", "ecosystem": "PyPI"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "10.0.1"}]}],
    }],
}

# Direct GHSA lookup response: single object (not a list)
_GH_GHSA_DIRECT_DATA = {
    "ghsa_id": "GHSA-test-ghsa",
    "severity": "high",
    "cvss": {"score": 8.8, "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"},
    "vulnerabilities": [{
        "package": {"name": "pillow", "ecosystem": "pip"},
        "vulnerable_version_range": "< 10.0.1",
        "first_patched_version": "10.0.1",
    }],
    "references": [
        {"url": "https://github.com/org/repo/commit/xyz000"},
    ],
}


def _mock_http(url: str, extra_headers=None):
    if "nvd.nist.gov" in url:
        return _NVD_DATA, None
    if "osv.dev" in url:
        return _OSV_DATA, None
    if "api.github.com" in url:
        return _GH_DATA, None
    if "first.org" in url:
        return _EPSS_DATA, None
    return None, None


def _mock_http_ghsa(url: str, extra_headers=None):
    """Mock for GHSA-prefixed lookups: direct GitHub endpoint returns single object."""
    if "api.github.com/advisories/GHSA-" in url:
        return _GH_GHSA_DIRECT_DATA, None
    if "osv.dev" in url:
        return _OSV_GHSA_PRIMARY_DATA, None
    return None, "unexpected call for GHSA lookup"


# ---------------------------------------------------------------------------
# Shared source JSON strings for triage tests
# ---------------------------------------------------------------------------

NVD_SOURCE = json.dumps({
    "name": "nvd",
    "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-56171",
    "advisory_id": None,
    "cvss": {"version": 3, "score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    "epss": 0.0018,
    "severity": "critical",
    "affected_range": "< 6.1.1",
    "fix_version": "6.1.1",
})

OSV_SOURCE = json.dumps({
    "name": "osv",
    "url": "https://osv.dev/vulnerability/CVE-2024-56171",
    "advisory_id": "GHSA-test-0001",
    "cvss": None,
    "epss": None,
    "severity": None,
    "affected_range": "< 6.1.1",
    "fix_version": "6.1.1",
})

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def report_dir(tmp_path):
    """Write a minimal rl-protect.report.json + requirements.txt to tmp_path."""
    (tmp_path / "rl-protect.report.json").write_text(
        json.dumps(MINIMAL_REPORT), encoding="utf-8"
    )
    (tmp_path / "requirements.txt").write_text("lxml>=6.1.0\n", encoding="utf-8")
    return tmp_path


@pytest.fixture
def plan_path(report_dir, run):
    """Create the plan from the minimal report and return the plan file path."""
    r = run(
        "plan.py", "create",
        "--report", str(report_dir / "rl-protect.report.json"),
        "--manifest-id", TEST_MANIFEST_ID,
    )
    assert r.returncode == 0, r.stderr
    return report_dir / ".rl-protect" / "plan" / "remediation-plan.db"


@pytest.fixture
def ghsa_plan_path(tmp_path, run):
    """Create a plan containing a GHSA-prefixed finding."""
    (tmp_path / "rl-protect.report.json").write_text(json.dumps(GHSA_REPORT), encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("Pillow>=8.0.0\n", encoding="utf-8")
    r = run(
        "plan.py", "create",
        "--report", str(tmp_path / "rl-protect.report.json"),
        "--manifest-id", TEST_MANIFEST_ID,
    )
    assert r.returncode == 0, r.stderr
    return tmp_path / ".rl-protect" / "plan" / "remediation-plan.db"


def _plan(path: Path) -> dict:
    r = subprocess.run(
        [sys.executable, str(_PLAN_PY), "export", "--plan", str(path)],
        capture_output=True, text=True, encoding="utf-8",
    )
    assert r.returncode == 0, f"export failed: {r.stderr}"
    return json.loads(r.stdout)["analysis"]


def _finding(path: Path, purl_fragment: str, cve: str) -> dict:
    a = _plan(path)
    for pkg in a["packages"]:
        if purl_fragment in pkg["purl"]:
            for f in pkg.get("findings", []):
                if f.get("id") == cve:
                    return f
    raise KeyError(f"{cve} not found in {purl_fragment}")


# ---------------------------------------------------------------------------
# create
# ---------------------------------------------------------------------------

class TestCreate:

    def test_exits_0(self, report_dir, run):
        r = run(
            "plan.py", "create",
            "--report", str(report_dir / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID,
        )
        assert r.returncode == 0

    def test_creates_plan_file(self, plan_path):
        assert plan_path.exists()

    def test_default_recipe_recorded(self, plan_path):
        # the scan recipe is stored so a Suppress can re-scan identically; default is release
        recipe = _plan(plan_path)["recipe"]
        assert recipe == {"check_deps": "release", "transitive_depth": None}

    def test_recipe_records_scan_params(self, report_dir, run):
        r = run("plan.py", "create",
                "--report", str(report_dir / "rl-protect.report.json"),
                "--manifest-id", TEST_MANIFEST_ID,
                "--check-deps", "release,develop,transitive", "--transitive-depth", "2")
        assert r.returncode == 0, r.stderr
        recipe = _plan(report_dir / ".rl-protect" / "plan" / "remediation-plan.db")["recipe"]
        assert recipe == {"check_deps": "release,develop,transitive", "transitive_depth": 2}

    # --- acceptance rules ---

    def _write_profile(self, tmp_path, acceptance=None):
        profile = {
            "rl-profile": {
                "schema": 1,
                "configuration": {
                    "policy": {
                        "acceptance": acceptance or {
                            "vulnerabilities": [
                                {
                                    "enabled": True,
                                    "statement": "We accept non-reachable dependencies.",
                                    "audit": {
                                        "author": "test@example.com",
                                        "timestamp": "2026-05-22T10:00:00+02:00",
                                        "reason": "No attack surface.",
                                    },
                                }
                            ]
                        }
                    }
                },
            }
        }
        p = tmp_path / "rl-profile.json"
        p.write_text(json.dumps(profile), encoding="utf-8")
        return p

    def test_create_with_profile_imports_acceptance_rules(self, report_dir, run, tmp_path):
        profile = self._write_profile(tmp_path)
        r = run(
            "plan.py", "create",
            "--report", str(report_dir / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID,
            "--profile", str(profile),
        )
        assert r.returncode == 0
        plan_path = report_dir / ".rl-protect" / "plan" / "remediation-plan.db"
        r2 = run("plan.py", "acceptance", "--plan", str(plan_path))
        assert r2.returncode == 0
        rules = json.loads(r2.stdout)
        assert "vulnerabilities" in rules
        assert rules["vulnerabilities"][0]["statement"] == "We accept non-reachable dependencies."

    def test_create_records_profile_in_plan(self, report_dir, run, tmp_path):
        import sqlite3
        profile = self._write_profile(tmp_path)
        r = run(
            "plan.py", "create",
            "--report", str(report_dir / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID,
            "--profile", str(profile),
        )
        assert r.returncode == 0
        plan_path = report_dir / ".rl-protect" / "plan" / "remediation-plan.db"
        conn = sqlite3.connect(str(plan_path))
        row = conn.execute("SELECT value FROM plan_meta WHERE key='profile'").fetchone()
        conn.close()
        assert row is not None, "profile must be recorded in plan_meta during create"
        meta = json.loads(row[0])
        assert meta["path"] == str(profile)                       # editable location recorded
        assert "acceptance" in meta["content"]["configuration"]["policy"]  # content snapshot

    def test_acceptance_returns_empty_when_no_profile(self, plan_path, run):
        r = run("plan.py", "acceptance", "--plan", str(plan_path))
        assert r.returncode == 0
        assert json.loads(r.stdout) == {}

    # --- threat model (modeling) ---

    def _write_modeling_profile(self, tmp_path, modeling):
        profile = {"rl-profile": {"schema": 1, "configuration": {"policy": {"modeling": modeling}}}}
        p = tmp_path / "rl-profile.json"
        p.write_text(json.dumps(profile), encoding="utf-8")
        return p

    def test_create_imports_modeling_and_subcommand_roundtrips(self, report_dir, run, tmp_path):
        text = "Internal CLI; config files and CLI args are operator-controlled, not attacker-reachable."
        profile = self._write_modeling_profile(tmp_path, text)
        r = run("plan.py", "create",
                "--report", str(report_dir / "rl-protect.report.json"),
                "--manifest-id", TEST_MANIFEST_ID, "--profile", str(profile))
        assert r.returncode == 0
        plan_path = report_dir / ".rl-protect" / "plan" / "remediation-plan.db"
        r2 = run("plan.py", "modeling", "--plan", str(plan_path))
        assert r2.returncode == 0
        assert json.loads(r2.stdout) == text

    def test_modeling_returns_empty_when_no_profile(self, plan_path, run):
        r = run("plan.py", "modeling", "--plan", str(plan_path))
        assert r.returncode == 0
        assert json.loads(r.stdout) == ""

    def test_export_includes_threat_model(self, report_dir, run, tmp_path):
        text = "Public-facing service; all HTTP input is attacker-controlled."
        profile = self._write_modeling_profile(tmp_path, text)
        run("plan.py", "create",
            "--report", str(report_dir / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID, "--profile", str(profile))
        plan_path = report_dir / ".rl-protect" / "plan" / "remediation-plan.db"
        assert _plan(plan_path)["threat_model"] == text     # _plan() returns the analysis dict

    # --- sync-profile: reload acceptance rules + threat model without re-applying ---

    def _full_profile(self, tmp_path, acceptance, modeling=""):
        prof = {"rl-profile": {"schema": 1, "configuration": {"policy":
                 {"acceptance": acceptance, "modeling": modeling}}}}
        p = tmp_path / "rl-profile.json"
        p.write_text(json.dumps(prof), encoding="utf-8")
        return p

    def _acc_rule(self, statement):
        return {"enabled": True, "statement": statement, "audit": {"author": "a@b.com"}}

    def test_sync_profile_reloads_current_rules(self, report_dir, run, tmp_path):
        plan_path = report_dir / ".rl-protect" / "plan" / "remediation-plan.db"
        # create with one secrets rule
        prof = self._full_profile(tmp_path, {"secrets": [self._acc_rule("accept secrets")]}, "internal tool")
        run("plan.py", "create", "--report", str(report_dir / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID, "--profile", str(prof))
        assert list(json.loads(run("plan.py", "acceptance", "--plan", str(plan_path)).stdout)) == ["secrets"]
        assert json.loads(run("plan.py", "modeling", "--plan", str(plan_path)).stdout) == "internal tool"
        # edit the profile: add a vulnerabilities rule, drop the model -> sync must mirror it
        self._full_profile(tmp_path, {"vulnerabilities": [self._acc_rule("accept non-reachable")]}, "")
        r = run("plan.py", "sync-profile", "--plan", str(plan_path), "--profile", str(prof))
        assert r.returncode == 0
        acc = json.loads(run("plan.py", "acceptance", "--plan", str(plan_path)).stdout)
        assert list(acc) == ["vulnerabilities"]                       # secrets rule removed, vuln added
        assert "secrets" not in acc                                   # removal reflected
        assert json.loads(run("plan.py", "modeling", "--plan", str(plan_path)).stdout) == ""  # model cleared

    def test_sync_profile_clears_when_all_removed(self, report_dir, run, tmp_path):
        plan_path = report_dir / ".rl-protect" / "plan" / "remediation-plan.db"
        prof = self._full_profile(tmp_path, {"secrets": [self._acc_rule("accept secrets")]})
        run("plan.py", "create", "--report", str(report_dir / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID, "--profile", str(prof))
        self._full_profile(tmp_path, {})                              # user removed every rule
        run("plan.py", "sync-profile", "--plan", str(plan_path), "--profile", str(prof))
        assert json.loads(run("plan.py", "acceptance", "--plan", str(plan_path)).stdout) == {}

    def test_create_with_missing_profile_warns_but_succeeds(self, report_dir, run, tmp_path):
        r = run(
            "plan.py", "create",
            "--report", str(report_dir / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID,
            "--profile", str(tmp_path / "nonexistent.json"),
        )
        assert r.returncode == 0
        assert "Warning" in r.stderr

    def test_create_records_source_manifest_for_lock_scan(self, report_dir, run):
        # When the scanned file is a lock file, the paired source manifest is recorded on the
        # manifests row and surfaced in export.analysis.manifests[].source.
        r = run(
            "plan.py", "create",
            "--report", str(report_dir / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID,
            "--manifest", "poetry.lock",
            "--source-manifest", str(report_dir / "pyproject.toml"),
        )
        assert r.returncode == 0, r.stderr
        plan_path = report_dir / ".rl-protect" / "plan" / "remediation-plan.db"
        manifests = _plan(plan_path)["report"]["manifests"]
        assert manifests[0]["file"] == "poetry.lock"
        assert manifests[0]["source"].endswith("pyproject.toml")

    def test_create_without_source_manifest_is_none(self, plan_path):
        # A source-manifest-less create (the default) leaves source null — no behavioural change.
        assert _plan(plan_path)["report"]["manifests"][0]["source"] is None

    def test_acceptance_rules_survive_second_create_call(self, report_dir, run, tmp_path):
        # Acceptance rules written on the first create must still be present
        # after a second create call merges a new manifest into the same plan.
        profile = self._write_profile(tmp_path)
        run(
            "plan.py", "create",
            "--report", str(report_dir / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID,
            "--profile", str(profile),
        )
        run(
            "plan.py", "create",
            "--report", str(report_dir / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID_2,
        )
        plan_path = report_dir / ".rl-protect" / "plan" / "remediation-plan.db"
        rules = json.loads(run("plan.py", "acceptance", "--plan", str(plan_path)).stdout)
        assert "vulnerabilities" in rules

    def test_second_create_without_reset_accumulates(self, report_dir, run):
        # Guard the very problem --reset fixes: a re-scan with a fresh UUID and no --reset
        # stacks a second manifest's rows on top of the first, doubling the manifest set.
        for mid in (TEST_MANIFEST_ID, TEST_MANIFEST_ID_2):
            r = run("plan.py", "create",
                    "--report", str(report_dir / "rl-protect.report.json"),
                    "--manifest-id", mid)
            assert r.returncode == 0, r.stderr
        plan_path = report_dir / ".rl-protect" / "plan" / "remediation-plan.db"
        assert len(_plan(plan_path)["report"]["manifests"]) == 2

    def test_reset_starts_fresh(self, report_dir, run):
        # --reset on a re-scan clears the prior scan so only the new manifest remains.
        run("plan.py", "create",
            "--report", str(report_dir / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID)
        r = run("plan.py", "create",
                "--report", str(report_dir / "rl-protect.report.json"),
                "--manifest-id", TEST_MANIFEST_ID_2, "--reset")
        assert r.returncode == 0, r.stderr
        plan_path = report_dir / ".rl-protect" / "plan" / "remediation-plan.db"
        manifests = _plan(plan_path)["report"]["manifests"]
        assert len(manifests) == 1
        assert manifests[0]["id"] == TEST_MANIFEST_ID_2

    def test_reset_on_absent_plan_is_fine(self, report_dir, run):
        # --reset on a first-ever scan (no plan yet) must not error.
        r = run("plan.py", "create",
                "--report", str(report_dir / "rl-protect.report.json"),
                "--manifest-id", TEST_MANIFEST_ID, "--reset")
        assert r.returncode == 0, r.stderr
        plan_path = report_dir / ".rl-protect" / "plan" / "remediation-plan.db"
        assert plan_path.exists()

    def test_reset_without_profile_preserves_acceptance_and_model(self, report_dir, run, tmp_path):
        # --reset drops the whole plan DB, but the profile-derived globals (acceptance rules and
        # threat model) are re-seeded only by a --profile create. A no-profile reset re-scan must
        # carry them across the reset — otherwise it silently wipes the risk-acceptance policy the
        # assessor still relies on.
        plan_path = report_dir / ".rl-protect" / "plan" / "remediation-plan.db"
        prof = self._full_profile(tmp_path, {"secrets": [self._acc_rule("accept secrets")]}, "internal tool")
        run("plan.py", "create", "--report", str(report_dir / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID, "--profile", str(prof))
        r = run("plan.py", "create", "--report", str(report_dir / "rl-protect.report.json"),
                "--manifest-id", TEST_MANIFEST_ID_2, "--reset")
        assert r.returncode == 0, r.stderr
        assert list(json.loads(run("plan.py", "acceptance", "--plan", str(plan_path)).stdout)) == ["secrets"]
        assert json.loads(run("plan.py", "modeling", "--plan", str(plan_path)).stdout) == "internal tool"

    def test_reset_with_profile_reloads_from_profile(self, report_dir, run, tmp_path):
        # A --reset create WITH --profile reloads the globals from that profile — the prior plan's
        # values must not shadow the new profile's.
        plan_path = report_dir / ".rl-protect" / "plan" / "remediation-plan.db"
        old = self._full_profile(tmp_path, {"secrets": [self._acc_rule("old rule")]}, "old model")
        run("plan.py", "create", "--report", str(report_dir / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID, "--profile", str(old))
        new_dir = tmp_path / "new"
        new_dir.mkdir()
        new = self._full_profile(new_dir, {"vulnerabilities": [self._acc_rule("new rule")]}, "new model")
        r = run("plan.py", "create", "--report", str(report_dir / "rl-protect.report.json"),
                "--manifest-id", TEST_MANIFEST_ID_2, "--reset", "--profile", str(new))
        assert r.returncode == 0, r.stderr
        assert list(json.loads(run("plan.py", "acceptance", "--plan", str(plan_path)).stdout)) == ["vulnerabilities"]
        assert json.loads(run("plan.py", "modeling", "--plan", str(plan_path)).stdout) == "new model"

    def test_export_produces_valid_json(self, plan_path):
        r = subprocess.run(
            [sys.executable, str(_PLAN_PY), "export", "--plan", str(plan_path)],
            capture_output=True, text=True, encoding="utf-8",
        )
        assert r.returncode == 0
        json.loads(r.stdout)

    def test_root_key_is_analysis(self, plan_path):
        data = _plan(plan_path)
        assert "schema" in data and "packages" in data

    def test_schema_is_2(self, plan_path):
        assert _plan(plan_path)["schema"] == 2

    def test_manifest_auto_detected(self, plan_path):
        assert _plan(plan_path)["report"]["manifests"][0]["file"] == "requirements.txt"

    def test_assessed_at_set(self, plan_path):
        assert _plan(plan_path)["report"]["manifests"][0]["assessed_at"] is not None

    def test_triaged_at_null(self, plan_path):
        assert _plan(plan_path)["report"]["triaged_at"] is None

    def test_remediated_at_null(self, plan_path):
        assert _plan(plan_path)["report"]["remediated_at"] is None

    def test_package_count(self, plan_path):
        assert _plan(plan_path)["summary"]["packages"] == 3

    def test_overall_reject(self, plan_path):
        assert _plan(plan_path)["summary"]["overall"] == "REJECT"

    def test_reject_count(self, plan_path):
        assert _plan(plan_path)["summary"]["recommendations"]["reject"] == 1

    def test_warn_count(self, plan_path):
        assert _plan(plan_path)["summary"]["recommendations"]["warn"] == 1

    def test_approve_count(self, plan_path):
        assert _plan(plan_path)["summary"]["recommendations"]["approve"] == 1

    def test_p1_findings_count(self, plan_path):
        assert _plan(plan_path)["summary"]["findings"]["1"] == 3

    def test_p2_findings_count(self, plan_path):
        assert _plan(plan_path)["summary"]["findings"]["2"] == 2

    def test_implementation_null(self, plan_path):
        assert _plan(plan_path)["implementation"] is None

    def test_package_has_dependencies_field(self, plan_path):
        assert "dependencies" in _plan(plan_path)["packages"][0]

    def test_all_packages_have_dependencies(self, plan_path):
        assert all("dependencies" in p for p in _plan(plan_path)["packages"])

    def test_lxml_has_four_findings(self, plan_path):
        lxml = next(p for p in _plan(plan_path)["packages"] if "lxml" in p["purl"])
        assert len(lxml["findings"]) == 4

    def test_findings_is_list(self, plan_path):
        for pkg in _plan(plan_path)["packages"]:
            assert isinstance(pkg["findings"], list)

    def test_finding_has_id_field(self, plan_path):
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["id"] == "CVE-2024-56171"

    def test_label_matches_report_summary(self, plan_path):
        f = _finding(plan_path, "lxml", "CVE-2024-56171")
        assert f["label"] == "Use-after-free in xmlSchemaIDCFillNodeTables."

    def test_hardening_warning_creates_finding(self, plan_path):
        f = _finding(plan_path, "lxml", "SQ14125")
        assert f["type"] == "hardening"
        assert f["priority"] == 2
        assert f["assessment"]["status"] == "warning"

    def test_secret_fail_creates_finding(self, plan_path):
        f = _finding(plan_path, "lxml", "SQ34101")
        assert f["type"] == "secrets"
        assert f["priority"] == 1

    def test_passing_policy_not_in_findings(self, plan_path):
        lxml = next(p for p in _plan(plan_path)["packages"] if "lxml" in p["purl"])
        assert all(f["id"] != "SQ14126" for f in lxml["findings"])

    def test_vulnerability_policy_code_not_in_findings(self, plan_path):
        lxml = next(p for p in _plan(plan_path)["packages"] if "lxml" in p["purl"])
        ids = {f["id"] for f in lxml["findings"]}
        assert "SQ31102" not in ids
        assert "SQ31104" not in ids

    def test_non_vulnerability_policy_codes_in_findings(self, plan_path):
        lxml = next(p for p in _plan(plan_path)["packages"] if "lxml" in p["purl"])
        ids = {f["id"] for f in lxml["findings"]}
        assert "SQ14125" in ids
        assert "SQ34101" in ids

    def test_cve_56171_priority_is_1(self, plan_path):
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["priority"] == 1

    def test_cve_56171_exploit_preserved(self, plan_path):
        assert "EXISTS" in _finding(plan_path, "lxml", "CVE-2024-56171")["assessment"]["exploit"]

    def test_cve_56171_cvss_score(self, plan_path):
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["assessment"]["cvss"]["score"] == 9.8

    def test_triage_null(self, plan_path):
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["triage"] is None

    def test_remediation_null(self, plan_path):
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["remediation"] is None

    def test_export_surfaces_transitive_sources_from_assessment(self, plan_path):
        # transitive_sources lives inside the assessment JSON blob; export must
        # promote it to a top-level field on the finding so make-report.py can
        # use it without re-parsing the assessment.
        conn = sqlite3.connect(str(plan_path))
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT assessment FROM findings WHERE id='CVE-2024-56171' LIMIT 1"
        ).fetchone()
        assessment = json.loads(row["assessment"])
        assessment["transitive_sources"] = ["pkg:pypi/requests@2.33.1"]
        conn.execute(
            "UPDATE findings SET assessment=? WHERE id='CVE-2024-56171'",
            (json.dumps(assessment),),
        )
        conn.commit()
        conn.close()

        f = _finding(plan_path, "lxml", "CVE-2024-56171")
        assert f["transitive_sources"] == ["pkg:pypi/requests@2.33.1"]

    def test_export_transitive_sources_none_when_absent(self, plan_path):
        # Findings without transitive_sources in the assessment must export
        # the field as None (not missing), so callers can always key on it.
        f = _finding(plan_path, "requests", "CVE-2024-39689")
        assert "transitive_sources" in f
        assert f["transitive_sources"] is None

    def test_reachability_state_in_triage(self, plan_path):
        r = _finding(plan_path, "lxml", "CVE-2024-56171")["assessment"]["reachability"]
        assert r["state"] == "in_triage"
        assert "justification" in r
        assert "detail" in r

    def test_certifi_cve_priority_is_2(self, plan_path):
        assert _finding(plan_path, "requests", "CVE-2024-39689")["priority"] == 2

    def test_safe_package_has_no_findings(self, plan_path):
        safe = next(p for p in _plan(plan_path)["packages"] if "safe-lib" in p["purl"])
        assert safe["findings"] == []

    def test_missing_report_exits_2(self, tmp_path, run):
        r = run(
            "plan.py", "create",
            "--report", str(tmp_path / "nonexistent.json"),
            "--manifest-id", TEST_MANIFEST_ID,
        )
        assert r.returncode == 2

    def test_malicious_classification_captured(self, plan_path):
        lxml = next(p for p in _plan(plan_path)["packages"] if "lxml" in p["purl"])
        assert len(lxml["classifications"]) == 1
        c = lxml["classifications"][0]
        assert c["result"] == "Test.Malware.SupplyChain"
        assert c["hashes"]["sha1"] == "aabbccdd"

    def test_clean_package_has_empty_classifications(self, plan_path):
        safe = next(p for p in _plan(plan_path)["packages"] if "safe-lib" in p["purl"])
        assert safe["classifications"] == []

    def test_assessment_override_captured(self, plan_path):
        req = next(p for p in _plan(plan_path)["packages"] if "requests" in p["purl"])
        assert len(req["overrides"]) == 1
        ov = req["overrides"][0]
        assert ov["type"] == "assessment"
        assert ov["category"] == "vulnerabilities"
        assert ov["to_status"] == "pass"
        assert ov["author"] == "test-author"

    def test_manifest_flag_overrides_detection(self, report_dir, run):
        r = run(
            "plan.py", "create",
            "--report", str(report_dir / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID,
            "--manifest", "pyproject.toml",
        )
        assert r.returncode == 0
        p = report_dir / ".rl-protect" / "plan" / "remediation-plan.db"
        assert _plan(p)["report"]["manifests"][0]["file"] == "pyproject.toml"

    def test_manifests_is_list(self, plan_path):
        assert isinstance(_plan(plan_path)["report"]["manifests"], list)

    def test_manifests_has_one_entry(self, plan_path):
        assert len(_plan(plan_path)["report"]["manifests"]) == 1

    def test_manifest_entry_has_required_fields(self, plan_path):
        m = _plan(plan_path)["report"]["manifests"][0]
        for field in ("id", "file", "report", "assessed_at"):
            assert field in m, f"missing field: {field}"

    def test_manifest_id_is_uuid(self, plan_path):
        import uuid
        mid = _plan(plan_path)["report"]["manifests"][0]["id"]
        uuid.UUID(mid)  # raises ValueError if not a valid UUID

    def test_manifest_id_matches_caller_supplied_value(self, plan_path):
        assert _plan(plan_path)["report"]["manifests"][0]["id"] == TEST_MANIFEST_ID

    def test_manifest_report_filename(self, plan_path):
        assert _plan(plan_path)["report"]["manifests"][0]["report"] == "rl-protect.report.json"

    def test_all_packages_have_manifest_id(self, plan_path):
        assert all("manifest_id" in p for p in _plan(plan_path)["packages"])

    def test_package_manifest_id_matches_manifest(self, plan_path):
        plan = _plan(plan_path)
        manifest_id = plan["report"]["manifests"][0]["id"]
        assert all(p["manifest_id"] == manifest_id for p in plan["packages"])

    def test_top_level_dependencies_fallback(self, report_dir, run):
        report = json.loads((report_dir / "rl-protect.report.json").read_text(encoding="utf-8"))
        report["analysis"]["report"]["packages"][0]["dependencies"] = ["pkg:pypi/dep@1.0.0"]
        (report_dir / "rl-protect.report.json").write_text(json.dumps(report), encoding="utf-8")
        run(
            "plan.py", "create",
            "--report", str(report_dir / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID,
        )
        lxml = next(p for p in _plan(report_dir / ".rl-protect" / "plan" / "remediation-plan.db")["packages"] if "lxml" in p["purl"])
        assert "pkg:pypi/dep@1.0.0" in lxml["dependencies"]


# ---------------------------------------------------------------------------
# create --merge
# ---------------------------------------------------------------------------

class TestMerge:

    @pytest.fixture
    def npm_report_path(self, report_dir):
        """Write npm report and package.json into the same directory."""
        path = report_dir / "npm.rl-protect.report.json"
        path.write_text(json.dumps(NPM_REPORT), encoding="utf-8")
        (report_dir / "package.json").write_text('{"dependencies":{"lodash":"4.17.20"}}', encoding="utf-8")
        return path

    @pytest.fixture
    def merged_plan_path(self, report_dir, npm_report_path, run):
        r1 = run(
            "plan.py", "create",
            "--report", str(report_dir / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID,
        )
        assert r1.returncode == 0, r1.stderr
        r2 = run(
            "plan.py", "create",
            "--report", str(npm_report_path),
            "--manifest-id", TEST_MANIFEST_ID_2,
            "--manifest", "package.json",
        )
        assert r2.returncode == 0, r2.stderr
        return report_dir / ".rl-protect" / "plan" / "remediation-plan.db"

    def test_merge_exits_0(self, report_dir, npm_report_path, run):
        run(
            "plan.py", "create",
            "--report", str(report_dir / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID,
        )
        r = run(
            "plan.py", "create",
            "--report", str(npm_report_path),
            "--manifest-id", TEST_MANIFEST_ID_2,
            "--manifest", "package.json",
        )
        assert r.returncode == 0

    def test_two_manifests_after_merge(self, merged_plan_path):
        assert len(_plan(merged_plan_path)["report"]["manifests"]) == 2

    def test_manifest_ids_are_distinct(self, merged_plan_path):
        ids = [m["id"] for m in _plan(merged_plan_path)["report"]["manifests"]]
        assert ids[0] != ids[1]

    def test_both_manifest_files_recorded(self, merged_plan_path):
        files = {m["file"] for m in _plan(merged_plan_path)["report"]["manifests"]}
        assert "requirements.txt" in files
        assert "package.json" in files

    def test_packages_from_both_ecosystems_present(self, merged_plan_path):
        purls = {p["purl"] for p in _plan(merged_plan_path)["packages"]}
        assert any("lxml" in p for p in purls)
        assert any("lodash" in p for p in purls)

    def test_package_count_after_merge(self, merged_plan_path):
        assert _plan(merged_plan_path)["summary"]["packages"] == 4

    def test_overall_still_reject_after_merge(self, merged_plan_path):
        assert _plan(merged_plan_path)["summary"]["overall"] == "REJECT"

    def test_packages_reference_correct_manifest(self, merged_plan_path):
        plan = _plan(merged_plan_path)
        valid_ids = {m["id"] for m in plan["report"]["manifests"]}
        for pkg in plan["packages"]:
            assert pkg["manifest_id"] in valid_ids

    def test_python_packages_reference_python_manifest(self, merged_plan_path):
        plan = _plan(merged_plan_path)
        python_manifest_id = next(m["id"] for m in plan["report"]["manifests"] if m["file"] == "requirements.txt")
        for pkg in plan["packages"]:
            if "pypi" in pkg["purl"]:
                assert pkg["manifest_id"] == python_manifest_id

    def test_npm_package_references_npm_manifest(self, merged_plan_path):
        plan = _plan(merged_plan_path)
        npm_manifest_id = next(m["id"] for m in plan["report"]["manifests"] if m["file"] == "package.json")
        for pkg in plan["packages"]:
            if "npm" in pkg["purl"]:
                assert pkg["manifest_id"] == npm_manifest_id

    def test_create_is_idempotent_for_same_manifest_id(self, report_dir, run):
        """Calling create twice with the same manifest-id does not duplicate packages."""
        run(
            "plan.py", "create",
            "--report", str(report_dir / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID,
        )
        run(
            "plan.py", "create",
            "--report", str(report_dir / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID,
        )
        purls = [p["purl"] for p in _plan(report_dir / ".rl-protect" / "plan" / "remediation-plan.db")["packages"]]
        assert len(purls) == len(set(purls))

    def test_second_create_without_existing_plan_creates_fresh(self, report_dir, run):
        out = report_dir / ".rl-protect" / "plan" / "remediation-plan.db"
        assert not out.exists()
        r = run(
            "plan.py", "create",
            "--report", str(report_dir / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID,
        )
        assert r.returncode == 0
        assert out.exists()
        assert len(_plan(out)["report"]["manifests"]) == 1


# ---------------------------------------------------------------------------
# accept-governance  (governance block acceptance overlay)
# ---------------------------------------------------------------------------

class TestAcceptGovernance:

    def _gov_plan(self, tmp_path, run):
        report = {"analysis": {"schema": 1, "report": {"packages": [{
            "purl": "pkg:pypi/ruff@0.15.20",
            "analysis": {"recommendation": "REJECT", "assessment": {},
                         "policy": {"violations": {},
                                    "governance": [{"status": "blocked",
                                                    "reason": "Version published 1 day(s) ago"}]}}}]}}}
        (tmp_path / "rl-protect.report.json").write_text(json.dumps(report), encoding="utf-8")
        (tmp_path / "requirements.txt").write_text("ruff==0.15.20\n", encoding="utf-8")
        r = run("plan.py", "create", "--report", str(tmp_path / "rl-protect.report.json"),
                "--manifest-id", TEST_MANIFEST_ID)
        assert r.returncode == 0, r.stderr
        return tmp_path / ".rl-protect" / "plan" / "remediation-plan.db"

    def _gov(self, path):
        for pkg in _plan(path)["packages"]:
            if "ruff@0.15.20" in pkg["purl"]:
                return pkg.get("governance") or []
        raise KeyError("ruff")

    def test_accept_governance_stamps_acceptance(self, tmp_path, run):
        plan = self._gov_plan(tmp_path, run)
        r = run("plan.py", "accept-governance", "--plan", str(plan),
                "--manifest", TEST_MANIFEST_ID, "--purl", "pkg:pypi/ruff@0.15.20",
                "--statement", "We accept fresh tooling.",
                "--author", "t@example.com", "--reason", "dev tool")
        assert r.returncode == 0, r.stderr
        acc = self._gov(plan)[0]["acceptance"]
        assert acc["statement"] == "We accept fresh tooling."
        assert acc["audit"]["author"] == "t@example.com"

    def test_accept_governance_no_block_errors(self, plan_path, run):
        # lxml in the minimal plan has no governance block -> error, exit non-zero
        r = run("plan.py", "accept-governance", "--plan", str(plan_path),
                "--manifest", TEST_MANIFEST_ID, "--purl", "pkg:pypi/lxml@6.1.0",
                "--statement", "x", "--author", "t@example.com", "--reason", "y")
        assert r.returncode != 0
        assert "governance" in r.stderr.lower()

    def test_accept_governance_requires_audit_without_clear(self, tmp_path, run):
        plan = self._gov_plan(tmp_path, run)
        r = run("plan.py", "accept-governance", "--plan", str(plan),
                "--manifest", TEST_MANIFEST_ID, "--purl", "pkg:pypi/ruff@0.15.20")
        assert r.returncode != 0
        assert "statement" in r.stderr.lower()

    def test_clear_reverts_acceptance(self, tmp_path, run):
        plan = self._gov_plan(tmp_path, run)
        run("plan.py", "accept-governance", "--plan", str(plan),
            "--manifest", TEST_MANIFEST_ID, "--purl", "pkg:pypi/ruff@0.15.20",
            "--statement", "We accept fresh tooling.",
            "--author", "t@example.com", "--reason", "dev tool")
        assert "acceptance" in self._gov(plan)[0]
        r = run("plan.py", "accept-governance", "--plan", str(plan),
                "--manifest", TEST_MANIFEST_ID, "--purl", "pkg:pypi/ruff@0.15.20", "--clear")
        assert r.returncode == 0, r.stderr
        assert "acceptance" not in self._gov(plan)[0]

    def test_clear_with_no_acceptance_errors(self, tmp_path, run):
        plan = self._gov_plan(tmp_path, run)
        r = run("plan.py", "accept-governance", "--plan", str(plan),
                "--manifest", TEST_MANIFEST_ID, "--purl", "pkg:pypi/ruff@0.15.20", "--clear")
        assert r.returncode != 0
        assert "revert" in r.stderr.lower()


# ---------------------------------------------------------------------------
# triage-lookup helpers (pure unit tests — no subprocess, no HTTP)
# ---------------------------------------------------------------------------

class TestTriageLookupHelpers:

    def test_extract_nvd_score(self):
        assert _plan_mod._extract_nvd(_NVD_DATA, "CVE-2024-56171")["cvss"]["score"] == 9.8

    def test_extract_nvd_severity(self):
        assert _plan_mod._extract_nvd(_NVD_DATA, "CVE-2024-56171")["severity"] == "critical"

    def test_extract_nvd_vector_present(self):
        assert _plan_mod._extract_nvd(_NVD_DATA, "CVE-2024-56171")["cvss"]["vector"] is not None

    def test_extract_nvd_name(self):
        assert _plan_mod._extract_nvd(_NVD_DATA, "CVE-2024-56171")["name"] == "nvd"

    def test_extract_nvd_none_response(self):
        src = _plan_mod._extract_nvd(None, "CVE-2024-56171")
        assert src["cvss"] is None and src["severity"] is None

    def test_extract_nvd_empty_vulnerabilities(self):
        assert _plan_mod._extract_nvd({"vulnerabilities": []}, "CVE-2024-56171")["cvss"] is None

    def test_extract_osv_fix_version(self):
        assert _plan_mod._extract_osv(_OSV_DATA, "CVE-2024-56171", "lxml")["fix_version"] == "6.1.1"

    def test_extract_osv_affected_range(self):
        ar = _plan_mod._extract_osv(_OSV_DATA, "CVE-2024-56171", "lxml")["affected_range"]
        assert "6.1.1" in ar

    def test_extract_osv_ghsa_advisory_id(self):
        assert _plan_mod._extract_osv(_OSV_DATA, "CVE-2024-56171", "lxml")["advisory_id"] == "GHSA-test-0001"

    def test_extract_osv_not_found(self):
        assert _plan_mod._extract_osv({"code": 5}, "CVE-2024-56171", "lxml")["fix_version"] is None

    def test_extract_osv_none_response(self):
        assert _plan_mod._extract_osv(None, "CVE-2024-56171", "lxml")["fix_version"] is None

    def test_extract_github_fix_version(self):
        assert _plan_mod._extract_github(_GH_DATA, "CVE-2024-56171", "lxml")["fix_version"] == "6.1.1"

    def test_extract_github_severity(self):
        assert _plan_mod._extract_github(_GH_DATA, "CVE-2024-56171", "lxml")["severity"] == "critical"

    def test_extract_github_advisory_id(self):
        assert _plan_mod._extract_github(_GH_DATA, "CVE-2024-56171", "lxml")["advisory_id"] == "GHSA-test-0001"

    def test_extract_github_empty_list(self):
        assert _plan_mod._extract_github([], "CVE-2024-56171", "lxml")["fix_version"] is None

    def test_extract_github_none_response(self):
        assert _plan_mod._extract_github(None, "CVE-2024-56171", "lxml")["severity"] is None

    def test_extract_epss_score(self):
        score, pct = _plan_mod._extract_epss(_EPSS_DATA, "CVE-2024-56171")
        assert score == pytest.approx(0.001234)
        assert pct == pytest.approx(0.85432)

    def test_extract_epss_case_insensitive(self):
        score, _ = _plan_mod._extract_epss(_EPSS_DATA, "cve-2024-56171")
        assert score is not None

    def test_extract_epss_none_response(self):
        score, pct = _plan_mod._extract_epss(None, "CVE-2024-56171")
        assert score is None and pct is None

    def test_parse_osv_ranges_ecosystem(self):
        affected = [{
            "package": {"name": "lxml", "ecosystem": "PyPI"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "6.1.1"}]}],
        }]
        ar, fv = _plan_mod._parse_osv_ranges(affected, "lxml")
        assert fv == "6.1.1"
        assert ar is not None

    def test_parse_osv_ranges_semver(self):
        affected = [{
            "package": {"name": "pkg"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.3"}]}],
        }]
        _, fv = _plan_mod._parse_osv_ranges(affected, "pkg")
        assert fv == "1.2.3"

    def test_parse_osv_ranges_introduced_in_range(self):
        affected = [{
            "package": {"name": "pkg"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.3"}]}],
        }]
        ar, _ = _plan_mod._parse_osv_ranges(affected, "pkg")
        assert ">= 1.0.0" in ar

    def test_parse_osv_ranges_no_fixed(self):
        affected = [{
            "package": {"name": "pkg"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
        }]
        ar, fv = _plan_mod._parse_osv_ranges(affected, "pkg")
        assert fv is None

    def test_pkg_name_from_purl_pypi(self):
        assert _plan_mod._pkg_name_from_purl("pkg:pypi/requests@2.33.1") == "requests"

    def test_pkg_name_from_purl_npm(self):
        assert _plan_mod._pkg_name_from_purl("pkg:npm/lodash@4.17.20") == "lodash"

    def test_pkg_name_from_purl_with_qualifier(self):
        assert _plan_mod._pkg_name_from_purl("pkg:pypi/lxml@6.1.0?arch=x86_64") == "lxml"

    def test_pkg_name_from_purl_bare_name(self):
        assert _plan_mod._pkg_name_from_purl("lxml") == "lxml"

    # GHSA-primary OSV: advisory_id must be the GHSA itself, not searched in aliases
    def test_extract_osv_ghsa_primary_advisory_id(self):
        src = _plan_mod._extract_osv(_OSV_GHSA_PRIMARY_DATA, "GHSA-test-ghsa", "pillow")
        assert src["advisory_id"] == "GHSA-test-ghsa"

    def test_extract_osv_ghsa_primary_fix_version(self):
        src = _plan_mod._extract_osv(_OSV_GHSA_PRIMARY_DATA, "GHSA-test-ghsa", "pillow")
        assert src["fix_version"] == "10.0.1"

    def test_extract_osv_cve_primary_advisory_id_from_aliases(self):
        # CVE-primary path: GHSA must come from aliases[] (existing behavior unchanged)
        src = _plan_mod._extract_osv(_OSV_DATA, "CVE-2024-56171", "lxml")
        assert src["advisory_id"] == "GHSA-test-0001"

    # GitHub single-object response (direct GHSA endpoint)
    def test_extract_github_single_object_fix_version(self):
        src = _plan_mod._extract_github(_GH_GHSA_DIRECT_DATA, "GHSA-test-ghsa", "pillow")
        assert src["fix_version"] == "10.0.1"

    def test_extract_github_single_object_advisory_id(self):
        src = _plan_mod._extract_github(_GH_GHSA_DIRECT_DATA, "GHSA-test-ghsa", "pillow")
        assert src["advisory_id"] == "GHSA-test-ghsa"

    def test_extract_github_single_object_severity(self):
        src = _plan_mod._extract_github(_GH_GHSA_DIRECT_DATA, "GHSA-test-ghsa", "pillow")
        assert src["severity"] == "high"

    def test_extract_github_single_object_cvss(self):
        src = _plan_mod._extract_github(_GH_GHSA_DIRECT_DATA, "GHSA-test-ghsa", "pillow")
        assert src["cvss"]["score"] == pytest.approx(8.8)

    def test_extract_github_cvss_version_from_v31_vector(self):
        # A CVSS:3.1 vector must be recorded as version 3, not blindly hardcoded.
        assert _plan_mod._extract_github(_GH_DATA, "CVE-2024-56171", "lxml")["cvss"]["version"] == 3

    def test_extract_github_cvss_version_from_v4_vector(self):
        # A CVSS v4 vector must be recorded as version 4 (previously mislabeled as 3).
        data = [{
            "ghsa_id": "GHSA-test-v4",
            "severity": "critical",
            "cvss": {"score": 9.3, "vector_string": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H"},
            "vulnerabilities": [{
                "package": {"name": "lxml", "ecosystem": "pip"},
                "vulnerable_version_range": "< 6.1.1",
                "first_patched_version": "6.1.1",
            }],
        }]
        src = _plan_mod._extract_github(data, "CVE-2024-56171", "lxml")
        assert src["cvss"]["version"] == 4
        assert src["cvss"]["score"] == pytest.approx(9.3)

    def test_extract_github_cvss_version_no_vector_defaults_3(self):
        # No vector string → default to version 3 (legacy GitHub cvss payloads).
        data = [{
            "ghsa_id": "GHSA-test-nov",
            "severity": "high",
            "cvss": {"score": 7.5, "vector_string": None},
            "vulnerabilities": [{
                "package": {"name": "lxml", "ecosystem": "pip"},
                "vulnerable_version_range": "< 6.1.1",
                "first_patched_version": "6.1.1",
            }],
        }]
        assert _plan_mod._extract_github(data, "CVE-2024-56171", "lxml")["cvss"]["version"] == 3

    # --- _empty_source ---

    def test_empty_source_has_references_list(self):
        assert _plan_mod._empty_source("nvd", "https://example.com")["references"] == []

    # --- _extract_nvd references ---

    def test_extract_nvd_references_exploit_tag(self):
        refs = _plan_mod._extract_nvd(_NVD_DATA, "CVE-2024-56171")["references"]
        assert any(r["type"] == "exploit" and "exploit-db.com" in r["url"] for r in refs)

    def test_extract_nvd_references_patch_tag(self):
        refs = _plan_mod._extract_nvd(_NVD_DATA, "CVE-2024-56171")["references"]
        assert any(r["type"] == "patch" and "/commit/" in r["url"] for r in refs)

    def test_extract_nvd_references_vendor_advisory_tag(self):
        refs = _plan_mod._extract_nvd(_NVD_DATA, "CVE-2024-56171")["references"]
        assert any(r["type"] == "vendor_advisory" and "redhat" in r["url"] for r in refs)

    def test_extract_nvd_references_url_fallback_exploit(self):
        # packetstorm has no NVD tags in mock data → URL heuristic classifies as exploit
        refs = _plan_mod._extract_nvd(_NVD_DATA, "CVE-2024-56171")["references"]
        ps_ref = next((r for r in refs if "packetstormsecurity" in r["url"]), None)
        assert ps_ref is not None
        assert ps_ref["type"] == "exploit"

    def test_extract_nvd_references_unknown_url_is_other(self):
        refs = _plan_mod._extract_nvd(_NVD_DATA, "CVE-2024-56171")["references"]
        example_ref = next((r for r in refs if "example.com" in r["url"]), None)
        assert example_ref is not None
        assert example_ref["type"] == "other"

    def test_extract_nvd_no_references_key(self):
        data = {"vulnerabilities": [{"cve": {"metrics": {}}}]}
        assert _plan_mod._extract_nvd(data, "CVE-X")["references"] == []

    # --- _extract_osv references ---

    def test_extract_osv_references_fix_type(self):
        refs = _plan_mod._extract_osv(_OSV_DATA, "CVE-2024-56171", "lxml")["references"]
        assert any(r["type"] == "patch" and "/commit/" in r["url"] for r in refs)

    def test_extract_osv_references_url_fallback_vendor(self):
        # WEB type + ubuntu.com/security URL → vendor_advisory via URL fallback
        refs = _plan_mod._extract_osv(_OSV_DATA, "CVE-2024-56171", "lxml")["references"]
        ubuntu_ref = next((r for r in refs if "ubuntu.com" in r["url"]), None)
        assert ubuntu_ref is not None
        assert ubuntu_ref["type"] == "vendor_advisory"

    def test_extract_osv_references_article_type(self):
        refs = _plan_mod._extract_osv(_OSV_DATA, "CVE-2024-56171", "lxml")["references"]
        assert any(r["type"] == "article" for r in refs)

    def test_extract_osv_no_references_key(self):
        data = {k: v for k, v in _OSV_DATA.items() if k != "references"}
        assert _plan_mod._extract_osv(data, "CVE-2024-56171", "lxml")["references"] == []

    # --- _extract_github references ---

    def test_extract_github_references_commit(self):
        refs = _plan_mod._extract_github(_GH_DATA, "CVE-2024-56171", "lxml")["references"]
        assert any(r["type"] == "patch" and "/commit/" in r["url"] for r in refs)

    def test_extract_github_references_vendor_advisory(self):
        refs = _plan_mod._extract_github(_GH_DATA, "CVE-2024-56171", "lxml")["references"]
        assert any(r["type"] == "vendor_advisory" and "msrc" in r["url"] for r in refs)

    def test_extract_github_references_other(self):
        refs = _plan_mod._extract_github(_GH_DATA, "CVE-2024-56171", "lxml")["references"]
        assert any(r["type"] == "other" and "example.com" in r["url"] for r in refs)

    def test_extract_github_no_references_key(self):
        data = [{k: v for k, v in _GH_DATA[0].items() if k != "references"}]
        assert _plan_mod._extract_github(data, "CVE-2024-56171", "lxml")["references"] == []


# ---------------------------------------------------------------------------
# URL reference classifier
# ---------------------------------------------------------------------------

class TestRefClassification:

    def test_exploit_db(self):
        assert _plan_mod._classify_ref_by_url("https://exploit-db.com/exploits/12345") == "exploit"

    def test_packetstorm(self):
        assert _plan_mod._classify_ref_by_url("https://packetstormsecurity.com/files/test.txt") == "exploit"

    def test_vulhub(self):
        assert _plan_mod._classify_ref_by_url("https://vulhub.org/environments/django/CVE-2021-35042/") == "exploit"

    def test_seclists_fulldisclosure_is_article(self):
        assert _plan_mod._classify_ref_by_url("http://seclists.org/fulldisclosure/2025/Apr/10") == "article"

    def test_commit_github(self):
        assert _plan_mod._classify_ref_by_url("https://github.com/org/repo/commit/abc123def456") == "patch"

    def test_commit_gitlab(self):
        assert _plan_mod._classify_ref_by_url("https://gitlab.com/org/repo/-/commit/abc123") == "patch"

    def test_pull_request(self):
        assert _plan_mod._classify_ref_by_url("https://github.com/org/repo/pull/456") == "patch"

    def test_git_kernel_org(self):
        assert _plan_mod._classify_ref_by_url("https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/commit/?id=abc") == "patch"

    def test_redhat_security(self):
        assert _plan_mod._classify_ref_by_url("https://access.redhat.com/security/cve/CVE-2024-56171") == "vendor_advisory"

    def test_redhat_errata(self):
        assert _plan_mod._classify_ref_by_url("https://access.redhat.com/errata/RHSA-2024:1234") == "vendor_advisory"

    def test_ubuntu_security(self):
        assert _plan_mod._classify_ref_by_url("https://ubuntu.com/security/CVE-2024-56171") == "vendor_advisory"

    def test_ubuntu_usn(self):
        assert _plan_mod._classify_ref_by_url("https://ubuntu.com/usn/USN-1234-1") == "vendor_advisory"

    def test_debian_security_tracker(self):
        assert _plan_mod._classify_ref_by_url("https://security-tracker.debian.org/tracker/CVE-2024-56171") == "vendor_advisory"

    def test_msrc(self):
        assert _plan_mod._classify_ref_by_url("https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-56171") == "vendor_advisory"

    def test_apple_security(self):
        assert _plan_mod._classify_ref_by_url("https://security.apple.com/security-updates/") == "vendor_advisory"

    def test_netapp_advisory(self):
        assert _plan_mod._classify_ref_by_url("https://security.netapp.com/advisory/ntap-20250328-0010/") == "vendor_advisory"

    def test_cisa(self):
        assert _plan_mod._classify_ref_by_url("https://www.cisa.gov/known-exploited-vulnerabilities-catalog") == "vendor_advisory"

    def test_unknown_url_is_other(self):
        assert _plan_mod._classify_ref_by_url("https://example.com/random") == "other"

    def test_case_insensitive(self):
        assert _plan_mod._classify_ref_by_url("HTTPS://EXPLOIT-DB.COM/EXPLOITS/12345") == "exploit"


# ---------------------------------------------------------------------------
# triage-lookup end-to-end (cmd called directly, HTTP mocked)
# ---------------------------------------------------------------------------

class TestTriageLookup:

    def _args(self, plan_path):
        return _argparse.Namespace(
            plan=str(plan_path),
            manifest=TEST_MANIFEST_ID,
            purl="pkg:pypi/lxml@6.1.0",
            cve="CVE-2024-56171",
        )

    def test_exits_0(self, plan_path):
        with patch.object(_plan_mod, "_http_get", side_effect=_mock_http):
            assert _plan_mod.cmd_triage_lookup(self._args(plan_path)) == 0

    def test_three_sources_written(self, plan_path):
        with patch.object(_plan_mod, "_http_get", side_effect=_mock_http):
            _plan_mod.cmd_triage_lookup(self._args(plan_path))
        sources = _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]["sources"]
        assert {s["name"] for s in sources} == {"nvd", "osv", "github"}

    def test_cvss_written(self, plan_path):
        with patch.object(_plan_mod, "_http_get", side_effect=_mock_http):
            _plan_mod.cmd_triage_lookup(self._args(plan_path))
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]["cvss"]["score"] == pytest.approx(9.8)

    def test_epss_written(self, plan_path):
        with patch.object(_plan_mod, "_http_get", side_effect=_mock_http):
            _plan_mod.cmd_triage_lookup(self._args(plan_path))
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]["epss"]["score"] == pytest.approx(0.001234)

    def test_fix_version_from_github(self, plan_path):
        with patch.object(_plan_mod, "_http_get", side_effect=_mock_http):
            _plan_mod.cmd_triage_lookup(self._args(plan_path))
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]["fix_version"] == "6.1.1"

    def test_triaged_at_set_on_report(self, plan_path):
        with patch.object(_plan_mod, "_http_get", side_effect=_mock_http):
            _plan_mod.cmd_triage_lookup(self._args(plan_path))
        assert _plan(plan_path)["report"]["triaged_at"] is not None

    def test_network_failure_does_not_crash(self, plan_path):
        with patch.object(_plan_mod, "_http_get", return_value=(None, "HTTP 403")):
            assert _plan_mod.cmd_triage_lookup(self._args(plan_path)) == 0

    def test_network_failure_writes_empty_sources(self, plan_path):
        with patch.object(_plan_mod, "_http_get", return_value=(None, "HTTP 403")):
            _plan_mod.cmd_triage_lookup(self._args(plan_path))
        sources = _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]["sources"]
        assert all(s["cvss"] is None for s in sources)

    def test_network_failure_stores_error_code(self, plan_path):
        with patch.object(_plan_mod, "_http_get", return_value=(None, "HTTP 429")):
            _plan_mod.cmd_triage_lookup(self._args(plan_path))
        sources = _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]["sources"]
        assert all(s["error"] == "HTTP 429" for s in sources)

    def test_partial_failure_nvd_only(self, plan_path):
        def nvd_only(url, extra_headers=None):
            return (_NVD_DATA, None) if "nvd.nist.gov" in url else (None, "HTTP 404")
        with patch.object(_plan_mod, "_http_get", side_effect=nvd_only):
            _plan_mod.cmd_triage_lookup(self._args(plan_path))
        triage = _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]
        assert triage["cvss"]["score"] == pytest.approx(9.8)
        assert triage.get("epss") is None

    def test_partial_failure_error_stored_on_failing_source(self, plan_path):
        def nvd_only(url, extra_headers=None):
            return (_NVD_DATA, None) if "nvd.nist.gov" in url else (None, "HTTP 404")
        with patch.object(_plan_mod, "_http_get", side_effect=nvd_only):
            _plan_mod.cmd_triage_lookup(self._args(plan_path))
        sources = {s["name"]: s for s in _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]["sources"]}
        assert sources["nvd"]["error"] is None
        assert sources["osv"]["error"] == "HTTP 404"
        assert sources["github"]["error"] == "HTTP 404"

    def test_preserves_existing_triage_verdict(self, plan_path, run):
        run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
            "--notes", "already reviewed",
        )
        with patch.object(_plan_mod, "_http_get", side_effect=_mock_http):
            _plan_mod.cmd_triage_lookup(self._args(plan_path))
        triage = _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]
        assert triage["verdict"] == "CONFIRMED"
        assert triage["notes"] == "already reviewed"

    def test_nvd_api_key_sent_as_header(self, plan_path):
        import os
        calls = []
        def recording_http(url, extra_headers=None):
            calls.append((url, extra_headers))
            return _mock_http(url)
        with patch.dict(os.environ, {"NVD_API_KEY": "test-key-123"}):
            with patch.object(_plan_mod, "_http_get", side_effect=recording_http):
                _plan_mod.cmd_triage_lookup(self._args(plan_path))
        nvd_calls = [(u, h) for u, h in calls if "nvd.nist.gov" in u]
        assert len(nvd_calls) == 1
        assert nvd_calls[0][1] == {"apiKey": "test-key-123"}
        assert "apiKey" not in nvd_calls[0][0]

    def test_nvd_api_key_absent_when_env_not_set(self, plan_path):
        import os
        calls = []
        def recording_http(url, extra_headers=None):
            calls.append((url, extra_headers))
            return _mock_http(url)
        env = {k: v for k, v in os.environ.items() if k != "NVD_API_KEY"}
        with patch.dict(os.environ, env, clear=True):
            with patch.object(_plan_mod, "_http_get", side_effect=recording_http):
                _plan_mod.cmd_triage_lookup(self._args(plan_path))
        nvd_calls = [(u, h) for u, h in calls if "nvd.nist.gov" in u]
        assert len(nvd_calls) == 1
        assert nvd_calls[0][1] is None

    def test_references_written_to_all_sources(self, plan_path):
        with patch.object(_plan_mod, "_http_get", side_effect=_mock_http):
            _plan_mod.cmd_triage_lookup(self._args(plan_path))
        sources = {s["name"]: s for s in _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]["sources"]}
        assert isinstance(sources["nvd"]["references"], list)
        assert isinstance(sources["osv"]["references"], list)
        assert isinstance(sources["github"]["references"], list)

    def test_references_typed_correctly_end_to_end(self, plan_path):
        with patch.object(_plan_mod, "_http_get", side_effect=_mock_http):
            _plan_mod.cmd_triage_lookup(self._args(plan_path))
        sources = {s["name"]: s for s in _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]["sources"]}
        nvd_types = {r["type"] for r in sources["nvd"]["references"]}
        assert "exploit" in nvd_types
        assert "patch" in nvd_types
        assert "vendor_advisory" in nvd_types
        osv_types = {r["type"] for r in sources["osv"]["references"]}
        assert "patch" in osv_types
        assert "vendor_advisory" in osv_types
        gh_types = {r["type"] for r in sources["github"]["references"]}
        assert "patch" in gh_types
        assert "vendor_advisory" in gh_types

    def test_references_empty_on_network_failure(self, plan_path):
        with patch.object(_plan_mod, "_http_get", return_value=(None, "HTTP 403")):
            _plan_mod.cmd_triage_lookup(self._args(plan_path))
        sources = {s["name"]: s for s in _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]["sources"]}
        assert all(s["references"] == [] for s in sources.values())


# ---------------------------------------------------------------------------
# triage-lookup GHSA end-to-end
# ---------------------------------------------------------------------------

class TestTriageLookupGHSA:

    def _args(self, plan_path):
        return _argparse.Namespace(
            plan=str(plan_path),
            manifest=TEST_MANIFEST_ID,
            purl="pkg:pypi/pillow@8.0.0",
            cve="GHSA-test-ghsa",
        )

    def _queried_urls(self, plan_path):
        """Run triage-lookup and return every URL passed to _http_get."""
        urls = []
        def recording_http(url, extra_headers=None):
            urls.append(url)
            return _mock_http_ghsa(url)
        with patch.object(_plan_mod, "_http_get", side_effect=recording_http):
            _plan_mod.cmd_triage_lookup(self._args(plan_path))
        return urls

    def test_exits_0(self, ghsa_plan_path):
        with patch.object(_plan_mod, "_http_get", side_effect=_mock_http_ghsa):
            assert _plan_mod.cmd_triage_lookup(self._args(ghsa_plan_path)) == 0

    def test_nvd_not_queried(self, ghsa_plan_path):
        urls = self._queried_urls(ghsa_plan_path)
        assert not any("nvd.nist.gov" in u for u in urls)

    def test_epss_not_queried(self, ghsa_plan_path):
        urls = self._queried_urls(ghsa_plan_path)
        assert not any("first.org" in u for u in urls)

    def test_github_uses_direct_endpoint(self, ghsa_plan_path):
        urls = self._queried_urls(ghsa_plan_path)
        gh_urls = [u for u in urls if "api.github.com" in u]
        assert len(gh_urls) == 1
        assert "/advisories/GHSA-test-ghsa" in gh_urls[0]
        assert "cve_id=" not in gh_urls[0]

    def test_nvd_source_has_ghsa_error(self, ghsa_plan_path):
        with patch.object(_plan_mod, "_http_get", side_effect=_mock_http_ghsa):
            _plan_mod.cmd_triage_lookup(self._args(ghsa_plan_path))
        sources = {s["name"]: s for s in _finding(ghsa_plan_path, "pillow", "GHSA-test-ghsa")["triage"]["sources"]}
        assert sources["nvd"]["error"] == "not applicable for GHSA advisories"

    def test_github_source_fix_version(self, ghsa_plan_path):
        with patch.object(_plan_mod, "_http_get", side_effect=_mock_http_ghsa):
            _plan_mod.cmd_triage_lookup(self._args(ghsa_plan_path))
        sources = {s["name"]: s for s in _finding(ghsa_plan_path, "pillow", "GHSA-test-ghsa")["triage"]["sources"]}
        assert sources["github"]["fix_version"] == "10.0.1"

    def test_github_source_advisory_id(self, ghsa_plan_path):
        with patch.object(_plan_mod, "_http_get", side_effect=_mock_http_ghsa):
            _plan_mod.cmd_triage_lookup(self._args(ghsa_plan_path))
        sources = {s["name"]: s for s in _finding(ghsa_plan_path, "pillow", "GHSA-test-ghsa")["triage"]["sources"]}
        assert sources["github"]["advisory_id"] == "GHSA-test-ghsa"

    def test_osv_advisory_id_is_ghsa(self, ghsa_plan_path):
        with patch.object(_plan_mod, "_http_get", side_effect=_mock_http_ghsa):
            _plan_mod.cmd_triage_lookup(self._args(ghsa_plan_path))
        sources = {s["name"]: s for s in _finding(ghsa_plan_path, "pillow", "GHSA-test-ghsa")["triage"]["sources"]}
        assert sources["osv"]["advisory_id"] == "GHSA-test-ghsa"

    def test_no_epss_in_triage(self, ghsa_plan_path):
        with patch.object(_plan_mod, "_http_get", side_effect=_mock_http_ghsa):
            _plan_mod.cmd_triage_lookup(self._args(ghsa_plan_path))
        triage = _finding(ghsa_plan_path, "pillow", "GHSA-test-ghsa")["triage"]
        assert triage.get("epss") is None

    def test_three_sources_written(self, ghsa_plan_path):
        with patch.object(_plan_mod, "_http_get", side_effect=_mock_http_ghsa):
            _plan_mod.cmd_triage_lookup(self._args(ghsa_plan_path))
        sources = _finding(ghsa_plan_path, "pillow", "GHSA-test-ghsa")["triage"]["sources"]
        assert {s["name"] for s in sources} == {"nvd", "osv", "github"}


# ---------------------------------------------------------------------------
# locate
# ---------------------------------------------------------------------------

class TestLocate:

    def test_exits_0(self, run):
        assert run("plan.py", "locate").returncode == 0

    def test_returns_valid_json(self, run):
        assert isinstance(json.loads(run("plan.py", "locate").stdout), dict)

    def test_has_all_expected_keys(self, run):
        data = json.loads(run("plan.py", "locate").stdout)
        for key in ("plan", "lookup_policy", "summarize", "interpret", "deptree", "diff_behavior"):
            assert key in data

    def test_all_paths_are_absolute(self, run):
        data = json.loads(run("plan.py", "locate").stdout)
        for key, path_str in data.items():
            assert Path(path_str).is_absolute(), f"{key} not absolute: {path_str}"

    def test_plan_py_path_exists(self, run):
        data = json.loads(run("plan.py", "locate").stdout)
        assert Path(data["plan"]).exists()


# ---------------------------------------------------------------------------
# assess
# ---------------------------------------------------------------------------

class TestAssess:

    def test_exits_0(self, plan_path, run):
        r = run(
            "plan.py", "assess",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "pkg:pypi/lxml@6.1.0", "--cve", "CVE-2024-56171",
            "--state", "in_triage",
        )
        assert r.returncode == 0

    def test_notes_updated(self, plan_path, run):
        # --notes targets the DISPLAYED triage note (the ASSESSMENT row renders triage.notes;
        # assessment.notes was never rendered), so assess can keep the note in step with reachability.
        run(
            "plan.py", "assess",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "pkg:pypi/lxml@6.1.0", "--cve", "CVE-2024-56171",
            "--state", "in_triage", "--notes", "Schema validation not called.",
        )
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]["notes"] == "Schema validation not called."

    def test_notes_replace_stale_triage_note(self, plan_path, run):
        # regression for the stale-note root cause: a fast-bucket triage note that embeds a
        # reachability claim must be replaceable by assess when reachability is refined, in one call.
        run("plan.py", "triage", "--plan", str(plan_path), "--manifest", TEST_MANIFEST_ID,
            "--purl", "pkg:pypi/lxml@6.1.0", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
            "--notes", "conservatively left exploitable (function-level analysis reserved for priority<=1)")
        run("plan.py", "assess", "--plan", str(plan_path), "--manifest", TEST_MANIFEST_ID,
            "--purl", "pkg:pypi/lxml@6.1.0", "--cve", "CVE-2024-56171",
            "--state", "not_affected", "--justification", "vulnerable_code_not_in_execute_path",
            "--notes", "taint-confirmed: the vulnerable path is never invoked")
        tr = _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]
        assert tr["notes"] == "taint-confirmed: the vulnerable path is never invoked"
        assert "conservatively left exploitable" not in tr["notes"]

    def test_not_affected_downgrades_triaged_severity(self, plan_path, run):
        # the documented "not_affected -> DOWNGRADED" rule is applied by assess when the finding is
        # already triaged and severity was left UNCHANGED -- so severity can't drift from reachability.
        run("plan.py", "triage", "--plan", str(plan_path), "--manifest", TEST_MANIFEST_ID,
            "--purl", "pkg:pypi/lxml@6.1.0", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED")
        run("plan.py", "assess", "--plan", str(plan_path), "--manifest", TEST_MANIFEST_ID,
            "--purl", "pkg:pypi/lxml@6.1.0", "--cve", "CVE-2024-56171",
            "--state", "not_affected", "--justification", "vulnerable_code_not_in_execute_path")
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]["severity_adjustment"] == "DOWNGRADED"

    def test_not_affected_does_not_fabricate_verdict_for_untriaged(self, plan_path, run):
        # an UNTRIAGED finding must not get a verdict/severity synthesised by assess.
        run("plan.py", "assess", "--plan", str(plan_path), "--manifest", TEST_MANIFEST_ID,
            "--purl", "pkg:pypi/lxml@6.1.0", "--cve", "CVE-2024-56171",
            "--state", "not_affected", "--justification", "vulnerable_code_not_in_execute_path")
        tr = _finding(plan_path, "lxml", "CVE-2024-56171").get("triage") or {}
        assert not tr.get("verdict")

    def test_reachability_updated(self, plan_path, run):
        run(
            "plan.py", "assess",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "pkg:pypi/lxml@6.1.0", "--cve", "CVE-2024-56171",
            "--state", "not_affected",
            "--justification", "vulnerable_code_not_in_execute_path",
            "--detail", "Only lxml.html used.",
            "--call-site", "scrapers/base.py:41",
        )
        r = _finding(plan_path, "lxml", "CVE-2024-56171")["assessment"]["reachability"]
        assert r["state"] == "not_affected"
        assert r["justification"] == "vulnerable_code_not_in_execute_path"
        assert "scrapers/base.py:41" in r["call_sites"]

    def test_trust_boundary_justification_accepted(self, plan_path, run):
        # threat-model trust-boundary outcome: tainted flow reaches the sink but the source is
        # operator-controlled -> not_affected / vulnerable_code_cannot_be_controlled_by_adversary
        r = run(
            "plan.py", "assess",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "pkg:pypi/lxml@6.1.0", "--cve", "CVE-2024-56171",
            "--state", "not_affected",
            "--justification", "vulnerable_code_cannot_be_controlled_by_adversary",
            "--confidence", "taint_confirmed",
            "--detail", "source is operator-controlled config per threat model",
        )
        assert r.returncode == 0
        reach = _finding(plan_path, "lxml", "CVE-2024-56171")["assessment"]["reachability"]
        assert reach["justification"] == "vulnerable_code_cannot_be_controlled_by_adversary"

    def test_component_fixed_justification_accepted(self, plan_path, run):
        # component-check component_fixed outcome: the affected dependency resolves only at fixed
        # versions -> not_affected / vulnerable_code_not_present
        r = run(
            "plan.py", "assess",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "pkg:pypi/lxml@6.1.0", "--cve", "CVE-2024-56171",
            "--state", "not_affected",
            "--justification", "vulnerable_code_not_present",
            "--detail", "certifi resolves only at 2024.7.4 (>= fix); vulnerable version not in build",
        )
        assert r.returncode == 0
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["assessment"]["reachability"]["justification"] \
            == "vulnerable_code_not_present"

    def test_assess_batch_syncs_triage_note_and_severity(self, plan_path, run):
        # #3: cmd_assess_batch honors the same "assess owns the derived triage fields" contract as
        # cmd_assess -- a per-entry note updates triage.notes and a not_affected verdict downgrades a
        # triaged finding's severity, so the batch sibling can't leave a stale ASSESSMENT row.
        run("plan.py", "triage", "--plan", str(plan_path), "--manifest", TEST_MANIFEST_ID,
            "--purl", "pkg:pypi/lxml@6.1.0", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
            "--notes", "conservatively left exploitable")
        batch = json.dumps([{
            "manifest_id": TEST_MANIFEST_ID, "purl": "pkg:pypi/lxml@6.1.0", "cve": "CVE-2024-56171",
            "assessment": {"state": "not_affected", "justification": "vulnerable_code_not_in_execute_path",
                           "notes": "taint-confirmed: vulnerable path never invoked"},
        }])
        run("plan.py", "assess-batch", "--plan", str(plan_path), "--data", batch)
        tr = _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]
        assert tr["notes"] == "taint-confirmed: vulnerable path never invoked"
        assert tr["severity_adjustment"] == "DOWNGRADED"

    def test_does_not_overwrite_cvss(self, plan_path, run):
        run(
            "plan.py", "assess",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "pkg:pypi/lxml@6.1.0", "--cve", "CVE-2024-56171",
            "--state", "in_triage", "--notes", "x",
        )
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["assessment"]["cvss"]["score"] == 9.8

    def test_not_affected_requires_justification(self, plan_path, run):
        r = run(
            "plan.py", "assess",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--state", "not_affected",
        )
        assert r.returncode == 1

    def test_invalid_state_exits_nonzero(self, plan_path, run):
        r = run(
            "plan.py", "assess",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--state", "unknown_state",
        )
        assert r.returncode != 0

    def test_invalid_justification_rejected(self, plan_path, run):
        r = run(
            "plan.py", "assess",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--state", "not_affected",
            "--justification", "code_not_reachable",
        )
        assert r.returncode == 1
        assert "justification" in r.stderr

    def test_partial_purl_match(self, plan_path, run):
        r = run(
            "plan.py", "assess",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--state", "in_triage", "--notes", "partial purl",
        )
        assert r.returncode == 0

    def test_unknown_cve_exits_1(self, plan_path, run):
        r = run(
            "plan.py", "assess",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-9999-99999",
            "--state", "in_triage",
        )
        assert r.returncode == 1

    def test_multiple_call_sites(self, plan_path, run):
        run(
            "plan.py", "assess",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--state", "exploitable",
            "--call-site", "scraper.py:41",
            "--call-site", "handler.py:99",
        )
        sites = _finding(plan_path, "lxml", "CVE-2024-56171")["assessment"]["reachability"]["call_sites"]
        assert "scraper.py:41" in sites
        assert "handler.py:99" in sites

    def test_csv_call_site_rejected(self, plan_path, run):
        r = run(
            "plan.py", "assess",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--state", "exploitable",
            "--call-site", "scraper.py:41,handler.py:99",
        )
        assert r.returncode == 1
        assert "comma" in r.stderr

    # --- taint tracking additions (confidence + taint_path) --------------------

    def test_confidence_defaults_to_heuristic(self, plan_path, run):
        # An assess call that omits --confidence must store "heuristic" (backward compatible).
        run(
            "plan.py", "assess",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--state", "exploitable", "--call-site", "a.py:1",
        )
        r = _finding(plan_path, "lxml", "CVE-2024-56171")["assessment"]["reachability"]
        assert r["confidence"] == "heuristic"
        assert r["taint_path"] == []

    def test_confidence_taint_confirmed_stored(self, plan_path, run):
        run(
            "plan.py", "assess",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--state", "exploitable", "--confidence", "taint_confirmed",
        )
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["assessment"]["reachability"]["confidence"] == "taint_confirmed"

    def test_invalid_confidence_rejected(self, plan_path, run):
        r = run(
            "plan.py", "assess",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--state", "exploitable", "--confidence", "certain",
        )
        assert r.returncode != 0

    def test_new_justification_no_tainted_dataflow_to_sink(self, plan_path, run):
        r = run(
            "plan.py", "assess",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--state", "not_affected", "--justification", "no_tainted_dataflow_to_sink",
            "--confidence", "taint_confirmed",
        )
        assert r.returncode == 0
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["assessment"]["reachability"]["justification"] == "no_tainted_dataflow_to_sink"

    def test_taint_step_parsed(self, plan_path, run):
        run(
            "plan.py", "assess",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--state", "exploitable", "--confidence", "taint_confirmed",
            "--taint-step", "source:scrapers/base.py:9:request query param",
            "--taint-step", "sink:scrapers/base.py:34:requests.get(url)",
        )
        tp = _finding(plan_path, "lxml", "CVE-2024-56171")["assessment"]["reachability"]["taint_path"]
        assert tp == [
            {"role": "source", "file": "scrapers/base.py", "line": 9, "label": "request query param"},
            {"role": "sink", "file": "scrapers/base.py", "line": 34, "label": "requests.get(url)"},
        ]

    def test_taint_step_label_may_contain_colons(self, plan_path, run):
        # split is maxsplit=3, so a label with its own colons survives intact.
        run(
            "plan.py", "assess",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--state", "exploitable", "--confidence", "taint_confirmed",
            "--taint-step", "source:a.py:9:key: value: pair",
        )
        tp = _finding(plan_path, "lxml", "CVE-2024-56171")["assessment"]["reachability"]["taint_path"]
        assert tp[0]["label"] == "key: value: pair"

    def test_taint_step_invalid_role_rejected(self, plan_path, run):
        r = run(
            "plan.py", "assess",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--state", "exploitable",
            "--taint-step", "middle:a.py:9:label",
        )
        assert r.returncode == 1
        assert "role" in r.stderr

    def test_taint_step_non_integer_line_rejected(self, plan_path, run):
        r = run(
            "plan.py", "assess",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--state", "exploitable",
            "--taint-step", "source:a.py:notaline:label",
        )
        assert r.returncode == 1
        assert "line" in r.stderr


# ---------------------------------------------------------------------------
# triage
# ---------------------------------------------------------------------------

class TestStages:
    """`plan.py stages` — live (total, triaged, closed) PACKAGE-judgment counts for the progress
    chips (a user thinks in packages, not CVE rows). Must mirror make-report._pkg_judgment_counts: a
    package is triaged when EVERY judged finding has a verdict, closed when EVERY one is
    FALSE_POSITIVE or carries a remediation status."""

    # Fixture (MINIMAL_REPORT): lxml has TWO CVEs, requests has ONE, safe-lib has none.
    def _stages(self, plan_path, run):
        r = run("plan.py", "stages", "--plan", str(plan_path))
        assert r.returncode == 0, r.stderr
        return json.loads(r.stdout)

    def _triage(self, run, plan_path, purl, cve, verdict="CONFIRMED"):
        return run("plan.py", "triage", "--plan", str(plan_path),
                   "--manifest", TEST_MANIFEST_ID, "--purl", purl, "--cve", cve,
                   "--verdict", verdict, "--severity-adjustment", "UNCHANGED",
                   "--cvss-version", "3", "--cvss-score", "9.8",
                   "--cvss-vector", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                   "--epss-score", "0.002", "--epss-percentile", "0.5",
                   "--exploit", "EXISTS", "--source", NVD_SOURCE)

    def test_fresh_plan_untriaged(self, plan_path, run):
        s = self._stages(plan_path, run)
        assert s["pkg_total"] == 2           # lxml + requests have CVEs; safe-lib (no findings) excluded
        assert s["pkg_triaged"] == 0 and s["pkg_closed"] == 0

    def test_single_cve_package_triaged_not_closed(self, plan_path, run):
        assert self._triage(run, plan_path, "requests", "CVE-2024-39689").returncode == 0
        s = self._stages(plan_path, run)
        assert s["pkg_triaged"] == 1         # requests (1 CVE) now fully triaged
        assert s["pkg_closed"] == 0          # CONFIRMED is triaged but still an OPEN risk

    def test_multi_cve_package_needs_all_findings(self, plan_path, run):
        # lxml has 2 CVEs: triaging ONE does NOT triage the PACKAGE — proves per-package, not per-CVE
        assert self._triage(run, plan_path, "lxml", "CVE-2024-56171").returncode == 0
        assert self._stages(plan_path, run)["pkg_triaged"] == 0
        assert self._triage(run, plan_path, "lxml", "CVE-2025-24928").returncode == 0
        assert self._stages(plan_path, run)["pkg_triaged"] == 1   # both judged -> package triaged

    def test_false_positive_closes_package(self, plan_path, run):
        assert self._triage(run, plan_path, "requests", "CVE-2024-39689", "FALSE_POSITIVE").returncode == 0
        s = self._stages(plan_path, run)
        assert s["pkg_triaged"] >= 1 and s["pkg_closed"] >= 1

    def test_current_names_the_pending_package(self, plan_path, run):
        # `current` = the package the ribbon shows as in-flight (first with pending work), and it
        # ADVANCES as packages commit — the report shows it as "Working on <name>".
        # current is the FULL canonical purl (minus the ?artifact= qualifier), not just the name
        assert self._stages(plan_path, run)["current"] in ("pkg:pypi/lxml@6.1.0", "pkg:pypi/requests@2.33.1")
        # fully triage requests (1 CVE) -> only lxml is still pending -> current advances to lxml
        self._triage(run, plan_path, "requests", "CVE-2024-39689")
        assert self._stages(plan_path, run)["current"] == "pkg:pypi/lxml@6.1.0"

    def test_scope_important_current(self, plan_path, run):
        # an 'important' (priority 0/1) run scopes `current` to the first package with an untriaged
        # priority 0/1 finding — so it never points at a priority 2/3 package the run skips
        r = run("plan.py", "stages", "--plan", str(plan_path), "--scope", "important")
        assert r.returncode == 0, r.stderr
        s = json.loads(r.stdout)
        assert s["current"].startswith("pkg:pypi/")   # fixture CVEs are exploit-flagged (priority 0/1)
        # counts are scope-independent — only `current` changes
        assert (s["pkg_total"], s["pkg_triaged"], s["pkg_closed"]) == (2, 0, 0)

    def test_working_on_marker_outranks_the_table_order_guess(self, plan_path, run):
        # The remediator picks its own order, so its REPORTED position (`plan.py working-on`, the
        # stop-signal's twin beside the plan) outranks the table-order guess — live-observed: the
        # ribbon read "Working on <first table-order package>" for a whole run while the remediator
        # demonstrably worked elsewhere. Writing both packages in turn guarantees at least one
        # write disagrees with the guess, so the assertion cannot pass by coincidence.
        r = run("plan.py", "working-on", "--plan", str(plan_path),
                "--purl", "pkg:pypi/lxml@6.1.0?artifact=wheel")   # qualifier stripped on write
        assert r.returncode == 0, r.stderr
        assert (plan_path.parent / "working-on").read_text(encoding="utf-8").strip() == "pkg:pypi/lxml@6.1.0"
        assert self._stages(plan_path, run)["current"] == "pkg:pypi/lxml@6.1.0"
        r = run("plan.py", "working-on", "--plan", str(plan_path), "--purl", "pkg:pypi/requests@2.33.1")
        assert r.returncode == 0, r.stderr
        assert self._stages(plan_path, run)["current"] == "pkg:pypi/requests@2.33.1"

    def test_a_marker_naming_a_closed_package_is_stale_and_ignored(self, plan_path, run):
        # A crash leftover (or a marker for a package that just committed) must never relabel the
        # ribbon: a marker whose package is already closed falls back to the derived guess.
        run("plan.py", "working-on", "--plan", str(plan_path), "--purl", "pkg:pypi/requests@2.33.1")
        self._triage(run, plan_path, "requests", "CVE-2024-39689", "FALSE_POSITIVE")   # closes requests
        assert self._stages(plan_path, run)["current"] == "pkg:pypi/lxml@6.1.0"

    def test_an_important_scoped_run_never_reads_the_marker(self, plan_path, run):
        # The marker is remediation's voice; a scoped triage run keeps its own derived pointer even
        # when a marker exists. Pin the derived value first, then plant a marker naming the OTHER
        # package and assert the scoped answer is unmoved.
        r = run("plan.py", "stages", "--plan", str(plan_path), "--scope", "important")
        derived = json.loads(r.stdout)["current"]
        other = "pkg:pypi/requests@2.33.1" if derived == "pkg:pypi/lxml@6.1.0" else "pkg:pypi/lxml@6.1.0"
        run("plan.py", "working-on", "--plan", str(plan_path), "--purl", other)
        r = run("plan.py", "stages", "--plan", str(plan_path), "--scope", "important")
        assert json.loads(r.stdout)["current"] == derived

    def test_clear_removes_the_marker(self, plan_path, run):
        run("plan.py", "working-on", "--plan", str(plan_path), "--purl", "pkg:pypi/lxml@6.1.0")
        r = run("plan.py", "working-on", "--plan", str(plan_path), "--clear")
        assert r.returncode == 0, r.stderr
        assert not (plan_path.parent / "working-on").exists()
        assert self._stages(plan_path, run)["current"] in ("pkg:pypi/lxml@6.1.0", "pkg:pypi/requests@2.33.1")


class TestTriage:

    BASE = (
        "--verdict", "CONFIRMED",
        "--severity-adjustment", "UNCHANGED",
        "--cvss-version", "3",
        "--cvss-score", "9.8",
        "--cvss-vector", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "--epss-score", "0.002",
        "--epss-percentile", "0.5",
        "--exploit", "EXISTS", "--exploit", "FIXABLE",
        "--affected-range", "< 6.1.1",
        "--fix-version", "6.1.1",
        "--notes", "All three sources confirm.",
    )

    def _run(self, run, plan_path, *extra):
        return run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            *self.BASE, "--source", NVD_SOURCE, *extra,
        )

    def test_exits_0(self, plan_path, run):
        assert self._run(run, plan_path).returncode == 0

    def test_triage_populated(self, plan_path, run):
        self._run(run, plan_path)
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]["verdict"] == "CONFIRMED"

    def test_triaged_at_set_automatically(self, plan_path, run):
        self._run(run, plan_path)
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]["triaged_at"] is not None

    def test_meta_triaged_at_set(self, plan_path, run):
        self._run(run, plan_path)
        assert _plan(plan_path)["report"]["triaged_at"] is not None

    def test_sources_stored_as_list(self, plan_path, run):
        self._run(run, plan_path)
        triage = _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]
        assert isinstance(triage["sources"], list)

    def test_source_fields_stored(self, plan_path, run):
        self._run(run, plan_path)
        nvd = _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]["sources"][0]
        assert nvd["name"] == "nvd"
        assert nvd["cvss"]["score"] == 9.8
        assert nvd["severity"] == "critical"
        assert nvd["fix_version"] == "6.1.1"

    def test_multiple_sources_stored(self, plan_path, run):
        self._run(run, plan_path, "--source", OSV_SOURCE)
        sources = _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]["sources"]
        assert len(sources) == 2
        names = {s["name"] for s in sources}
        assert names == {"nvd", "osv"}

    def test_does_not_overwrite_assessment(self, plan_path, run):
        self._run(run, plan_path)
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["assessment"]["cvss"]["score"] == 9.8

    def test_invalid_verdict_exits_nonzero(self, plan_path, run):
        r = run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "INVALID_VERDICT", "--severity-adjustment", "UNCHANGED",
        )
        assert r.returncode != 0

    def test_invalid_severity_adjustment_exits_nonzero(self, plan_path, run):
        r = run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "WRONG",
        )
        assert r.returncode != 0

    def test_downgraded_verdict_stored(self, plan_path, run):
        run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "DOWNGRADED", "--severity-adjustment", "DOWNGRADED",
        )
        triage = _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]
        assert triage["verdict"] == "DOWNGRADED"
        assert triage["severity_adjustment"] == "DOWNGRADED"

    def test_second_call_merges_fields(self, plan_path, run):
        run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
            "--notes", "first pass",
        )
        run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
            "--fix-version", "6.1.1",
        )
        triage = _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]
        assert triage["verdict"] == "CONFIRMED"
        assert triage["fix_version"] == "6.1.1"
        assert triage["notes"] == "first pass"  # preserved — second call passed no --notes

    def test_second_call_without_source_preserves_sources(self, plan_path, run):
        self._run(run, plan_path)
        run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
            "--fix-version", "6.1.1",
        )
        sources = _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]["sources"]
        assert len(sources) == 1  # not cleared

    def test_not_cve_verdict_no_sources_required(self, plan_path, run):
        r = run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "SQ14125",
            "--verdict", "NOT_CVE", "--severity-adjustment", "UNCHANGED",
        )
        assert r.returncode == 0

    def test_source_cvss_source_field_rejected(self, plan_path, run):
        bad_source = json.dumps({
            "name": "nvd",
            "cvss": {"version": 3, "score": 9.8, "source": "NVD primary"},
        })
        r = run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
            "--source", bad_source,
        )
        assert r.returncode == 1

    def test_source_as_dict_of_strings_rejected(self, plan_path, run):
        r = run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
            "--source", "not valid json {{",
        )
        assert r.returncode == 1

    def test_source_missing_name_rejected(self, plan_path, run):
        bad_source = json.dumps({"url": "https://nvd.nist.gov/", "cvss": None})
        r = run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
            "--source", bad_source,
        )
        assert r.returncode == 1

    def test_epss_stored(self, plan_path, run):
        self._run(run, plan_path)
        epss = _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]["epss"]
        assert epss["score"] == pytest.approx(0.002)
        assert epss["percentile"] == pytest.approx(0.5)

    def test_cvss_stored(self, plan_path, run):
        self._run(run, plan_path)
        cvss = _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]["cvss"]
        assert cvss["version"] == 3
        assert cvss["score"] == pytest.approx(9.8)

    def test_affected_range_with_package_name_rejected(self, plan_path, run):
        r = run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
            "--affected-range", "certifi >= 1.0",
        )
        assert r.returncode == 1

    def test_affected_range_operator_prefix_accepted(self, plan_path, run):
        r = run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
            "--affected-range", "< 6.1.1",
        )
        assert r.returncode == 0

    def test_affected_range_v_prefixed_version_accepted(self, plan_path, run):
        # A v-prefixed version like "v1.2.3" is a valid version expression, not a
        # package name, and must not be rejected.
        r = run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
            "--affected-range", "v1.2.3",
        )
        assert r.returncode == 0
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]["affected_range"] == "v1.2.3"

    def test_fix_version_with_spaces_rejected(self, plan_path, run):
        r = run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
            "--fix-version", "6.1.1 (patched)",
        )
        assert r.returncode == 1

    def test_source_fix_version_with_spaces_rejected(self, plan_path, run):
        bad = json.dumps({"name": "nvd", "severity": None, "fix_version": "6.1.1 (patched)"})
        r = run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
            "--source", bad,
        )
        assert r.returncode == 1

    def test_source_invalid_severity_rejected(self, plan_path, run):
        bad = json.dumps({"name": "nvd", "severity": "CRITICAL"})   # must be lowercase
        r = run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
            "--source", bad,
        )
        assert r.returncode == 1

    def test_triage_propagates_to_transitive_host(self, plan_path, run):
        # When a CVE is triaged on a source package, the verdict must automatically
        # propagate to any host finding whose assessment.transitive_sources lists
        # this purl — so the triager never needs to triage duplicates.
        conn = sqlite3.connect(str(plan_path))
        conn.row_factory = sqlite3.Row
        host_assessment = json.dumps({
            "status": "fail",
            "cvss": {"version": 3, "score": 9.8, "vector": None},
            "exploit": ["EXISTS"],
            "reachability": {"state": "in_triage"},
            "recommendation": None,
            "notes": "",
            "transitive_sources": ["pkg:pypi/lxml@6.1.0"],
        })
        conn.execute(
            "INSERT INTO findings (manifest_id, purl, id, type, priority, label, assessment)"
            " VALUES (?,?,?,?,?,?,?)",
            (TEST_MANIFEST_ID, "pkg:pypi/requests@2.33.1", "CVE-2024-56171",
             "vulnerability", 1, "lxml CVE via requests.", host_assessment),
        )
        conn.commit()
        conn.close()

        run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
            "--notes", "confirmed via nvd",
        )

        host_f = _finding(plan_path, "requests", "CVE-2024-56171")
        assert host_f["triage"]["verdict"] == "CONFIRMED"
        assert host_f["triage"]["notes"] == "confirmed via nvd"

    def test_triage_BATCH_propagates_to_transitive_host(self, plan_path, run):
        # triage-BATCH (the triager's Step 5, priority >= 2) must propagate to transitive hosts and
        # recompute their badge exactly like single triage — otherwise a rolled-up host finding
        # triaged only via the source stays untriaged and its package badge goes stale (bug found in
        # the consistency audit: cmd_triage propagated, cmd_triage_batch did not).
        conn = sqlite3.connect(str(plan_path)); conn.row_factory = sqlite3.Row
        conn.execute(
            "INSERT INTO findings (manifest_id, purl, id, type, priority, label, assessment)"
            " VALUES (?,?,?,?,?,?,?)",
            (TEST_MANIFEST_ID, "pkg:pypi/requests@2.33.1", "CVE-2024-56171",
             "vulnerability", 3, "lxml CVE via requests.",
             json.dumps({"reachability": {"state": "in_triage"},
                         "transitive_sources": ["pkg:pypi/lxml@6.1.0"]})),
        )
        conn.commit(); conn.close()

        run("plan.py", "triage-batch", "--plan", str(plan_path), "--data", json.dumps([{
            "manifest_id": TEST_MANIFEST_ID, "purl": "lxml", "cve": "CVE-2024-56171",
            "triage": {"verdict": "FALSE_POSITIVE", "notes": "version out of range"},
        }]))

        host_f = _finding(plan_path, "requests", "CVE-2024-56171")
        assert host_f["triage"]["verdict"] == "FALSE_POSITIVE"      # propagated, not left untriaged
        assert host_f["triage"]["notes"] == "version out of range"


# ---------------------------------------------------------------------------
# worst-source-wins triage propagation (multi-source rollup hosts)
# ---------------------------------------------------------------------------

class TestWorstSourceWins:
    """A CVE rolled up onto a host from SEVERAL sources (e.g. certifi via both httpx and requests)
    must reflect its MOST-severe source — never whichever source's verdict propagated last. Guards
    the bug where a host read NOT REACHABLE while an exploitable sibling source existed."""

    @staticmethod
    def _conn():
        c = sqlite3.connect(":memory:")
        c.row_factory = sqlite3.Row
        c.execute("CREATE TABLE findings (manifest_id TEXT, purl TEXT, id TEXT, type TEXT, "
                  "priority INT, label TEXT, assessment TEXT, triage TEXT)")
        return c

    @classmethod
    def _add(cls, c, purl, cve, *, sources=None, triage=None):
        assessment = {"reachability": {"state": "in_triage"}}
        if sources is not None:
            assessment["transitive_sources"] = sources
        c.execute("INSERT INTO findings (manifest_id,purl,id,type,priority,label,assessment,triage) "
                  "VALUES (?,?,?,?,?,?,?,?)",
                  ("m", purl, cve, "vulnerability", 1, "x", json.dumps(assessment),
                   json.dumps(triage) if triage else None))

    def test_rank_orders_untriaged_below_verdicts_and_exploitable_top(self):
        r = _plan_mod._triage_severity_rank
        assert r(None) < r({"verdict": "FALSE_POSITIVE"})
        assert r({"verdict": "FALSE_POSITIVE"}) < r({"verdict": "CONFIRMED", "severity_adjustment": "DOWNGRADED"})
        assert (r({"verdict": "CONFIRMED", "severity_adjustment": "DOWNGRADED"})
                < r({"verdict": "CONFIRMED"})
                < r({"verdict": "CONFIRMED", "severity_adjustment": "UNCHANGED"}))
        # reachability.state is honored as an alternative signal to severity_adjustment
        assert r({"reachability": {"state": "exploitable"}}) == r({"severity_adjustment": "UNCHANGED"})

    def test_host_reflects_worst_source_regardless_of_order(self):
        CVE = "CVE-9999-0001"
        exploit = {"verdict": "CONFIRMED", "severity_adjustment": "UNCHANGED", "notes": "reachable"}
        benign = {"verdict": "CONFIRMED", "severity_adjustment": "DOWNGRADED", "notes": "not reachable"}
        # Whichever order the two sources are triaged in, the host must end EXPLOITABLE (the worst).
        for a_triage, b_triage in ([exploit, benign], [benign, exploit]):
            c = self._conn()
            self._add(c, "pkg:pypi/host@1", CVE, sources=["pkg:pypi/a@1", "pkg:pypi/b@1"])
            self._add(c, "pkg:pypi/a@1", CVE)
            self._add(c, "pkg:pypi/b@1", CVE)
            _plan_mod._propagate_triage_to_hosts(c, CVE, "pkg:pypi/a@1", json.dumps(a_triage))
            _plan_mod._propagate_triage_to_hosts(c, CVE, "pkg:pypi/b@1", json.dumps(b_triage))
            host = c.execute("SELECT triage FROM findings WHERE purl='pkg:pypi/host@1'").fetchone()
            t = json.loads(host["triage"])
            assert t["severity_adjustment"] == "UNCHANGED", f"order={(a_triage, b_triage)}"
            assert t["notes"] == "reachable"
            c.close()

    def test_benign_source_never_downgrades_an_exploitable_host(self):
        CVE = "CVE-9999-0002"
        c = self._conn()
        self._add(c, "pkg:pypi/host@1", CVE, sources=["pkg:pypi/a@1"],
                  triage={"verdict": "CONFIRMED", "severity_adjustment": "UNCHANGED", "notes": "keep"})
        self._add(c, "pkg:pypi/a@1", CVE)
        _plan_mod._propagate_triage_to_hosts(
            c, CVE, "pkg:pypi/a@1",
            json.dumps({"verdict": "CONFIRMED", "severity_adjustment": "DOWNGRADED", "notes": "drop"}))
        t = json.loads(c.execute(
            "SELECT triage FROM findings WHERE purl='pkg:pypi/host@1'").fetchone()["triage"])
        assert t["severity_adjustment"] == "UNCHANGED" and t["notes"] == "keep"
        c.close()

    def test_first_verdict_still_lands_on_untriaged_host(self):
        # A single not-reachable source must still propagate to a previously-untriaged host.
        CVE = "CVE-9999-0003"
        c = self._conn()
        self._add(c, "pkg:pypi/host@1", CVE, sources=["pkg:pypi/a@1"])
        self._add(c, "pkg:pypi/a@1", CVE)
        _plan_mod._propagate_triage_to_hosts(
            c, CVE, "pkg:pypi/a@1",
            json.dumps({"verdict": "CONFIRMED", "severity_adjustment": "DOWNGRADED"}))
        t = json.loads(c.execute(
            "SELECT triage FROM findings WHERE purl='pkg:pypi/host@1'").fetchone()["triage"])
        assert t["severity_adjustment"] == "DOWNGRADED"
        c.close()


# ---------------------------------------------------------------------------
# reachability propagation (the assessment-column twin of triage propagation)
# ---------------------------------------------------------------------------

class TestReachabilityPropagation:
    """The badge / effective_status read `assessment.reachability` (via `_is_not_reachable`), but the
    triage-verdict propagation carries only the `triage` column -- so a rollup host was left `in_triage`
    and held at WARN while its source read `not_affected` (CVE row NOT REACHABLE, badge WARN). Guards
    `_propagate_reachability_to_hosts`: reachability must follow the source onto its hosts, worst-source
    -wins, never weakening a host's own exploitable / component_fixed. Regression: copy-webpack-plugin
    stranded at WARN while serialize-javascript (its source) was cleanly not_affected."""

    @staticmethod
    def _conn():
        c = sqlite3.connect(":memory:")
        c.row_factory = sqlite3.Row
        c.execute("CREATE TABLE findings (manifest_id TEXT, purl TEXT, id TEXT, type TEXT, "
                  "priority INT, label TEXT, assessment TEXT, triage TEXT)")
        return c

    @classmethod
    def _add(cls, c, purl, cve, *, state="in_triage", justification=None, sources=None):
        reach = {"state": state}
        if justification:
            reach["justification"] = justification
        assessment = {"reachability": reach}
        if sources is not None:
            assessment["transitive_sources"] = sources
        c.execute("INSERT INTO findings (manifest_id,purl,id,type,priority,label,assessment,triage) "
                  "VALUES (?,?,?,?,?,?,?,?)",
                  ("m", purl, cve, "vulnerability", 1, "x", json.dumps(assessment), None))

    @staticmethod
    def _host_reach(c):
        return json.loads(c.execute(
            "SELECT assessment FROM findings WHERE purl='pkg:npm/host@1'").fetchone()["assessment"]
        )["reachability"]

    def test_reach_rank_orders_undetermined_below_real_states(self):
        r = _plan_mod._reach_severity_rank
        assert r("in_triage") < r("not_affected") < r("exploitable")
        assert r(None) == r("in_triage") == r("")   # all undetermined
        assert r("in_triage") < 0                    # sorts below every real state -> first real one lands

    def test_not_affected_source_clears_in_triage_host(self):
        # the copy-webpack-plugin <- serialize-javascript repro
        CVE = "CVE-9999-1001"
        c = self._conn()
        self._add(c, "pkg:npm/host@1", CVE, state="in_triage", sources=["pkg:npm/src@1"])
        self._add(c, "pkg:npm/src@1", CVE, state="not_affected", justification="component_not_present")
        touched = _plan_mod._propagate_reachability_to_hosts(c, CVE, "pkg:npm/src@1")
        assert ("m", "pkg:npm/host@1") in touched
        r = self._host_reach(c)
        assert r["state"] == "not_affected" and r["justification"] == "component_not_present"
        assert r["source"] == "pkg:npm/src@1"        # provenance recorded on the inherited reachability
        c.close()

    def test_exploitable_source_escalates_regardless_of_order(self):
        # worst-source-wins: a host reachable from a not_affected AND an exploitable source ends exploitable
        CVE = "CVE-9999-1002"
        for first, second in (("not_affected", "exploitable"), ("exploitable", "not_affected")):
            c = self._conn()
            self._add(c, "pkg:npm/host@1", CVE, state="in_triage", sources=["pkg:npm/a@1", "pkg:npm/b@1"])
            self._add(c, "pkg:npm/a@1", CVE, state=first,
                      justification=("component_not_present" if first == "not_affected" else None))
            self._add(c, "pkg:npm/b@1", CVE, state=second,
                      justification=("component_not_present" if second == "not_affected" else None))
            _plan_mod._propagate_reachability_to_hosts(c, CVE, "pkg:npm/a@1")
            _plan_mod._propagate_reachability_to_hosts(c, CVE, "pkg:npm/b@1")
            assert self._host_reach(c)["state"] == "exploitable", (first, second)
            c.close()

    def test_not_affected_source_never_downgrades_exploitable_host(self):
        CVE = "CVE-9999-1003"
        c = self._conn()
        self._add(c, "pkg:npm/host@1", CVE, state="exploitable", sources=["pkg:npm/src@1"])
        self._add(c, "pkg:npm/src@1", CVE, state="not_affected", justification="component_not_present")
        _plan_mod._propagate_reachability_to_hosts(c, CVE, "pkg:npm/src@1")
        assert self._host_reach(c)["state"] == "exploitable"
        c.close()

    def test_never_overwrites_component_fixed_host(self):
        # component_fixed is a graph fact / strongest resolution -- even an exploitable source can't weaken it
        CVE = "CVE-9999-1004"
        c = self._conn()
        self._add(c, "pkg:npm/host@1", CVE, state="not_affected",
                  justification="vulnerable_code_not_present", sources=["pkg:npm/src@1"])
        self._add(c, "pkg:npm/src@1", CVE, state="exploitable")
        _plan_mod._propagate_reachability_to_hosts(c, CVE, "pkg:npm/src@1")
        r = self._host_reach(c)
        assert r["state"] == "not_affected" and r["justification"] == "vulnerable_code_not_present"
        c.close()

    def test_undetermined_source_propagates_nothing(self):
        CVE = "CVE-9999-1005"
        c = self._conn()
        self._add(c, "pkg:npm/host@1", CVE, state="in_triage", sources=["pkg:npm/src@1"])
        self._add(c, "pkg:npm/src@1", CVE, state="in_triage")
        assert _plan_mod._propagate_reachability_to_hosts(c, CVE, "pkg:npm/src@1") == []
        assert self._host_reach(c)["state"] == "in_triage"
        c.close()

    def test_assess_wires_reachability_propagation_end_to_end(self, plan_path, run):
        # Prove cmd_assess (the reachability authority) actually invokes the propagation: assessing a
        # source not_affected must leave its rollup host's assessment.reachability not_affected too.
        conn = sqlite3.connect(str(plan_path)); conn.row_factory = sqlite3.Row
        for purl, srcs in (("pkg:pypi/mysrc@1.0", None), ("pkg:pypi/myhost@1.0", ["pkg:pypi/mysrc@1.0"])):
            a = {"reachability": {"state": "in_triage"}}
            if srcs:
                a["transitive_sources"] = srcs
            conn.execute("INSERT INTO findings (manifest_id,purl,id,type,priority,label,assessment) "
                         "VALUES (?,?,?,?,?,?,?)",
                         (TEST_MANIFEST_ID, purl, "CVE-9999-2001", "vulnerability", 1, "x", json.dumps(a)))
        conn.commit(); conn.close()

        run("plan.py", "assess", "--plan", str(plan_path), "--manifest", TEST_MANIFEST_ID,
            "--purl", "mysrc", "--cve", "CVE-9999-2001", "--state", "not_affected",
            "--justification", "component_not_present", "--detail", "not imported")

        conn = sqlite3.connect(str(plan_path)); conn.row_factory = sqlite3.Row
        host_a = json.loads(conn.execute(
            "SELECT assessment FROM findings WHERE purl='pkg:pypi/myhost@1.0' AND id='CVE-9999-2001'"
        ).fetchone()["assessment"])
        conn.close()
        assert host_a["reachability"]["state"] == "not_affected"
        assert host_a["reachability"]["justification"] == "component_not_present"
        assert host_a["reachability"]["source"] == "pkg:pypi/mysrc@1.0"


# ---------------------------------------------------------------------------
# assess-batch
# ---------------------------------------------------------------------------

class TestAssessBatch:

    BATCH_DATA = json.dumps([
        {
            "manifest_id": TEST_MANIFEST_ID,
            "purl": "lxml",
            "cve": "CVE-2024-56171",
            "assessment": {"state": "exploitable", "detail": "reachable from app entrypoint"},
        },
        {
            "manifest_id": TEST_MANIFEST_ID,
            "purl": "lxml",
            "cve": "CVE-2025-24928",
            "assessment": {"state": "not_affected", "justification": "component_not_present"},
        },
    ])

    def test_exits_0(self, plan_path, run):
        r = run("plan.py", "assess-batch", "--plan", str(plan_path), "--data", self.BATCH_DATA)
        assert r.returncode == 0

    def test_both_findings_assessed(self, plan_path, run):
        run("plan.py", "assess-batch", "--plan", str(plan_path), "--data", self.BATCH_DATA)
        f1 = _finding(plan_path, "lxml", "CVE-2024-56171")["assessment"]["reachability"]
        f2 = _finding(plan_path, "lxml", "CVE-2025-24928")["assessment"]["reachability"]
        assert f1["state"] == "exploitable"
        assert f2["state"] == "not_affected"
        assert f2["justification"] == "component_not_present"

    def test_missing_manifest_id_rejected(self, plan_path, run):
        # Mirror triage-batch/remediate-batch: a missing manifest_id must produce a
        # clear error, not a confusing "finding not found".
        bad = json.dumps([{
            "purl": "lxml", "cve": "CVE-2024-56171",
            "assessment": {"state": "exploitable"},
        }])
        r = run("plan.py", "assess-batch", "--plan", str(plan_path), "--data", bad)
        assert r.returncode == 1
        assert "manifest_id" in r.stderr

    # --- taint tracking additions (confidence + taint_path in batch JSON) ------

    def test_batch_confidence_and_taint_path_stored(self, plan_path, run):
        data = json.dumps([{
            "manifest_id": TEST_MANIFEST_ID, "purl": "lxml", "cve": "CVE-2024-56171",
            "assessment": {
                "state": "exploitable", "confidence": "taint_confirmed",
                "call_sites": ["a.py:34"],
                "taint_path": [
                    {"role": "source", "file": "a.py", "line": 9, "label": "req"},
                    {"role": "sink", "file": "a.py", "line": 34, "label": "sink"},
                ],
            },
        }])
        run("plan.py", "assess-batch", "--plan", str(plan_path), "--data", data)
        r = _finding(plan_path, "lxml", "CVE-2024-56171")["assessment"]["reachability"]
        assert r["confidence"] == "taint_confirmed"
        assert [s["role"] for s in r["taint_path"]] == ["source", "sink"]

    def test_batch_confidence_defaults_to_heuristic(self, plan_path, run):
        data = json.dumps([{
            "manifest_id": TEST_MANIFEST_ID, "purl": "lxml", "cve": "CVE-2024-56171",
            "assessment": {"state": "exploitable"},
        }])
        run("plan.py", "assess-batch", "--plan", str(plan_path), "--data", data)
        r = _finding(plan_path, "lxml", "CVE-2024-56171")["assessment"]["reachability"]
        assert r["confidence"] == "heuristic" and r["taint_path"] == []

    def test_batch_invalid_confidence_rejected(self, plan_path, run):
        data = json.dumps([{
            "manifest_id": TEST_MANIFEST_ID, "purl": "lxml", "cve": "CVE-2024-56171",
            "assessment": {"state": "exploitable", "confidence": "bogus"},
        }])
        r = run("plan.py", "assess-batch", "--plan", str(plan_path), "--data", data)
        assert r.returncode == 1
        assert "confidence" in r.stderr

    def test_batch_malformed_taint_path_rejected(self, plan_path, run):
        # a step missing its line, and carrying an unexpected key, must be rejected
        data = json.dumps([{
            "manifest_id": TEST_MANIFEST_ID, "purl": "lxml", "cve": "CVE-2024-56171",
            "assessment": {"state": "exploitable",
                           "taint_path": [{"role": "source", "file": "a.py", "col": 3}]},
        }])
        r = run("plan.py", "assess-batch", "--plan", str(plan_path), "--data", data)
        assert r.returncode == 1
        assert "taint_path" in r.stderr


# ---------------------------------------------------------------------------
# triage-batch
# ---------------------------------------------------------------------------

class TestTriageBatch:

    BATCH_DATA = json.dumps([
        {
            "manifest_id": TEST_MANIFEST_ID,
            "purl": "lxml",
            "cve": "CVE-2024-56171",
            "triage": {
                "verdict": "CONFIRMED",
                "severity_adjustment": "UNCHANGED",
                "sources": [{"name": "nvd", "url": None, "advisory_id": None, "cvss": None, "epss": None, "severity": "critical", "affected_range": "< 6.1.1", "fix_version": "6.1.1"}],
            },
        },
        {
            "manifest_id": TEST_MANIFEST_ID,
            "purl": "lxml",
            "cve": "CVE-2025-24928",
            "triage": {
                "verdict": "FALSE_POSITIVE",
                "severity_adjustment": "DOWNGRADED",
                "sources": [],
            },
        },
    ])

    def test_exits_0(self, plan_path, run):
        r = run("plan.py", "triage-batch", "--plan", str(plan_path), "--data", self.BATCH_DATA)
        assert r.returncode == 0

    def test_both_findings_triaged(self, plan_path, run):
        run("plan.py", "triage-batch", "--plan", str(plan_path), "--data", self.BATCH_DATA)
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]["verdict"] == "CONFIRMED"
        assert _finding(plan_path, "lxml", "CVE-2025-24928")["triage"]["verdict"] == "FALSE_POSITIVE"

    def test_meta_triaged_at_set(self, plan_path, run):
        run("plan.py", "triage-batch", "--plan", str(plan_path), "--data", self.BATCH_DATA)
        assert _plan(plan_path)["report"]["triaged_at"] is not None

    def test_missing_manifest_id_rejected(self, plan_path, run):
        bad = json.dumps([{
            "purl": "lxml", "cve": "CVE-2024-56171",
            "triage": {"verdict": "CONFIRMED", "severity_adjustment": "UNCHANGED", "sources": []},
        }])
        r = run("plan.py", "triage-batch", "--plan", str(plan_path), "--data", bad)
        assert r.returncode == 1

    def test_sources_as_dict_of_strings_rejected(self, plan_path, run):
        bad = json.dumps([{
            "manifest_id": TEST_MANIFEST_ID,
            "purl": "lxml", "cve": "CVE-2024-56171",
            "triage": {
                "verdict": "CONFIRMED", "severity_adjustment": "UNCHANGED",
                "sources": {"nvd": "CVSS 9.8 AV:N", "osv": "affected < 6.1.1"},
            },
        }])
        r = run("plan.py", "triage-batch", "--plan", str(plan_path), "--data", bad)
        assert r.returncode == 1

    def test_cvss_source_field_in_batch_rejected(self, plan_path, run):
        bad = json.dumps([{
            "manifest_id": TEST_MANIFEST_ID,
            "purl": "lxml", "cve": "CVE-2024-56171",
            "triage": {
                "verdict": "CONFIRMED", "severity_adjustment": "UNCHANGED",
                "sources": [{"name": "nvd", "cvss": {"version": 3, "score": 9.8, "source": "NVD primary"}}],
            },
        }])
        r = run("plan.py", "triage-batch", "--plan", str(plan_path), "--data", bad)
        assert r.returncode == 1

    def test_invalid_verdict_in_batch_rejected(self, plan_path, run):
        bad = json.dumps([{
            "manifest_id": TEST_MANIFEST_ID,
            "purl": "lxml", "cve": "CVE-2024-56171",
            "triage": {"verdict": "BOGUS", "severity_adjustment": "UNCHANGED", "sources": []},
        }])
        r = run("plan.py", "triage-batch", "--plan", str(plan_path), "--data", bad)
        assert r.returncode == 1


# ---------------------------------------------------------------------------
# remediate
# ---------------------------------------------------------------------------

class TestRemediate:

    DIFF = {
        "new_risks": False,
        "vulnerability_changes": {"added": [], "fixed": []},
        "indicator_changes": {"added": [], "removed": [], "changed": []},
        "classification_changes": {"added": [], "removed": []},
    }

    def test_exits_0(self, plan_path, run):
        r = run(
            "plan.py", "remediate",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--status", "resolved", "--action", "upgrade",
            "--old-version", "6.1.0", "--new-version", "6.1.1",
        )
        assert r.returncode == 0

    def test_remediation_populated(self, plan_path, run):
        run(
            "plan.py", "remediate",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--status", "resolved", "--action", "upgrade",
            "--old-version", "6.1.0", "--new-version", "6.1.1",
            "--rescan-recommendation", "APPROVE", "--notes", "Upgraded successfully.",
        )
        rem = _finding(plan_path, "lxml", "CVE-2024-56171")["remediation"]
        assert rem["status"] == "resolved"
        assert rem["new_version"] == "6.1.1"

    def test_summary_stored(self, plan_path, run):
        run(
            "plan.py", "remediate",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--status", "resolved", "--action", "upgrade",
            "--summary", "Upgraded lxml from 6.1.0 to 6.1.1 to resolve CVE-2024-56171.",
        )
        rem = _finding(plan_path, "lxml", "CVE-2024-56171")["remediation"]
        assert rem["summary"] == "Upgraded lxml from 6.1.0 to 6.1.1 to resolve CVE-2024-56171."

    def test_remediated_at_set(self, plan_path, run):
        run(
            "plan.py", "remediate",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--status", "resolved", "--action", "upgrade",
        )
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["remediation"]["remediated_at"] is not None

    def test_remediated_at_override_preserves_the_original_moment(self, plan_path, run):
        # A re-applied decision (a drop-and-recreate re-scan's restore) carries its
        # ORIGINAL moment via --remediated-at; without the override every restore
        # re-stamped history to restore time (live-observed 2026-07-29).
        run(
            "plan.py", "remediate",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--status", "blocked", "--action", "none",
            "--remediated-at", "2026-07-29T18:40:00+02:00",
        )
        rem = _finding(plan_path, "lxml", "CVE-2024-56171")["remediation"]
        assert rem["remediated_at"] == "2026-07-29T18:40:00+02:00"

    def test_does_not_overwrite_assessment(self, plan_path, run):
        run(
            "plan.py", "remediate",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--status", "resolved", "--action", "upgrade",
        )
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["assessment"]["cvss"]["score"] == 9.8

    def test_does_not_overwrite_triage(self, plan_path, run):
        run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "DOWNGRADED", "--severity-adjustment", "DOWNGRADED",
        )
        run(
            "plan.py", "remediate",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--status", "resolved", "--action", "upgrade",
        )
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["triage"]["verdict"] == "DOWNGRADED"

    def test_invalid_status_exits_nonzero(self, plan_path, run):
        r = run(
            "plan.py", "remediate",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--status", "done", "--action", "upgrade",
        )
        assert r.returncode != 0

    def test_invalid_action_exits_nonzero(self, plan_path, run):
        r = run(
            "plan.py", "remediate",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--status", "resolved", "--action", "patch",
        )
        assert r.returncode != 0

    def test_diff_stored_as_list(self, plan_path, run):
        run(
            "plan.py", "remediate",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--status", "resolved", "--action", "upgrade",
            "--diff", json.dumps(self.DIFF),
        )
        rem = _finding(plan_path, "lxml", "CVE-2024-56171")["remediation"]
        assert isinstance(rem["diff"], list)
        assert len(rem["diff"]) == 1
        assert rem["diff"][0]["new_risks"] is False

    def test_multiple_diffs_appended(self, plan_path, run):
        diff1 = {**self.DIFF, "new_risks": True, "vulnerability_changes": {"added": [{"id": "CVE-2099-1"}], "fixed": []}}
        diff2 = {**self.DIFF, "new_risks": False, "vulnerability_changes": {"added": [], "fixed": [{"id": "CVE-2099-1"}]}}
        run(
            "plan.py", "remediate",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--status", "blocked", "--action", "upgrade", "--diff", json.dumps(diff1),
        )
        run(
            "plan.py", "remediate",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--status", "resolved", "--action", "upgrade", "--diff", json.dumps(diff2),
        )
        rem = _finding(plan_path, "lxml", "CVE-2024-56171")["remediation"]
        assert len(rem["diff"]) == 2
        assert rem["diff"][0]["new_risks"] is True
        assert rem["diff"][1]["new_risks"] is False
        assert rem["status"] == "resolved"

    def test_blocked_with_compensating_controls(self, plan_path, run):
        run(
            "plan.py", "remediate",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--status", "blocked", "--action", "upgrade",
            "--blocker", "No patched wheel available.",
            "--compensating-control", "Switched to html.parser",
        )
        rem = _finding(plan_path, "lxml", "CVE-2024-56171")["remediation"]
        assert rem["status"] == "blocked"
        assert rem["blocker"] == "No patched wheel available."
        assert "Switched to html.parser" in rem["compensating_controls"]

    def test_rescan_recommendation_stored(self, plan_path, run):
        run(
            "plan.py", "remediate",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--status", "resolved", "--action", "upgrade",
            "--rescan-recommendation", "APPROVE",
        )
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["remediation"]["rescan"]["recommendation"] == "APPROVE"

    def test_invalid_diff_json_exits_1(self, plan_path, run):
        r = run(
            "plan.py", "remediate",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--status", "resolved", "--action", "upgrade",
            "--diff", "{not valid json",
        )
        assert r.returncode == 1


    def test_acceptance_audit_stored(self, plan_path, run):
        # When --acceptance is provided, the full audit trail from the risk
        # acceptance statement must be stored in the remediation record so the
        # report and auditors can trace who authorised the acceptance and why.
        run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
        )
        acceptance = json.dumps({
            "statement": "Transitive CVEs with no available fix are acceptable.",
            "audit": {
                "author": "tpericin@reversinglabs.com",
                "timestamp": "2026-05-22T10:00:00+02:00",
                "reason": "Reviewed with security team — cannot be remediated upstream.",
            },
        })
        run(
            "plan.py", "remediate",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--status", "accepted_risk", "--action", "none",
            "--summary", "Accepted per risk policy.",
            "--acceptance", acceptance,
        )
        rem = _finding(plan_path, "lxml", "CVE-2024-56171")["remediation"]
        assert rem["status"] == "accepted_risk"
        assert rem["acceptance"]["statement"] == "Transitive CVEs with no available fix are acceptable."
        assert rem["acceptance"]["audit"]["author"] == "tpericin@reversinglabs.com"
        assert rem["acceptance"]["audit"]["reason"] == "Reviewed with security team — cannot be remediated upstream."

    def test_acceptance_invalid_json_rejected(self, plan_path, run):
        r = run(
            "plan.py", "remediate",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--status", "accepted_risk", "--action", "none",
            "--acceptance", "not-valid-json",
        )
        assert r.returncode == 1

    def test_effective_status_recomputed_after_remediate(self, plan_path, run):
        # remediate (single) must recompute effective_status immediately —
        # previously it skipped _recompute_effective_statuses_db, leaving the
        # DB stale while remediate-batch did update it (asymmetry now fixed).
        lxml_before = next(p for p in _plan(plan_path)["packages"] if "lxml" in p["purl"])
        assert lxml_before["effective_status"] == "REJECT"

        # Resolve both CVEs one at a time via the single remediate command.
        for cve in ("CVE-2024-56171", "CVE-2025-24928"):
            run(
                "plan.py", "remediate",
                "--plan", str(plan_path),
                "--manifest", TEST_MANIFEST_ID,
                "--purl", "lxml", "--cve", cve,
                "--status", "resolved", "--action", "upgrade",
                "--summary", f"Upgraded to fix {cve}.",
            )

        lxml_after = next(p for p in _plan(plan_path)["packages"] if "lxml" in p["purl"])
        assert lxml_after["effective_status"] == "APPROVE"

    def test_effective_status_recomputed_after_assess(self, plan_path, run):
        # assess must recompute effective_status like triage/remediate — previously it skipped
        # _recompute_effective_statuses_db, so clearing an exploitable CVE to not_affected left a
        # stale REJECT on the package badge. After the fix the recompute fires and the package drops
        # off REJECT. It lands APPROVE because both CVEs become component_fixed
        # (not_affected/vulnerable_code_not_present) -- a CLOSED state the untriaged fallback correctly
        # skips. (Before Finding 1's fix this passed only by accident: the recompute path omitted
        # `type`, so the fallback was dead and never re-evaluated the verdict-None findings at all.)
        lxml_before = next(p for p in _plan(plan_path)["packages"] if "lxml" in p["purl"])
        assert lxml_before["effective_status"] == "REJECT"

        for cve in ("CVE-2024-56171", "CVE-2025-24928"):
            run(
                "plan.py", "assess",
                "--plan", str(plan_path),
                "--manifest", TEST_MANIFEST_ID,
                "--purl", "lxml", "--cve", cve,
                "--state", "not_affected", "--justification", "vulnerable_code_not_present",
            )

        lxml_after = next(p for p in _plan(plan_path)["packages"] if "lxml" in p["purl"])
        assert lxml_after["effective_status"] != "REJECT"      # the recompute fired (no stale REJECT)
        assert lxml_after["effective_status"] == "APPROVE"     # untriaged fixture path, like remediate


# ---------------------------------------------------------------------------
# remediate-batch
# ---------------------------------------------------------------------------

class TestRemediateBatch:

    BATCH_DATA = json.dumps([
        {
            "manifest_id": TEST_MANIFEST_ID,
            "purl": "lxml",
            "cve": "CVE-2024-56171",
            "remediation": {"status": "skipped", "action": "none", "notes": "FALSE_POSITIVE per triage"},
        },
        {
            "manifest_id": TEST_MANIFEST_ID,
            "purl": "lxml",
            "cve": "CVE-2025-24928",
            "remediation": {"status": "accepted_risk", "action": "none", "notes": "DOWNGRADED"},
        },
    ])

    def test_exits_0(self, plan_path, run):
        r = run("plan.py", "remediate-batch", "--plan", str(plan_path), "--data", self.BATCH_DATA)
        assert r.returncode == 0

    def test_both_findings_updated(self, plan_path, run):
        run("plan.py", "remediate-batch", "--plan", str(plan_path), "--data", self.BATCH_DATA)
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["remediation"]["status"] == "skipped"
        assert _finding(plan_path, "lxml", "CVE-2025-24928")["remediation"]["status"] == "accepted_risk"

    def test_missing_manifest_id_rejected(self, plan_path, run):
        bad = json.dumps([{
            "purl": "lxml", "cve": "CVE-2024-56171",
            "remediation": {"status": "skipped", "action": "none"},
        }])
        r = run("plan.py", "remediate-batch", "--plan", str(plan_path), "--data", bad)
        assert r.returncode == 1

    def test_invalid_status_in_batch_rejected(self, plan_path, run):
        bad = json.dumps([{
            "manifest_id": TEST_MANIFEST_ID,
            "purl": "lxml", "cve": "CVE-2024-56171",
            "remediation": {"status": "done", "action": "none"},
        }])
        r = run("plan.py", "remediate-batch", "--plan", str(plan_path), "--data", bad)
        assert r.returncode == 1

    def test_effective_status_recomputed_after_accepting_not_cve(self, tmp_path, run):
        report = {
            "analysis": {
                "schema": 1,
                "timestamp": "2026-01-01T00:00:00+00:00",
                "report": {
                    "packages": [{
                        "purl": "pkg:pypi/mylib@1.0.0",
                        "analysis": {
                            "recommendation": "REJECT",
                            "assessment": {},
                            "vulnerabilities": {},
                            "policy": {
                                "violations": {
                                    "SQ34101": {
                                        "status": "fail",
                                        "description": "Sensitive information detected.",
                                        "violations": 1, "override": None,
                                    }
                                }
                            },
                        },
                    }],
                },
            }
        }
        (tmp_path / "rl-protect.report.json").write_text(json.dumps(report), encoding="utf-8")
        (tmp_path / "requirements.txt").write_text("mylib>=1.0.0\n", encoding="utf-8")
        plan = tmp_path / ".rl-protect" / "plan" / "remediation-plan.db"
        run("plan.py", "create", "--report", str(tmp_path / "rl-protect.report.json"), "--manifest-id", TEST_MANIFEST_ID)

        pkg = next(p for p in _plan(plan)["packages"] if "mylib" in p["purl"])
        assert pkg["effective_status"] == "REJECT"

        pkg_data = next(p for p in _plan(plan)["packages"] if "mylib" in p["purl"])
        purl = pkg_data["purl"]
        run("plan.py", "triage-batch", "--plan", str(plan), "--data", json.dumps([{
            "manifest_id": TEST_MANIFEST_ID,
            "purl": purl,
            "cve": "SQ34101",
            "verdict": "NOT_CVE",
        }]))
        batch = json.dumps([{
            "manifest_id": TEST_MANIFEST_ID,
            "purl": purl,
            "cve": "SQ34101",
            "remediation": {"status": "accepted_risk", "action": "none"},
        }])
        run("plan.py", "remediate-batch", "--plan", str(plan), "--data", batch)

        pkg = next(p for p in _plan(plan)["packages"] if "mylib" in p["purl"])
        assert pkg["effective_status"] == "APPROVE"


# ---------------------------------------------------------------------------
# revert  (clear a finding's accepted_risk overlay)
# ---------------------------------------------------------------------------

class TestRevert:

    def _accept(self, plan_path, run, cve="CVE-2024-56171"):
        acceptance = json.dumps({"statement": "Accepted.",
                                 "audit": {"author": "t@example.com",
                                           "timestamp": "2026-01-01T00:00:00+00:00",
                                           "reason": "ok"}})
        run("plan.py", "remediate", "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID, "--purl", "lxml", "--cve", cve,
            "--status", "accepted_risk", "--action", "none",
            "--summary", "Accepted.", "--acceptance", acceptance)

    def test_revert_clears_acceptance(self, plan_path, run):
        self._accept(plan_path, run)
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["remediation"]["status"] == "accepted_risk"
        r = run("plan.py", "revert", "--plan", str(plan_path),
                "--manifest", TEST_MANIFEST_ID, "--purl", "lxml", "--cve", "CVE-2024-56171")
        assert r.returncode == 0, r.stderr
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["remediation"] is None

    def test_revert_recomputes_effective_status(self, plan_path, run):
        self._accept(plan_path, run)
        run("plan.py", "revert", "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID, "--purl", "lxml", "--cve", "CVE-2024-56171")
        # the CVE is active again -> the package is no longer cleared by the acceptance
        rem = _finding(plan_path, "lxml", "CVE-2024-56171")["remediation"]
        assert rem is None

    def test_revert_refuses_non_accepted(self, plan_path, run):
        # a resolved (fixed) finding must not be wiped by revert
        run("plan.py", "remediate", "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID, "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--status", "resolved", "--action", "upgrade",
            "--old-version", "6.1.0", "--new-version", "6.1.1")
        r = run("plan.py", "revert", "--plan", str(plan_path),
                "--manifest", TEST_MANIFEST_ID, "--purl", "lxml", "--cve", "CVE-2024-56171")
        assert r.returncode != 0
        assert "accepted_risk" in r.stderr
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["remediation"]["status"] == "resolved"

    def test_revert_untouched_finding_errors(self, plan_path, run):
        r = run("plan.py", "revert", "--plan", str(plan_path),
                "--manifest", TEST_MANIFEST_ID, "--purl", "lxml", "--cve", "CVE-2024-56171")
        assert r.returncode != 0


# ---------------------------------------------------------------------------
# implement
# ---------------------------------------------------------------------------

class TestImplement:

    def test_exits_0(self, plan_path, run):
        r = run(
            "plan.py", "implement",
            "--plan", str(plan_path),
            "--file", "requirements.txt:certifi>=2024.7.4 added",
            "--suite", "pytest", "--passed", "12", "--failed", "0",
        )
        assert r.returncode == 0

    def test_files_changed_stored(self, plan_path, run):
        run(
            "plan.py", "implement",
            "--plan", str(plan_path),
            "--file", "requirements.txt:certifi>=2024.7.4 added",
        )
        fc = _plan(plan_path)["implementation"]["files_changed"]
        assert len(fc) == 1
        assert fc[0]["path"] == "requirements.txt"
        assert "certifi" in fc[0]["change"]

    def test_multiple_files_stored(self, plan_path, run):
        run(
            "plan.py", "implement",
            "--plan", str(plan_path),
            "--file", "requirements.txt:bump requests",
            "--file", "pyproject.toml:update constraint",
        )
        fc = _plan(plan_path)["implementation"]["files_changed"]
        assert len(fc) == 2

    def test_test_results_stored(self, plan_path, run):
        run(
            "plan.py", "implement",
            "--plan", str(plan_path),
            "--suite", "pytest", "--passed", "12", "--failed", "0",
        )
        tr = _plan(plan_path)["implementation"]["test_results"]
        assert tr["passed"] == 12
        assert tr["failed"] == 0
        assert tr["suite"] == "pytest"
        assert tr["ran"] is True

    def test_remediated_at_set(self, plan_path, run):
        run("plan.py", "implement", "--plan", str(plan_path), "--suite", "pytest", "--passed", "1", "--failed", "0")
        assert _plan(plan_path)["report"]["remediated_at"] is not None

    def test_second_call_merges_files_and_tests(self, plan_path, run):
        run(
            "plan.py", "implement",
            "--plan", str(plan_path),
            "--file", "requirements.txt:updated",
        )
        run(
            "plan.py", "implement",
            "--plan", str(plan_path),
            "--suite", "pytest", "--passed", "5", "--failed", "0",
        )
        impl = _plan(plan_path)["implementation"]
        assert impl["files_changed"][0]["path"] == "requirements.txt"
        assert impl["test_results"]["passed"] == 5

    def test_exits_0_with_no_optional_args(self, plan_path, run):
        r = run("plan.py", "implement", "--plan", str(plan_path))
        assert r.returncode == 0


# ---------------------------------------------------------------------------
# findings / finding
# ---------------------------------------------------------------------------

class TestFindings:

    def test_exits_0(self, plan_path, run):
        assert run("plan.py", "findings", "--plan", str(plan_path)).returncode == 0

    def test_returns_json_array(self, plan_path, run):
        r = run("plan.py", "findings", "--plan", str(plan_path))
        data = json.loads(r.stdout)
        assert isinstance(data, list)

    def test_all_findings_returned_by_default(self, plan_path, run):
        r = run("plan.py", "findings", "--plan", str(plan_path))
        ids = [f["id"] for f in json.loads(r.stdout)]
        assert "CVE-2024-56171" in ids
        assert "CVE-2024-39689" in ids

    def test_manifest_id_in_output(self, plan_path, run):
        r = run("plan.py", "findings", "--plan", str(plan_path))
        for f in json.loads(r.stdout):
            assert "manifest_id" in f

    def test_manifest_filter(self, plan_path, run):
        r = run("plan.py", "findings", "--plan", str(plan_path), "--manifest", TEST_MANIFEST_ID)
        assert len(json.loads(r.stdout)) > 0

    def test_unknown_manifest_filter_returns_empty(self, plan_path, run):
        r = run("plan.py", "findings", "--plan", str(plan_path), "--manifest", "00000000-0000-0000-0000-000000000000")
        assert json.loads(r.stdout) == []

    def test_untriaged_filter(self, plan_path, run):
        run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
        )
        r = run("plan.py", "findings", "--plan", str(plan_path), "--untriaged")
        ids = [f["id"] for f in json.loads(r.stdout)]
        assert "CVE-2024-56171" not in ids
        assert "CVE-2024-39689" in ids

    def test_unresolved_filter(self, plan_path, run):
        run(
            "plan.py", "remediate",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--status", "resolved", "--action", "upgrade",
        )
        r = run("plan.py", "findings", "--plan", str(plan_path), "--unresolved")
        ids = [f["id"] for f in json.loads(r.stdout)]
        assert "CVE-2024-56171" not in ids
        assert "CVE-2024-39689" in ids

    def test_purl_filter(self, plan_path, run):
        r = run("plan.py", "findings", "--plan", str(plan_path), "--purl", "lxml")
        purls = {f["purl"] for f in json.loads(r.stdout)}
        assert all("lxml" in p for p in purls)

    def test_compact_fields_present(self, plan_path, run):
        r = run("plan.py", "findings", "--plan", str(plan_path))
        f = next(x for x in json.loads(r.stdout) if x["id"] == "CVE-2024-56171")
        for field in ("manifest_id", "purl", "id", "type", "priority", "cvss", "exploit", "reachability"):
            assert field in f

    def test_untriaged_skips_transitive_finding_when_source_in_plan(self, plan_path, run):
        # findings --untriaged must not return a transitive host finding when its
        # source package is already in the plan — triaging the source will propagate.
        conn = sqlite3.connect(str(plan_path))
        conn.row_factory = sqlite3.Row
        host_assessment = json.dumps({
            "status": "fail",
            "cvss": {"version": 3, "score": 9.8, "vector": None},
            "exploit": ["EXISTS"],
            "reachability": {"state": "in_triage"},
            "recommendation": None,
            "notes": "",
            "transitive_sources": ["pkg:pypi/lxml@6.1.0"],  # lxml IS in the plan
        })
        conn.execute(
            "INSERT INTO findings (manifest_id, purl, id, type, priority, label, assessment)"
            " VALUES (?,?,?,?,?,?,?)",
            (TEST_MANIFEST_ID, "pkg:pypi/requests@2.33.1", "CVE-2024-56171",
             "vulnerability", 1, "lxml CVE via requests.", host_assessment),
        )
        conn.commit()
        conn.close()

        r = run("plan.py", "findings", "--plan", str(plan_path), "--untriaged")
        findings = json.loads(r.stdout)
        cve_purls = {(f["id"], f["purl"].split("?")[0]) for f in findings}
        assert ("CVE-2024-56171", "pkg:pypi/lxml@6.1.0") in cve_purls        # source shown
        assert ("CVE-2024-56171", "pkg:pypi/requests@2.33.1") not in cve_purls  # host skipped

    def test_untriaged_keeps_transitive_finding_when_source_absent(self, plan_path, run):
        # When transitive_sources is empty (source not identified in this plan),
        # findings --untriaged must still surface the finding — propagation cannot happen.
        conn = sqlite3.connect(str(plan_path))
        conn.row_factory = sqlite3.Row
        host_assessment = json.dumps({
            "status": "fail",
            "cvss": {"version": 3, "score": 7.5, "vector": None},
            "exploit": [],
            "reachability": {"state": "in_triage"},
            "recommendation": None,
            "notes": "",
            "transitive_sources": [],  # empty — source not identified in plan
        })
        conn.execute(
            "INSERT INTO findings (manifest_id, purl, id, type, priority, label, assessment)"
            " VALUES (?,?,?,?,?,?,?)",
            (TEST_MANIFEST_ID, "pkg:pypi/requests@2.33.1", "CVE-2024-ORPHAN",
             "vulnerability", 2, "Orphan transitive CVE.", host_assessment),
        )
        conn.commit()
        conn.close()

        r = run("plan.py", "findings", "--plan", str(plan_path), "--untriaged")
        ids = [f["id"] for f in json.loads(r.stdout)]
        assert "CVE-2024-ORPHAN" in ids

    def test_triage_verdict_in_compact(self, plan_path, run):
        run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
        )
        r = run("plan.py", "findings", "--plan", str(plan_path))
        f = next(x for x in json.loads(r.stdout) if x["id"] == "CVE-2024-56171")
        assert f["triage_verdict"] == "CONFIRMED"


class TestFinding:

    def test_exits_0(self, plan_path, run):
        r = run(
            "plan.py", "finding",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
        )
        assert r.returncode == 0

    def test_returns_full_finding(self, plan_path, run):
        r = run(
            "plan.py", "finding",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
        )
        data = json.loads(r.stdout)
        assert data["finding"]["id"] == "CVE-2024-56171"
        assert "assessment" in data["finding"]
        assert "purl" in data
        assert "manifest_id" in data

    def test_unknown_cve_exits_1(self, plan_path, run):
        r = run(
            "plan.py", "finding",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-9999-99999",
        )
        assert r.returncode == 1


# ---------------------------------------------------------------------------
# Enrichment model — cross-phase field isolation (now enforced by argparse)
# ---------------------------------------------------------------------------

class TestEnrichmentModel:

    def test_triage_has_no_status_flag(self, plan_path, run):
        r = run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
            "--status", "pass",
        )
        assert r.returncode != 0

    def test_triage_has_no_action_flag(self, plan_path, run):
        r = run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
            "--action", "upgrade",
        )
        assert r.returncode != 0

    def test_remediate_has_no_verdict_flag(self, plan_path, run):
        r = run(
            "plan.py", "remediate",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--status", "resolved", "--action", "upgrade",
            "--verdict", "CONFIRMED",
        )
        assert r.returncode != 0

    def test_assess_has_no_exploit_flag(self, plan_path, run):
        r = run(
            "plan.py", "assess",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--state", "in_triage",
            "--exploit", "EXISTS",
        )
        assert r.returncode != 0

    def test_remediate_does_not_touch_assessment(self, plan_path, run):
        run(
            "plan.py", "remediate",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--status", "resolved", "--action", "upgrade",
        )
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["assessment"]["cvss"]["score"] == 9.8

    def test_triage_does_not_touch_assessment(self, plan_path, run):
        run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
        )
        assert _finding(plan_path, "lxml", "CVE-2024-56171")["assessment"]["cvss"]["score"] == 9.8


# ---------------------------------------------------------------------------
# Error handling
# ---------------------------------------------------------------------------

class TestErrorHandling:

    def test_no_subcommand_exits_nonzero(self, run):
        assert run("plan.py").returncode != 0

    def test_missing_plan_file_exits_2(self, tmp_path, run):
        r = run(
            "plan.py", "triage",
            "--plan", str(tmp_path / "nonexistent.json"),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
        )
        assert r.returncode == 2

    def test_invalid_json_in_source_exits_1(self, plan_path, run):
        r = run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
            "--source", "{not valid json",
        )
        assert r.returncode == 1

    def test_source_non_object_exits_1(self, plan_path, run):
        r = run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
            "--source", '["list", "not", "object"]',
        )
        assert r.returncode == 1

    def test_unknown_purl_exits_1(self, plan_path, run):
        r = run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "pkg:pypi/nonexistent@1.0.0", "--cve", "CVE-2024-56171",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
        )
        assert r.returncode == 1

    def test_unknown_cve_exits_1(self, plan_path, run):
        r = run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-9999-99999",
            "--verdict", "CONFIRMED", "--severity-adjustment", "UNCHANGED",
        )
        assert r.returncode == 1

    def test_invalid_json_report_exits_2(self, tmp_path, run):
        (tmp_path / "rl-protect.report.json").write_text("{bad json", encoding="utf-8")
        assert run(
            "plan.py", "create",
            "--report", str(tmp_path / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID,
        ).returncode == 2

    def test_missing_required_verdict_exits_nonzero(self, plan_path, run):
        r = run(
            "plan.py", "triage",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--severity-adjustment", "UNCHANGED",  # missing --verdict
        )
        assert r.returncode != 0

    def test_missing_required_status_exits_nonzero(self, plan_path, run):
        r = run(
            "plan.py", "remediate",
            "--plan", str(plan_path),
            "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171",
            "--action", "upgrade",  # missing --status
        )
        assert r.returncode != 0


# ---------------------------------------------------------------------------
# drop-manifest
# ---------------------------------------------------------------------------

class TestIndicators:
    """cmd_indicators must merge across all substring-matched packages (M1)."""

    def _make_plan(self, tmp_path, run, packages):
        report = {"analysis": {"schema": 1, "timestamp": "2026-01-01T00:00:00+00:00",
                  "report": {"packages": packages}}}
        (tmp_path / "rl-protect.report.json").write_text(json.dumps(report), encoding="utf-8")
        (tmp_path / "requirements.txt").write_text("foo>=1.0.0\n", encoding="utf-8")
        run("plan.py", "create", "--report", str(tmp_path / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID)
        return tmp_path / ".rl-protect" / "plan" / "remediation-plan.db"

    def test_single_match_returns_indicators(self, tmp_path, run):
        plan = self._make_plan(tmp_path, run, [{
            "purl": "pkg:pypi/foo@1.0.0",
            "analysis": {"recommendation": "APPROVE",
                         "indicators": ["network_communication", "persistence"]},
        }])
        out = json.loads(run("plan.py", "indicators", "--plan", str(plan), "--purl", "foo").stdout)
        assert out == ["network_communication", "persistence"]

    def test_multi_match_merges_and_dedups(self, tmp_path, run):
        # Substring 'foo' matches both foo and foobar — both packages' indicators
        # must appear, deduped. Previously only the first package was emitted.
        plan = self._make_plan(tmp_path, run, [
            {"purl": "pkg:pypi/foo@1.0.0",
             "analysis": {"recommendation": "APPROVE",
                          "indicators": ["network_communication", "shared"]}},
            {"purl": "pkg:pypi/foobar@1.0.0",
             "analysis": {"recommendation": "APPROVE",
                          "indicators": ["persistence", "shared"]}},
        ])
        out = json.loads(run("plan.py", "indicators", "--plan", str(plan), "--purl", "foo").stdout)
        assert "network_communication" in out
        assert "persistence" in out
        assert out.count("shared") == 1

    def test_no_match_returns_empty(self, tmp_path, run):
        plan = self._make_plan(tmp_path, run, [{
            "purl": "pkg:pypi/foo@1.0.0",
            "analysis": {"recommendation": "APPROVE", "indicators": ["network_communication"]},
        }])
        out = json.loads(run("plan.py", "indicators", "--plan", str(plan), "--purl", "zzz").stdout)
        assert out == []


class TestDropManifest:

    def test_drops_packages_and_findings(self, plan_path, run):
        a = _plan(plan_path)
        assert any("lxml" in p["purl"] for p in a["packages"])

        r = run("plan.py", "drop-manifest",
                "--plan", str(plan_path),
                "--manifest", TEST_MANIFEST_ID)
        assert r.returncode == 0

        a2 = _plan(plan_path)
        assert a2["packages"] == []
        assert not any(m["id"] == TEST_MANIFEST_ID for m in a2["report"]["manifests"])

    def test_unknown_manifest_exits_1(self, plan_path, run):
        r = run("plan.py", "drop-manifest",
                "--plan", str(plan_path),
                "--manifest", "00000000-0000-0000-0000-000000000000")
        assert r.returncode == 1


class TestPolicyFindingCollection:
    """Part A: collect non-vuln policy findings by GATE (fail/warning) or catalogue TIER,
    storing GATE in assessment.status and the TIER snapshot in assessment.risk_tier."""

    def _make_plan(self, tmp_path, run, violations):
        report = {"analysis": {"schema": 1, "timestamp": "2026-01-01T00:00:00+00:00",
                  "report": {"packages": [{
                      "purl": "pkg:pypi/mylib@1.0.0",
                      "analysis": {"recommendation": "WARN", "assessment": {},
                                   "vulnerabilities": {},
                                   "policy": {"violations": violations}},
                  }]}}}
        (tmp_path / "rl-protect.report.json").write_text(json.dumps(report), encoding="utf-8")
        (tmp_path / "requirements.txt").write_text("mylib>=1.0.0\n", encoding="utf-8")
        run("plan.py", "create", "--report", str(tmp_path / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID)
        return tmp_path / ".rl-protect" / "plan" / "remediation-plan.db"

    def _findings(self, plan):
        pkg = next(p for p in _plan(plan)["packages"] if "mylib" in p["purl"])
        return {f["id"]: f for f in pkg["findings"]}

    def test_gate_pass_with_tier_is_collected(self, tmp_path, run):
        # SQ34204: gate pass, catalogue tier warning -> collected as a secrets finding
        plan = self._make_plan(tmp_path, run, {
            "SQ34204": {"status": "pass", "description": "debugging symbols", "violations": 2, "override": None},
        })
        f = self._findings(plan)
        assert "SQ34204" in f
        assert f["SQ34204"]["type"] == "secrets"
        assert f["SQ34204"]["assessment"]["status"] == "pass"         # GATE
        assert f["SQ34204"]["assessment"]["risk_tier"] == "warning"   # TIER snapshot

    def test_gate_fail_stores_gate_and_tier(self, tmp_path, run):
        # SQ14125: gate warning, catalogue tier pass — GATE kept in status (back-compat)
        plan = self._make_plan(tmp_path, run, {
            "SQ14125": {"status": "warning", "description": "cfg", "violations": 1, "override": None},
        })
        f = self._findings(plan)["SQ14125"]
        assert f["assessment"]["status"] == "warning"   # GATE
        assert f["assessment"]["risk_tier"] == "pass"   # TIER

    def test_gate_pass_no_tier_is_skipped(self, tmp_path, run):
        # Unknown code: gate pass, no catalogue tier -> nothing to track, not collected
        plan = self._make_plan(tmp_path, run, {
            "SQ99999": {"status": "pass", "description": "unknown", "violations": 1, "override": None},
        })
        assert "SQ99999" not in self._findings(plan)

    def test_vulnerability_code_never_collected(self, tmp_path, run):
        # SQ31105: vulnerabilities category, gate pass, tier warning -> excluded (CVE-owned)
        plan = self._make_plan(tmp_path, run, {
            "SQ31105": {"status": "pass", "description": "high sev", "violations": 1, "override": None},
        })
        assert "SQ31105" not in self._findings(plan)


class TestEffectiveStatusResolved:
    """A resolved (fixed) CVE is closed — it must not escalate the package."""

    def test_resolved_exploitable_cve_does_not_reject(self):
        pkg = {"recommendation": "APPROVE", "findings": [{
            "type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
            "assessment": {"reachability": {"state": "exploitable"}},
            "remediation": {"status": "resolved"}}]}
        assert _plan_mod._compute_pkg_effective_status(pkg) == "APPROVE"

    def test_unresolved_exploitable_cve_still_rejects(self):
        pkg = {"recommendation": "APPROVE", "findings": [{
            "type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
            "assessment": {"reachability": {"state": "exploitable"}},
            "remediation": None}]}
        assert _plan_mod._compute_pkg_effective_status(pkg) == "REJECT"

    def test_component_fixed_closes_package(self):
        # A CVE cleared as component_fixed (not_affected / vulnerable_code_not_present) is a genuine
        # resolution — the vulnerable version isn't in the build — so it must NOT hold the package at
        # WARN; the badge reads APPROVE, like a resolved finding, even with remediation still pending.
        pkg = {"recommendation": "REJECT", "findings": [{
            "type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
            "assessment": {"reachability": {
                "state": "not_affected", "justification": "vulnerable_code_not_present"}},
            "remediation": None}]}
        assert _plan_mod._is_component_fixed(pkg["findings"][0]) is True
        assert _plan_mod._compute_pkg_effective_status(pkg) == "APPROVE"

    def test_structural_not_reachable_closes_package(self):
        # A structural / evidence-backed not_affected reason (package not imported, vulnerable code not
        # called, fixed version in build) has no attack surface in THIS app, so it closes the badge to
        # APPROVE. (The CVE row still renders NOT REACHABLE; only the badge relaxes.)
        for just in ("component_not_present", "vulnerable_code_not_in_execute_path",
                     "vulnerable_code_not_present"):
            pkg = {"recommendation": "REJECT", "findings": [{
                "type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
                "assessment": {"reachability": {"state": "not_affected", "justification": just}},
                "remediation": None}]}
            f = pkg["findings"][0]
            assert _plan_mod._is_not_reachable(f) is True, just
            assert _plan_mod._is_unproven_reachability(f) is False, just
            assert _plan_mod._compute_pkg_effective_status(pkg) == "APPROVE", just

    def test_unproven_no_dataflow_holds_warn_not_approve(self):
        # opengrep's no-tainted-dataflow result is intraprocedurally blind -> UNPROVEN. It must NOT
        # close the package (that would trust a heuristic with a known blind spot); it stays a soft
        # WARN residual. Never REJECT (a not_affected finding is not exploitable), even at critical CVSS.
        pkg = {"recommendation": "REJECT", "findings": [{
            "type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
            "assessment": {"cvss": {"score": 9.8}, "reachability": {
                "state": "not_affected", "justification": "no_tainted_dataflow_to_sink"}},
            "remediation": None}]}
        f = pkg["findings"][0]
        assert _plan_mod._is_not_reachable(f) is False
        assert _plan_mod._is_unproven_reachability(f) is True
        assert _plan_mod._compute_pkg_effective_status(pkg) == "WARN"

    def test_untriaged_not_reachable_does_not_reject(self):
        # Review Q2-#1: the assessor stamps not_affected/component_not_present on an un-imported
        # package but does NOT fabricate a verdict — so between the assess and triage stages the
        # finding is not_affected with verdict None. `_still_open_untriaged` must exempt it (else it
        # forces the raw REJECT recommendation while every card is green — the _is_not_reachable badge
        # relaxation never runs). App-centric: an un-imported package reads APPROVE.
        f = {"type": "vulnerability", "triage": None,
             "assessment": {"exploit": ["EXISTS"], "reachability": {
                 "state": "not_affected", "justification": "component_not_present"}},
             "remediation": None}
        assert _plan_mod._still_open_untriaged(f) is False
        assert _plan_mod._compute_pkg_effective_status({"recommendation": "REJECT", "findings": [f]}) == "APPROVE"

    def test_triaged_rollup_does_not_warn(self):
        # Data audit: a CONFIRMED transitive roll-up (TRIAGED in assessment.exploit, reach in_triage)
        # is surfaced + REJECTs on its SOURCE package and hidden on this host everywhere else — so it
        # must not hold this host at WARN with an empty card (the celery/redis/pytest-celery phantoms).
        f = {"type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
             "assessment": {"exploit": ["TRIAGED"], "reachability": {"state": "in_triage"}},
             "remediation": None}
        assert _plan_mod._is_triaged_rollup(f) is True
        assert _plan_mod._still_open_untriaged(f) is False
        assert _plan_mod._compute_pkg_effective_status({"recommendation": "WARN", "findings": [f]}) == "APPROVE"

    def test_triaged_exploitable_still_rejects(self):
        # ...but the exploitable->REJECT loop deliberately does NOT skip TRIAGED: when the source
        # package is absent from the plan, a TRIAGED+exploitable roll-up is the only signal of real
        # risk, so it still escalates (the F5 conservative design call — unchanged by this fix).
        f = {"type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
             "assessment": {"exploit": ["TRIAGED"], "reachability": {"state": "exploitable"}},
             "remediation": None}
        assert _plan_mod._compute_pkg_effective_status({"recommendation": "REJECT", "findings": [f]}) == "REJECT"


# ---------------------------------------------------------------------------
# component-check : read-only remediation aid (affected / unknown, never stamps)
# ---------------------------------------------------------------------------

def _rollup_host_pkg(purl, *, exploit=("UNPROVEN", "FIXABLE"), cert="pkg:pypi/certifi@2024.7.4"):
    return {
        "purl": purl,
        "dependencies": [cert],
        "analysis": {
            "recommendation": "WARN",
            "assessment": {"vulnerabilities": {
                "status": "warning", "count": 1, "label": "1 high severity vulnerability", "override": None}},
            "vulnerabilities": {
                "CVE-2024-39689": {
                    "summary": "Certifi removes GLOBALTRUST root certificates.",
                    "cvss": {"version": 3, "baseScore": 7.5},
                    "exploit": list(exploit),
                },
            },
            "policy": {"violations": {}},
        },
    }


def _rollup_report(cert_purl="pkg:pypi/certifi@2024.7.4", cert_cve=None):
    cert = {
        "purl": cert_purl,
        "analysis": {
            "recommendation": "REJECT" if cert_cve else "APPROVE",
            "assessment": {"vulnerabilities": {
                "status": "fail" if cert_cve else "pass", "count": 1 if cert_cve else 0,
                "label": "certifi", "override": None}},
            "vulnerabilities": ({cert_cve: {"summary": "c", "cvss": {"version": 3, "baseScore": 7.5},
                                            "exploit": ["UNPROVEN", "FIXABLE"]}} if cert_cve else {}),
            "policy": {"violations": {}},
        },
    }
    return {"analysis": {"schema": 1, "timestamp": "2026-07-03T12:00:00+00:00", "report": {"packages": [
        _rollup_host_pkg("pkg:pypi/requests@2.34.2", cert=cert_purl),
        _rollup_host_pkg("pkg:pypi/elastic-transport@9.2.1",
                         exploit=("UNPROVEN", "FIXABLE", "TRIAGED"), cert=cert_purl),
        cert,
    ]}}}


class TestComponentCheck:
    """component-check is a READ-ONLY remediation aid: name a vulnerable transitive dependency to pin
    (affected) or unknown. It NEVER stamps a finding -- whether a rolled-up vuln is inactive is
    rl-protect's call (TRIAGED, already honoured) or the triager's reachability, not synthesised here."""

    def _plan(self, tmp_path, run, report):
        (tmp_path / "rl-protect.report.json").write_text(json.dumps(report), encoding="utf-8")
        (tmp_path / "requirements.txt").write_text("requests>=2.34.2\n", encoding="utf-8")
        r = run("plan.py", "create", "--report", str(tmp_path / "rl-protect.report.json"),
                "--manifest-id", TEST_MANIFEST_ID)
        assert r.returncode == 0, r.stderr
        return tmp_path / ".rl-protect" / "plan" / "remediation-plan.db"

    def test_unknown_when_shared_dep_is_clean(self, tmp_path, run):
        # certifi resolved clean -> a range-flag on the hosts, NOT a pin target. We do not manufacture
        # a component_fixed here (that would resolve a finding rl-protect kept flagged). No mutation.
        plan = self._plan(tmp_path, run, _rollup_report("pkg:pypi/certifi@2024.7.4"))
        out = json.loads(run("plan.py", "component-check", "--cve", "CVE-2024-39689",
                             "--plan", str(plan)).stdout)
        assert out["recommendation"] == "unknown"
        f = _finding(plan, "requests", "CVE-2024-39689")
        assert f["assessment"]["reachability"]["state"] == "in_triage"      # untouched
        assert (f.get("triage") or {}).get("verdict") is None

    def test_affected_when_leaf_dep_is_vulnerable(self, tmp_path, run):
        # certifi node carries the CVE at a vulnerable version -> it is the pin target (affected).
        plan = self._plan(tmp_path, run,
                          _rollup_report("pkg:pypi/certifi@2022.6.15", cert_cve="CVE-2024-39689"))
        out = json.loads(run("plan.py", "component-check", "--cve", "CVE-2024-39689",
                             "--plan", str(plan)).stdout)
        assert out["recommendation"] == "affected"
        assert "certifi" in out["fix_targets"][0]["purl"]
        # still read-only -- naming a pin target does not stamp the host findings
        assert _finding(plan, "requests", "CVE-2024-39689")["assessment"]["reachability"]["state"] == "in_triage"


class TestComputeSummaryEffectiveStatus:
    """_compute_summary must count from the reconciled effective_status and gate the finding
    histogram on the active predicate — not the raw scanner recommendation / every finding."""

    def test_uses_effective_status_over_recommendation(self):
        pkgs = [{
            "recommendation": "REJECT", "effective_status": "WARN",
            "findings": [{
                "priority": 0, "type": "vulnerability",
                "assessment": {"reachability": {"state": "not_affected",
                                                "justification": "component_not_present"}},
                "triage": {"verdict": "CONFIRMED"}, "remediation": None,
            }],
        }]
        s = _plan_mod._compute_summary(pkgs)
        assert s["recommendations"]["reject"] == 0
        assert s["recommendations"]["warn"] == 1
        assert s["overall"] == "WARN"
        assert s["findings"]["0"] == 0            # the not-reachable CVE is not counted active

    def test_closed_findings_excluded_from_histogram(self):
        pkgs = [{
            "recommendation": "APPROVE", "effective_status": "APPROVE",
            "findings": [
                {"priority": 0, "type": "vulnerability", "assessment": {}, "triage": {"verdict": "FALSE_POSITIVE"}, "remediation": None},
                {"priority": 1, "type": "vulnerability", "assessment": {}, "triage": {"verdict": "CONFIRMED"}, "remediation": {"status": "resolved"}},
                {"priority": 2, "type": "vulnerability", "assessment": {"reachability": {"state": "not_affected", "justification": "vulnerable_code_not_present"}}, "triage": {"verdict": "CONFIRMED"}, "remediation": None},
            ],
        }]
        s = _plan_mod._compute_summary(pkgs)
        assert s["findings"] == {"0": 0, "1": 0, "2": 0, "3": 0}   # all closed -> none counted

    def test_active_finding_still_counted(self):
        pkgs = [{
            "recommendation": "REJECT", "effective_status": "REJECT",
            "findings": [{"priority": 0, "type": "vulnerability", "assessment": {"reachability": {"state": "exploitable"}},
                          "triage": {"verdict": "CONFIRMED"}, "remediation": None}],
        }]
        s = _plan_mod._compute_summary(pkgs)
        assert s["recommendations"]["reject"] == 1
        assert s["overall"] == "REJECT"
        assert s["findings"]["0"] == 1


class TestUntriagedFallback:
    """Finding 1: effective_status must fall back to the raw recommendation while a genuinely OPEN
    CVE is still untriaged, and must NOT be pinned by an untriaged-but-CLOSED finding. The recompute
    path once omitted `type`, silently disabling the whole fallback."""

    def test_open_untriaged_cve_holds_badge_after_partial_triage(self, plan_path, run):
        # lxml has two CVEs; triage ONE FALSE_POSITIVE, leave the other untriaged. The badge must
        # stay REJECT (the raw recommendation) -- a CVE is still unexamined.
        r = run("plan.py", "triage", "--plan", str(plan_path), "--manifest", TEST_MANIFEST_ID,
                "--purl", "lxml", "--cve", "CVE-2024-56171",
                "--verdict", "FALSE_POSITIVE", "--severity-adjustment", "UNCHANGED")
        assert r.returncode == 0, r.stderr
        lxml = next(p for p in _plan(plan_path)["packages"] if "lxml" in p["purl"])
        assert lxml["effective_status"] == "REJECT"      # CVE-2025-24928 still open

    def test_component_fixed_verdict_none_does_not_pin_badge(self):
        # over-reach guard: a closed finding (component_fixed) that happens to be untriaged must NOT
        # trigger the fallback -> the badge is APPROVE, not the raw REJECT.
        cf = {"type": "vulnerability", "triage": None, "remediation": None,
              "assessment": {"reachability": {"state": "not_affected",
                                              "justification": "vulnerable_code_not_present"}}}
        assert _plan_mod._compute_pkg_effective_status(
            {"recommendation": "REJECT", "findings": [cf]}) == "APPROVE"
        assert _plan_mod._still_open_untriaged(cf) is False

    def test_resolved_verdict_none_does_not_pin_badge(self):
        res = {"type": "vulnerability", "triage": None, "assessment": {},
               "remediation": {"status": "resolved"}}
        assert _plan_mod._compute_pkg_effective_status(
            {"recommendation": "REJECT", "findings": [res]}) == "APPROVE"

    def test_plain_untriaged_cve_is_open(self):
        f = {"type": "vulnerability", "triage": None, "remediation": None,
             "assessment": {"reachability": {"state": "in_triage"}}}
        assert _plan_mod._still_open_untriaged(f) is True


class TestGovernanceEffectiveStatus:
    """Finding 2: an unaccepted governance block wins the badge AND the export summary -- the plan
    side used to ignore governance, so a gov-blocked package whose CVEs were triaged away recomputed
    to APPROVE while the report rendered REJECT (and the summary under-counted rejects)."""

    _CLEARED = {"type": "vulnerability", "triage": {"verdict": "FALSE_POSITIVE"},
                "assessment": {}, "remediation": None}

    def test_unaccepted_gov_block_forces_reject(self):
        pkg = {"recommendation": "REJECT",
               "governance": [{"status": "blocked", "reason": "version published 2 days ago"}],
               "findings": [self._CLEARED]}          # every CVE cleared, yet governance blocks
        assert _plan_mod._compute_pkg_effective_status(pkg) == "REJECT"

    def test_accepted_gov_block_does_not_force_reject(self):
        pkg = {"recommendation": "REJECT",
               "governance": [{"status": "blocked", "acceptance": {"statement": "reviewed"}}],
               "findings": [self._CLEARED]}
        assert _plan_mod._compute_pkg_effective_status(pkg) == "APPROVE"

    def test_no_governance_unaffected(self):
        assert _plan_mod._compute_pkg_effective_status(
            {"recommendation": "APPROVE", "governance": [], "findings": []}) == "APPROVE"

    def test_summary_counts_gov_blocked_as_reject(self):
        # even with a stored effective_status of APPROVE, a gov-blocked package counts reject
        s = _plan_mod._compute_summary(
            [{"effective_status": "APPROVE", "governance": [{"status": "blocked"}], "findings": []}])
        assert s["recommendations"]["reject"] == 1
        assert s["overall"] == "REJECT"

    def test_end_to_end_gov_block_survives_triage(self, tmp_path, run):
        # CLI: a package blocked only by governance, whose lone CVE is triaged FALSE_POSITIVE, must
        # keep effective_status REJECT through the recompute (exercises the SELECT governance plumbing).
        report = {"analysis": {"schema": 1, "timestamp": "2026-07-04T00:00:00+00:00", "report": {"packages": [
            {"purl": "pkg:pypi/freshdep@1.0.0", "analysis": {
                "recommendation": "REJECT",
                "assessment": {"vulnerabilities": {"status": "warning", "count": 1, "label": "", "override": None}},
                "vulnerabilities": {"CVE-2024-7777": {"summary": "x", "cvss": {"version": 3, "baseScore": 7.5}, "exploit": ["UNPROVEN"]}},
                "policy": {"violations": {}, "governance": [{"status": "blocked", "reason": "version published 1 day ago"}]}}}]}}}
        (tmp_path / "rl-protect.report.json").write_text(json.dumps(report), encoding="utf-8")
        (tmp_path / "requirements.txt").write_text("freshdep>=1.0.0\n", encoding="utf-8")
        r = run("plan.py", "create", "--report", str(tmp_path / "rl-protect.report.json"),
                "--manifest-id", TEST_MANIFEST_ID)
        assert r.returncode == 0, r.stderr
        db = tmp_path / ".rl-protect" / "plan" / "remediation-plan.db"
        run("plan.py", "triage", "--plan", str(db), "--manifest", TEST_MANIFEST_ID,
            "--purl", "pkg:pypi/freshdep@1.0.0", "--cve", "CVE-2024-7777",
            "--verdict", "FALSE_POSITIVE", "--severity-adjustment", "UNCHANGED")
        a = _plan(db)
        pkg = next(p for p in a["packages"] if "freshdep" in p["purl"])
        assert pkg["effective_status"] == "REJECT"       # governance still blocks after triage
        assert a["summary"]["recommendations"]["reject"] == 1
        assert a["summary"]["overall"] == "REJECT"


class TestAcceptancePropagation:
    """F4: a risk-acceptance on a CVE at its SOURCE propagates CVE-globally to every transitive
    rollup host (mirrors triage propagation), so a host isn't left counted/badged active while its
    source is accepted. Revert clears the hosts too."""

    ACCEPTANCE = json.dumps({"statement": "Non-reachable transitive CVE.",
                             "audit": {"author": "sec@x.com", "timestamp": "2026-07-04T00:00:00+00:00",
                                       "reason": "reviewed"}})

    def _add_host(self, plan_path, rem=None):
        conn = sqlite3.connect(str(plan_path)); conn.row_factory = sqlite3.Row
        host_assessment = json.dumps({
            "status": "fail", "cvss": {"version": 3, "score": 9.8, "vector": None},
            "exploit": ["EXISTS"], "reachability": {"state": "in_triage"},
            "transitive_sources": ["pkg:pypi/lxml@6.1.0"]})
        conn.execute(
            "INSERT INTO findings (manifest_id, purl, id, type, priority, label, assessment, remediation)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (TEST_MANIFEST_ID, "pkg:pypi/requests@2.33.1", "CVE-2024-56171",
             "vulnerability", 1, "lxml CVE via requests.", host_assessment, rem))
        conn.commit(); conn.close()

    def _accept_source(self, plan_path, run):
        return run("plan.py", "remediate", "--plan", str(plan_path), "--manifest", TEST_MANIFEST_ID,
                   "--purl", "lxml", "--cve", "CVE-2024-56171",
                   "--status", "accepted_risk", "--action", "none",
                   "--summary", "Accepted at source.", "--acceptance", self.ACCEPTANCE)

    def test_accept_source_propagates_to_host(self, plan_path, run):
        self._add_host(plan_path)
        r = self._accept_source(plan_path, run)
        assert r.returncode == 0, r.stderr
        host = _finding(plan_path, "requests", "CVE-2024-56171")
        assert host["remediation"]["status"] == "accepted_risk"
        assert host["remediation"]["acceptance"]["statement"] == "Non-reachable transitive CVE."

    def test_revert_source_clears_host(self, plan_path, run):
        self._add_host(plan_path)
        self._accept_source(plan_path, run)
        assert _finding(plan_path, "requests", "CVE-2024-56171")["remediation"]["status"] == "accepted_risk"
        r = run("plan.py", "revert", "--plan", str(plan_path), "--manifest", TEST_MANIFEST_ID,
                "--purl", "lxml", "--cve", "CVE-2024-56171")
        assert r.returncode == 0, r.stderr
        assert _finding(plan_path, "requests", "CVE-2024-56171")["remediation"] is None

    def test_accept_does_not_clobber_independent_host_remediation(self, plan_path, run):
        # a host that already carries its OWN (resolved) remediation must not be overwritten
        self._add_host(plan_path, rem=json.dumps({"status": "resolved", "summary": "own fix"}))
        self._accept_source(plan_path, run)
        assert _finding(plan_path, "requests", "CVE-2024-56171")["remediation"]["status"] == "resolved"

    def test_batch_accept_propagates(self, plan_path, run):
        self._add_host(plan_path)
        batch = json.dumps([{"manifest_id": TEST_MANIFEST_ID, "purl": "lxml", "cve": "CVE-2024-56171",
                             "remediation": {"status": "accepted_risk", "action": "none",
                                             "acceptance": json.loads(self.ACCEPTANCE)}}])
        r = run("plan.py", "remediate-batch", "--plan", str(plan_path), "--data", batch)
        assert r.returncode == 0, r.stderr
        assert _finding(plan_path, "requests", "CVE-2024-56171")["remediation"]["status"] == "accepted_risk"

    def test_non_acceptance_does_not_propagate(self, plan_path, run):
        # resolving (not accepting) the source must NOT propagate -- a transitive fix is the
        # remediator's component-pin job, not a blanket host stamp.
        self._add_host(plan_path)
        run("plan.py", "remediate", "--plan", str(plan_path), "--manifest", TEST_MANIFEST_ID,
            "--purl", "lxml", "--cve", "CVE-2024-56171", "--status", "resolved", "--action", "upgrade",
            "--summary", "upgraded lxml")
        assert _finding(plan_path, "requests", "CVE-2024-56171")["remediation"] is None


class TestVersionOptionsRepropagation:
    """apply_installed_decisions_to_card is the single transfer, re-run on every recompute so
    alternate-version cards stay in step with the installed version's decisions -- i.e. every user
    decision applies to all versions equally and never goes stale."""

    def test_recompute_propagates_installed_decision_to_candidate_cards(self):
        import sqlite3 as _sq
        conn = _sq.connect(":memory:"); conn.row_factory = _sq.Row
        conn.execute("CREATE TABLE packages (manifest_id TEXT, purl TEXT, recommendation TEXT, "
                     "governance TEXT, version_options TEXT, effective_status TEXT)")
        conn.execute("CREATE TABLE findings (manifest_id TEXT, purl TEXT, id TEXT, type TEXT, "
                     "assessment TEXT, triage TEXT, remediation TEXT)")
        # installed version was cleared as not-imported (component_not_present, package-level)
        inst = json.dumps({"reachability": {"state": "not_affected", "justification": "component_not_present"}})
        conn.execute("INSERT INTO findings VALUES (?,?,?,?,?,?,?)",
                     ("m", "pkg:pypi/x@1.0", "CVE-OLD", "vulnerability", inst,
                      json.dumps({"verdict": "CONFIRMED"}), None))
        # candidate card is a STALE snapshot: its brand-new CVE still reads raw exploitable / REJECT
        card = {"purl": "pkg:pypi/x@2.0", "recommendation": "REJECT", "governance": [],
                "effective_status": "REJECT",
                "findings": [{"id": "CVE-NEW", "type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
                              "assessment": {"reachability": {"state": "exploitable"}}}]}
        vo = {"candidates": [{"version": "2.0", "card": card}]}
        conn.execute("INSERT INTO packages VALUES (?,?,?,?,?,?)",
                     ("m", "pkg:pypi/x@1.0", "APPROVE", "[]", json.dumps(vo), "APPROVE"))
        _plan_mod._recompute_effective_statuses_db(conn, "m", "pkg:pypi/x@1.0")
        stored = json.loads(conn.execute("SELECT version_options FROM packages").fetchone()["version_options"])
        cf = stored["candidates"][0]["card"]["findings"][0]
        assert cf["assessment"]["reachability"]["justification"] == "component_not_present"   # propagated
        assert stored["candidates"][0]["card"]["effective_status"] != "REJECT"                # recomputed


class TestApplyInstalledDecisionsToCard:
    def test_resolved_by_upgrade_row_is_left_untouched(self):
        # a FIXED-by-this-upgrade row must keep its stamp even though the same CVE was accepted on the
        # installed version -- the upgrade resolves it, so it is not re-inherited.
        installed = [{"id": "CVE-1", "type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
                      "remediation": {"status": "accepted_risk"},
                      "assessment": {"reachability": {"state": "exploitable"}}}]
        card = {"purl": "pkg:pypi/x@2.0", "recommendation": "APPROVE", "governance": [],
                "findings": [{"id": "CVE-1", "type": "vulnerability",
                              "remediation": {"status": "resolved", "action": "upgrade"},
                              "assessment": {"reachability": {"state": "exploitable"}}}]}
        _plan_mod.apply_installed_decisions_to_card(card, installed)
        assert card["findings"][0]["remediation"]["status"] == "resolved"     # not overwritten
        assert card["needs_triage"] == []

    def test_idempotent(self):
        installed = [{"id": "CVE-1", "type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
                      "assessment": {"reachability": {"state": "not_affected",
                                                      "justification": "vulnerable_code_not_in_execute_path"}}}]
        card = {"purl": "pkg:pypi/x@2.0", "recommendation": "REJECT", "governance": [],
                "findings": [{"id": "CVE-1", "type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
                              "assessment": {"reachability": {"state": "exploitable"}}},
                             {"id": "CVE-2", "type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
                              "assessment": {"reachability": {"state": "exploitable"}}}]}
        a = _plan_mod.apply_installed_decisions_to_card(card, installed)
        first = (a["effective_status"], list(a["needs_triage"]))
        b = _plan_mod.apply_installed_decisions_to_card(card, installed)
        assert (b["effective_status"], list(b["needs_triage"])) == first
        assert b["needs_triage"] == ["CVE-2"]                                 # new & un-inheritable


class TestTriageVersionSeam:
    """triage-version records a verdict for a candidate's genuinely-new CVE (which lives in the
    version_options JSON, not the findings table) and marks it candidate_triage so the live
    decision re-propagation preserves it instead of clobbering it."""

    def test_records_candidate_verdict_and_survives_repropagation(self, tmp_path):
        import sqlite3 as _sq
        from types import SimpleNamespace
        db = tmp_path / "plan.db"
        c0 = _sq.connect(str(db)); c0.execute("CREATE TABLE packages (manifest_id TEXT, purl TEXT, "
            "recommendation TEXT, governance TEXT, version_options TEXT, op_risk TEXT, effective_status TEXT)")
        c0.commit(); c0.close()
        conn = _plan_mod._open_db(db)                       # _ensure_package_columns adds the rest
        # a FRESH needs_triage finding stores JSON null for triage/assessment -- --verdict must not crash
        card = {"purl": "pkg:pypi/x@2.0", "recommendation": "REJECT", "governance": [],
                "effective_status": "REJECT", "needs_triage": ["CVE-NEW"],
                "findings": [{"id": "CVE-NEW", "type": "vulnerability", "triage": None,
                              "assessment": None}]}
        conn.execute("INSERT INTO packages (manifest_id, purl, recommendation, version_options) "
                     "VALUES (?,?,?,?)", ("m", "pkg:pypi/x@1.0", "APPROVE",
                     json.dumps({"candidates": [{"version": "2.0", "card": card}]})))
        conn.commit(); conn.close()
        args = SimpleNamespace(plan=str(db), manifest="m", purl="pkg:pypi/x@1.0", version="2.0",
                               cve="CVE-NEW", state="not_affected",
                               justification="vulnerable_code_not_in_execute_path",
                               verdict="CONFIRMED", detail="new fn not called", confidence="heuristic")
        assert _plan_mod.cmd_triage_version(args) == 0

        conn = _plan_mod._open_db(db)
        vo = json.loads(conn.execute("SELECT version_options FROM packages").fetchone()["version_options"])
        cf = vo["candidates"][0]["card"]["findings"][0]
        assert cf["assessment"]["reachability"]["state"] == "not_affected"
        assert cf["assessment"]["reachability"]["source"] == "candidate_triage"
        assert cf["triage"]["verdict"] == "CONFIRMED"        # --verdict stamped (was a null-triage crash)
        assert vo["candidates"][0]["card"]["needs_triage"] == []
        assert vo["candidates"][0]["card"]["effective_status"] != "REJECT"

        # A later installed-package mutation must NOT clobber the candidate-native verdict.
        conn.execute("CREATE TABLE IF NOT EXISTS findings (manifest_id TEXT, purl TEXT, id TEXT, "
                     "type TEXT, assessment TEXT, triage TEXT, remediation TEXT)")
        _plan_mod._recompute_effective_statuses_db(conn, "m", "pkg:pypi/x@1.0")
        vo2 = json.loads(conn.execute("SELECT version_options FROM packages").fetchone()["version_options"])
        cf2 = vo2["candidates"][0]["card"]["findings"][0]
        assert cf2["assessment"]["reachability"]["source"] == "candidate_triage"   # preserved
        assert vo2["candidates"][0]["card"]["needs_triage"] == []                   # not re-added
        conn.close()

    def test_errors_on_unknown_candidate(self, tmp_path):
        import sqlite3 as _sq
        from types import SimpleNamespace
        db = tmp_path / "plan.db"
        c0 = _sq.connect(str(db)); c0.execute("CREATE TABLE packages (manifest_id TEXT, purl TEXT, "
            "recommendation TEXT, governance TEXT, version_options TEXT, op_risk TEXT, effective_status TEXT)")
        c0.commit(); c0.close()
        conn = _plan_mod._open_db(db)
        conn.execute("INSERT INTO packages (manifest_id, purl, version_options) VALUES (?,?,?)",
                     ("m", "pkg:pypi/x@1.0", json.dumps({"candidates": []})))
        conn.commit(); conn.close()
        args = SimpleNamespace(plan=str(db), manifest="m", purl="pkg:pypi/x@1.0", version="9.9",
                               cve="CVE-X", state="not_affected", justification=None,
                               verdict=None, detail=None, confidence=None)
        assert _plan_mod.cmd_triage_version(args) == 1


# ---------------------------------------------------------------------------
# Package provenance / actionability stamp (SUGGESTED-FIX Step 1)
# ---------------------------------------------------------------------------

def _prov_pkg(purl, deps=None, rec="APPROVE"):
    """A minimal report package with an explicit dependency list (registry-metadata edges)."""
    return {
        "purl": purl,
        "analysis": {
            "recommendation": rec,
            "assessment": {},
            "vulnerabilities": {},
            "policy": {"violations": {}},
            "dependencies": list(deps or []),
        },
    }


def _prov_report(packages):
    return {"analysis": {"schema": 1, "timestamp": "2026-07-14T00:00:00+00:00",
                         "report": {"packages": packages}}}


def _make_prov_plan(tmp_path, run, packages, *, source_manifest=None, manifest_file="requirements.txt"):
    (tmp_path / "rl-protect.report.json").write_text(json.dumps(_prov_report(packages)), encoding="utf-8")
    (tmp_path / manifest_file).write_text("requests\n", encoding="utf-8")
    argv = ["plan.py", "create", "--report", str(tmp_path / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID, "--manifest", str(tmp_path / manifest_file)]
    if source_manifest:
        argv += ["--source-manifest", source_manifest]
    r = run(*argv)
    assert r.returncode == 0, r.stderr
    return tmp_path / ".rl-protect" / "plan" / "remediation-plan.db"


def _prov_levels(path):
    return {pkg["purl"]: (pkg.get("provenance") or {}).get("level")
            for pkg in _plan(path)["packages"]}


class TestProvenance:
    def test_direct_and_transitive_from_inbound_edges(self, tmp_path, run):
        # requests is a graph root (nothing lists it) -> direct; certifi is a dependency -> transitive.
        pkgs = [_prov_pkg("pkg:pypi/requests@2.33.1", deps=["pkg:pypi/certifi@2024.1.1"]),
                _prov_pkg("pkg:pypi/certifi@2024.1.1")]
        plan = _make_prov_plan(tmp_path, run, pkgs)
        levels = _prov_levels(plan)
        assert levels["pkg:pypi/requests@2.33.1"] == "direct"
        assert levels["pkg:pypi/certifi@2024.1.1"] == "transitive"

    def test_short_purl_normalization_ignores_artifact_qualifier(self, tmp_path, run):
        # The host purl carries an ?artifact= qualifier but the dep edge is bare — must still match.
        pkgs = [_prov_pkg("pkg:pypi/requests@2.33.1?artifact=requests-2.33.1-py3-none-any.whl",
                          deps=["pkg:pypi/certifi@2024.1.1"]),
                _prov_pkg("pkg:pypi/certifi@2024.1.1?artifact=certifi-2024.1.1-py3-none-any.whl")]
        plan = _make_prov_plan(tmp_path, run, pkgs)
        levels = _prov_levels(plan)
        assert levels["pkg:pypi/requests@2.33.1?artifact=requests-2.33.1-py3-none-any.whl"] == "direct"
        assert levels["pkg:pypi/certifi@2024.1.1?artifact=certifi-2024.1.1-py3-none-any.whl"] == "transitive"

    def test_version_mismatched_edge_stays_unmatched(self, tmp_path, run):
        # sqlalchemy is listed only at a DIFFERENT version than the one scanned -> no inbound edge on
        # the scanned node -> it classifies direct (the graph-only false-positive the plan documents).
        pkgs = [_prov_pkg("pkg:pypi/app@1.0", deps=["pkg:pypi/sqlalchemy@1.4.0"]),
                _prov_pkg("pkg:pypi/sqlalchemy@2.0.0")]
        plan = _make_prov_plan(tmp_path, run, pkgs)
        levels = _prov_levels(plan)
        assert levels["pkg:pypi/sqlalchemy@2.0.0"] == "direct"

    def test_lock_level_from_source_manifest(self, tmp_path, run):
        # A lock-sourced scan (--source-manifest present) -> every package is `lock`, edges notwithstanding.
        pkgs = [_prov_pkg("pkg:pypi/requests@2.33.1", deps=["pkg:pypi/certifi@2024.1.1"]),
                _prov_pkg("pkg:pypi/certifi@2024.1.1")]
        plan = _make_prov_plan(tmp_path, run, pkgs,
                               source_manifest=str(tmp_path / "pyproject.toml"), manifest_file="poetry.lock")
        levels = _prov_levels(plan)
        assert set(levels.values()) == {"lock"}

    def test_lock_level_from_lock_basename_fallback(self, tmp_path, run):
        # No --source-manifest, but the scanned file basename IS a known lock -> still `lock`.
        pkgs = [_prov_pkg("pkg:npm/a@1.0", deps=["pkg:npm/b@2.0"]), _prov_pkg("pkg:npm/b@2.0")]
        plan = _make_prov_plan(tmp_path, run, pkgs, manifest_file="pnpm-lock.yaml")
        assert set(_prov_levels(plan).values()) == {"lock"}

    def test_unknown_fail_open_when_no_graph(self, tmp_path, run):
        # No package carries any dependency edge -> the report has no graph -> everything `unknown`.
        pkgs = [_prov_pkg("pkg:pypi/requests@2.33.1"), _prov_pkg("pkg:pypi/certifi@2024.1.1")]
        plan = _make_prov_plan(tmp_path, run, pkgs)
        assert set(_prov_levels(plan).values()) == {"unknown"}

    def test_stamp_survives_export_roundtrip_and_recreate(self, tmp_path, run):
        pkgs = [_prov_pkg("pkg:pypi/requests@2.33.1", deps=["pkg:pypi/certifi@2024.1.1"]),
                _prov_pkg("pkg:pypi/certifi@2024.1.1")]
        plan = _make_prov_plan(tmp_path, run, pkgs)
        before = _prov_levels(plan)
        # Re-create over the same report (idempotent import) — provenance must be identical.
        r = run("plan.py", "create", "--report", str(tmp_path / "rl-protect.report.json"),
                "--manifest-id", TEST_MANIFEST_ID, "--manifest", str(tmp_path / "requirements.txt"))
        assert r.returncode == 0, r.stderr
        assert _prov_levels(plan) == before

    def test_actionability_verb(self, tmp_path, run, run_json):
        pkgs = [_prov_pkg("pkg:pypi/requests@2.33.1", deps=["pkg:pypi/certifi@2024.1.1"]),
                _prov_pkg("pkg:pypi/certifi@2024.1.1")]
        plan = _make_prov_plan(tmp_path, run, pkgs)
        # direct -> eligible
        r = run("plan.py", "actionability", "--plan", str(plan), "--purl", "pkg:pypi/requests@2.33.1")
        d = json.loads(r.stdout)
        assert d["found"] is True and d["level"] == "direct" and d["eligible"] is True
        # transitive -> NOT eligible
        r = run("plan.py", "actionability", "--plan", str(plan), "--purl", "pkg:pypi/certifi@2024.1.1")
        d = json.loads(r.stdout)
        assert d["found"] is True and d["level"] == "transitive" and d["eligible"] is False
        # stale/absent -> found:false, ineligible
        r = run("plan.py", "actionability", "--plan", str(plan), "--purl", "pkg:pypi/ghost@9.9")
        d = json.loads(r.stdout)
        assert d["found"] is False and d["eligible"] is False


class TestProvenanceMigration:
    """Regression: create must migrate a PRE-UPGRADE plan DB (no provenance column) instead of
    crashing with `no such column: provenance` when it stamps provenance."""

    def test_create_migrates_old_schema_db(self, tmp_path, run):
        import sqlite3
        # Old-schema plan DB: a packages table WITHOUT the provenance column, at the canonical path.
        db = tmp_path / ".rl-protect" / "plan" / "remediation-plan.db"
        db.parent.mkdir(parents=True, exist_ok=True)
        c = sqlite3.connect(str(db))
        c.executescript("""
            CREATE TABLE plan_meta (key TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE manifests (id TEXT PRIMARY KEY, file TEXT, report TEXT, assessed_at TEXT);
            CREATE TABLE packages (manifest_id TEXT, purl TEXT, recommendation TEXT,
                effective_status TEXT, license TEXT, published TEXT, removed INTEGER, quarantined INTEGER,
                report_url TEXT, dependencies TEXT, governance TEXT, classifications TEXT, overrides TEXT,
                safe_assessment TEXT, policy_violations TEXT, indicators TEXT,
                PRIMARY KEY (manifest_id, purl));
            CREATE TABLE findings (manifest_id TEXT, purl TEXT, id TEXT, type TEXT, priority INTEGER,
                label TEXT, assessment TEXT, triage TEXT, remediation TEXT, investigation TEXT,
                PRIMARY KEY (manifest_id, purl, id));
        """)
        c.execute("INSERT INTO plan_meta VALUES ('project', ?)", (str(tmp_path),))
        c.commit(); c.close()

        pkgs = [_prov_pkg("pkg:pypi/requests@2.33.1", deps=["pkg:pypi/certifi@2024.1.1"]),
                _prov_pkg("pkg:pypi/certifi@2024.1.1")]
        plan = _make_prov_plan(tmp_path, run, pkgs)   # runs `create` against the pre-seeded old DB
        assert plan == db
        # No crash, and provenance is now stamped through the migrated column.
        levels = _prov_levels(plan)
        assert levels["pkg:pypi/requests@2.33.1"] == "direct"
        assert levels["pkg:pypi/certifi@2024.1.1"] == "transitive"


class TestActionabilityDeterminism:
    """A purl present under two manifests (direct in one, transitive in the other) must return a
    stable, actionable-leaning result when --manifest is omitted."""

    def test_multi_manifest_prefers_eligible_and_is_stable(self, tmp_path, run):
        # Manifest A: shared@1 is a graph ROOT (nothing lists it) -> direct. Manifest B: shared@1 has an
        # inbound edge -> transitive. Same plan DB (two create calls, two manifest-ids).
        pa = [_prov_pkg("pkg:pypi/shared@1.0", deps=["pkg:pypi/leaf@1.0"]), _prov_pkg("pkg:pypi/leaf@1.0")]
        # first create writes manifest A + its packages
        (tmp_path / "rl-protect.report.json").write_text(json.dumps(_prov_report(pa)), encoding="utf-8")
        (tmp_path / "requirements.txt").write_text("shared\n", encoding="utf-8")
        r = run("plan.py", "create", "--report", str(tmp_path / "rl-protect.report.json"),
                "--manifest-id", TEST_MANIFEST_ID, "--manifest", str(tmp_path / "requirements.txt"))
        assert r.returncode == 0, r.stderr
        db = tmp_path / ".rl-protect" / "plan" / "remediation-plan.db"
        # second create: manifest B where shared@1 IS a dependency (transitive)
        pb = [_prov_pkg("pkg:pypi/hostB@1.0", deps=["pkg:pypi/shared@1.0"]), _prov_pkg("pkg:pypi/shared@1.0")]
        (tmp_path / "b.report.json").write_text(json.dumps(_prov_report(pb)), encoding="utf-8")
        r = run("plan.py", "create", "--report", str(tmp_path / "b.report.json"),
                "--manifest-id", TEST_MANIFEST_ID_2, "--manifest", str(tmp_path / "requirements.txt"))
        assert r.returncode == 0, r.stderr

        outs = set()
        for _ in range(4):
            rr = run("plan.py", "actionability", "--plan", str(db), "--purl", "pkg:pypi/shared@1.0")
            d = json.loads(rr.stdout)
            outs.add((d["level"], d["eligible"]))
        assert len(outs) == 1                       # deterministic across runs
        (level, eligible), = outs
        assert level == "direct" and eligible is True   # leans toward the actionable (direct) manifest

    def test_manifest_scoped_lookup(self, tmp_path, run):
        pb = [_prov_pkg("pkg:pypi/hostB@1.0", deps=["pkg:pypi/shared@1.0"]), _prov_pkg("pkg:pypi/shared@1.0")]
        (tmp_path / "rl-protect.report.json").write_text(json.dumps(_prov_report(pb)), encoding="utf-8")
        (tmp_path / "requirements.txt").write_text("x\n", encoding="utf-8")
        r = run("plan.py", "create", "--report", str(tmp_path / "rl-protect.report.json"),
                "--manifest-id", TEST_MANIFEST_ID, "--manifest", str(tmp_path / "requirements.txt"))
        assert r.returncode == 0, r.stderr
        db = tmp_path / ".rl-protect" / "plan" / "remediation-plan.db"
        rr = run("plan.py", "actionability", "--plan", str(db), "--purl", "pkg:pypi/shared@1.0",
                 "--manifest", TEST_MANIFEST_ID)
        d = json.loads(rr.stdout)
        assert d["level"] == "transitive" and d["eligible"] is False


class TestParseInfectedFiles:
    """--infected-file must parse the canonical `path|sha256:hash` form (or a bare path) and REJECT
    malformed input -- a serialized dict/JSON object or a broken sha256 -- so the plan never stores a
    raw string the report would render verbatim (Python-dict-repr regression)."""

    def test_canonical_path_sha256(self):
        h = "e" * 64
        assert _plan_mod._parse_infected_files([f"node_modules/ua-parser-js/preinstall.js|sha256:{h}"]) == [
            {"path": "node_modules/ua-parser-js/preinstall.js", "sha256": h}]

    def test_bare_path_allowed(self):
        assert _plan_mod._parse_infected_files(["node_modules/x/y.js"]) == ["node_modules/x/y.js"]

    def test_python_dict_repr_rejected(self):
        s = "{'path': 'node_modules/ua-parser-js/preinstall.js', 'sha256': '" + "e" * 64 + "'}"
        with pytest.raises(ValueError, match="serialized object"):
            _plan_mod._parse_infected_files([s])

    def test_json_object_rejected(self):
        with pytest.raises(ValueError, match="serialized object"):
            _plan_mod._parse_infected_files([json.dumps({"path": "a/b.js", "sha256": "f" * 64})])

    def test_malformed_sha256_rejected(self):
        with pytest.raises(ValueError, match="malformed sha256"):
            _plan_mod._parse_infected_files(["a/b.js|sha256:not-a-real-hash"])

    def test_empty_list(self):
        assert _plan_mod._parse_infected_files([]) == []
        assert _plan_mod._parse_infected_files(None) == []


# ---------------------------------------------------------------------------
# scan target (artifact selection)
# ---------------------------------------------------------------------------

_TARGET = {"python": "3.12", "os": "linux", "arch": "x86_64", "libc": "glibc"}


def _target_plan(tmp_path, run, packages, *, target=None, extra=()):
    """Build a plan from a package list, optionally under an artifact-selection target."""
    (tmp_path / "rl-protect.report.json").write_text(json.dumps(_prov_report(packages)), encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("requests\n", encoding="utf-8")
    argv = ["plan.py", "create", "--report", str(tmp_path / "rl-protect.report.json"),
            "--manifest-id", TEST_MANIFEST_ID, "--manifest", str(tmp_path / "requirements.txt")]
    if target is not None:
        argv += ["--target-json", json.dumps(target)]
    argv += [str(a) for a in extra]
    r = run(*argv)
    return r, tmp_path / ".rl-protect" / "plan" / "remediation-plan.db"


class TestParseTarget:
    """A partial target does not under-select -- it silently selects the HOST platform (measured),
    so validation is a hard gate rather than a warning."""

    def test_full_target_normalizes(self):
        t = _plan_mod.parse_target({"python": "3.12", "os": "linux", "arch": "x86_64"})
        assert t == {"python": "3.12", "os": "linux", "arch": "x86_64"}

    def test_empty_is_none(self):
        assert _plan_mod.parse_target(None) is None
        assert _plan_mod.parse_target("") is None
        assert _plan_mod.parse_target({}) is None

    @pytest.mark.parametrize("missing", ["python", "os", "arch"])
    def test_each_required_field_enforced(self, missing):
        raw = dict(_TARGET)
        del raw[missing]
        with pytest.raises(ValueError, match=missing):
            _plan_mod.parse_target(raw)

    def test_platform_field_rejected_with_hint(self):
        # --target-platform is deliberately unused; the target is assembled from os/arch/libc.
        with pytest.raises(ValueError, match="os/arch/libc"):
            _plan_mod.parse_target({**_TARGET, "platform": "linux-x86_64"})

    def test_unknown_field_rejected(self):
        with pytest.raises(ValueError, match="unknown field"):
            _plan_mod.parse_target({**_TARGET, "nonsense": 1})

    def test_enum_validation(self):
        with pytest.raises(ValueError, match="arch"):
            _plan_mod.parse_target({**_TARGET, "arch": "sparc"})
        with pytest.raises(ValueError, match="os"):
            _plan_mod.parse_target({**_TARGET, "os": "plan9"})

    def test_version_floor_accepted_on_os_and_libc(self):
        # A ":version" floor is expert-only but valid: the base token is what gets validated.
        t = _plan_mod.parse_target({**_TARGET, "os": "macos:12.0", "arch": "arm64", "libc": "musl:1.2"})
        assert t["os"] == "macos:12.0" and t["libc"] == "musl:1.2"

    def test_abi_string_becomes_list(self):
        assert _plan_mod.parse_target({**_TARGET, "abi": "abi3"})["abi"] == ["abi3"]

    def test_source_validated_and_overridable(self):
        assert _plan_mod.parse_target(_TARGET, source="user")["source"] == "user"
        with pytest.raises(ValueError, match="source"):
            _plan_mod.parse_target({**_TARGET, "source": "guessed"})

    def test_json_text_accepted(self):
        assert _plan_mod.parse_target(json.dumps(_TARGET))["python"] == "3.12"


class TestTargetFlags:
    def test_no_target_is_no_flags(self):
        assert _plan_mod.target_flags(None) == []
        assert _plan_mod.target_flags({}) == []

    def test_required_triple_always_emitted(self):
        assert _plan_mod.target_flags(_plan_mod.parse_target(_TARGET)) == [
            "--target-python=3.12", "--target-os=linux", "--target-arch=x86_64",
            "--target-libc=glibc"]

    def test_never_emits_target_platform(self):
        flags = _plan_mod.target_flags(_plan_mod.parse_target({**_TARGET, "abi": ["abi3"],
                                                               "implementation": "cp"}))
        assert not any(f.startswith("--target-platform") for f in flags)

    def test_abi_repeatable(self):
        flags = _plan_mod.target_flags(_plan_mod.parse_target({**_TARGET, "abi": ["abi3", "cp312"]}))
        assert flags.count("--target-abi=abi3") == 1 and "--target-abi=cp312" in flags


class TestTargetRecipe:
    def test_recipe_omits_target_when_unset(self, tmp_path, run):
        r, plan = _target_plan(tmp_path, run, [_prov_pkg("pkg:pypi/requests@2.33.1")])
        assert r.returncode == 0, r.stderr
        assert "target" not in _plan(plan)["recipe"]

    def test_recipe_records_target(self, tmp_path, run):
        r, plan = _target_plan(tmp_path, run, [_prov_pkg("pkg:pypi/requests@2.33.1")], target=_TARGET)
        assert r.returncode == 0, r.stderr
        assert _plan(plan)["recipe"]["target"] == _TARGET

    def test_invalid_target_fails_create(self, tmp_path, run):
        r, plan = _target_plan(tmp_path, run, [_prov_pkg("pkg:pypi/requests@2.33.1")],
                               target={"python": "3.12"})
        assert r.returncode == 2 and "os" in r.stderr
        assert not plan.exists()

    def test_reset_carries_target_when_not_resupplied(self, tmp_path, run):
        # The target has no other home (the scan profile is not an option), so a bare --reset
        # rebuild -- e.g. the threat-model re-triage path -- must not silently drop it.
        r, plan = _target_plan(tmp_path, run, [_prov_pkg("pkg:pypi/requests@2.33.1")], target=_TARGET)
        assert r.returncode == 0, r.stderr
        r2, plan2 = _target_plan(tmp_path, run, [_prov_pkg("pkg:pypi/requests@2.33.1")], extra=["--reset"])
        assert r2.returncode == 0, r2.stderr
        assert _plan(plan2)["recipe"]["target"] == _TARGET

    def test_reset_caller_target_wins_over_carried(self, tmp_path, run):
        r, _ = _target_plan(tmp_path, run, [_prov_pkg("pkg:pypi/requests@2.33.1")], target=_TARGET)
        assert r.returncode == 0, r.stderr
        newer = {**_TARGET, "arch": "arm64", "libc": "musl"}
        r2, plan2 = _target_plan(tmp_path, run, [_prov_pkg("pkg:pypi/requests@2.33.1")],
                                 target=newer, extra=["--reset"])
        assert r2.returncode == 0, r2.stderr
        assert _plan(plan2)["recipe"]["target"] == newer


class TestSetTargetAndFlags:
    def test_set_target_marks_source_user_and_flags_round_trip(self, tmp_path, run):
        _, plan = _target_plan(tmp_path, run, [_prov_pkg("pkg:pypi/requests@2.33.1")])
        r = run("plan.py", "set-target", "--plan", str(plan), "--target-json", json.dumps(_TARGET))
        assert r.returncode == 0, r.stderr
        assert json.loads(r.stdout)["target"]["source"] == "user"
        assert _plan(plan)["recipe"]["target"]["source"] == "user"

        flags = run("plan.py", "target-flags", "--plan", str(plan))
        assert flags.returncode == 0
        assert flags.stdout.strip() == ("--target-python=3.12 --target-os=linux "
                                        "--target-arch=x86_64 --target-libc=glibc")

    def test_set_target_preserves_rest_of_recipe(self, tmp_path, run):
        _, plan = _target_plan(tmp_path, run, [_prov_pkg("pkg:pypi/requests@2.33.1")],
                               extra=["--check-deps", "release,transitive"])
        run("plan.py", "set-target", "--plan", str(plan), "--target-json", json.dumps(_TARGET))
        assert _plan(plan)["recipe"]["check_deps"] == "release,transitive"

    def test_set_target_rejects_partial(self, tmp_path, run):
        _, plan = _target_plan(tmp_path, run, [_prov_pkg("pkg:pypi/requests@2.33.1")])
        r = run("plan.py", "set-target", "--plan", str(plan),
                "--target-json", json.dumps({"python": "3.12", "os": "linux"}))
        assert r.returncode == 2 and "arch" in r.stderr

    def test_target_flags_empty_without_target(self, tmp_path, run):
        _, plan = _target_plan(tmp_path, run, [_prov_pkg("pkg:pypi/requests@2.33.1")])
        r = run("plan.py", "target-flags", "--plan", str(plan))
        assert r.returncode == 0 and r.stdout.strip() == ""


class TestTargetMiss:
    """Measured: an unsatisfiable target does NOT fail the scan -- it drops selection and returns a
    bare purl. So under a configured target, a bare PyPI purl IS the miss signal."""

    def test_qualified_purl_is_not_a_miss(self, tmp_path, run):
        pkg = _prov_pkg("pkg:pypi/numpy@2.0.0?artifact=numpy-2.0.0-cp312-cp312-manylinux_2_17_x86_64.whl")
        _, plan = _target_plan(tmp_path, run, [pkg], target=_TARGET)
        assert _plan(plan)["packages"][0]["target_miss"] is False

    def test_bare_purl_under_target_is_a_miss(self, tmp_path, run):
        _, plan = _target_plan(tmp_path, run, [_prov_pkg("pkg:pypi/pywin32@306")], target=_TARGET)
        assert _plan(plan)["packages"][0]["target_miss"] is True

    def test_not_stamped_without_a_target(self, tmp_path, run):
        _, plan = _target_plan(tmp_path, run, [_prov_pkg("pkg:pypi/pywin32@306")])
        assert _plan(plan)["packages"][0]["target_miss"] is None

    def test_non_pypi_never_stamped(self, tmp_path, run):
        # Artifact selection is PyPI-only, so npm/gem are "not applicable", not "missed".
        _, plan = _target_plan(tmp_path, run, [_prov_pkg("pkg:npm/react@19.1.5")], target=_TARGET)
        assert _plan(plan)["packages"][0]["target_miss"] is None
