"""Tests for `plan.py component-check` — report-structural remediation aid (no OSV, no stamping).

component-check is READ-ONLY: for a rolled-up CVE the host upgrade can't clear, it names the vulnerable
transitive dependency to PIN (`affected`), or returns `unknown`. It does NOT decide whether a rolled-up
vuln is "already fixed in the build" -- that is rl-protect's call (the `TRIAGED` exploit flag: the
finding's embedded dependency was updated; already honoured by the report as closed) or the triager's
reachability. Reconstructing an "is the dep clean" verdict would resolve findings the scanner keeps.
"""

import json
import sqlite3
import subprocess
import sys
from pathlib import Path

_PLAN_PY = Path(__file__).resolve().parent.parent / "scripts" / "plan.py"
_MANIFEST = "11111111-1111-1111-1111-111111111111"

_CVE = "CVE-TEST-0001"


def _pkg(purl, *, cve=None, exploit=("UNPROVEN", "FIXABLE"), deps=None):
    """A minimal report package. `cve` attaches a vulnerability to this node; `deps` is the resolved
    dependency list (base purls)."""
    dependencies = list(deps or [])
    if cve:
        return {"purl": purl, "dependencies": dependencies, "analysis": {
            "recommendation": "REJECT",
            "assessment": {
                "vulnerabilities": {"status": "fail", "count": 1, "label": "1 vuln", "override": None},
            },
            "vulnerabilities": {cve: {"summary": "attributed here",
                                      "cvss": {"version": 3, "baseScore": 7.5},
                                      "exploit": list(exploit)}},
            "policy": {"violations": {}},
        }}
    return {"purl": purl, "dependencies": dependencies, "analysis": {
        "recommendation": "APPROVE",
        "assessment": {"vulnerabilities": {"status": "pass", "count": 0,
                                           "label": "No known vulnerabilities detected", "override": None}},
        "vulnerabilities": {}, "policy": {"violations": {}},
    }}


def _make_plan(tmp_path: Path, packages: list) -> Path:
    report = {"analysis": {"schema": 1, "timestamp": "2026-05-08T12:00:00+00:00",
                           "report": {"packages": packages}}}
    (tmp_path / "rl-protect.report.json").write_text(json.dumps(report), encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("requests\n", encoding="utf-8")
    cmd = [sys.executable, str(_PLAN_PY), "create", "--report",
           str(tmp_path / "rl-protect.report.json"), "--manifest-id", _MANIFEST]
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 0, r.stderr
    return tmp_path / ".rl-protect" / "plan" / "remediation-plan.db"


def _reachability(plan: Path, name: str, cve: str) -> dict:
    """The stored assessment.reachability of the first finding for `cve` on a package matching `name`."""
    con = sqlite3.connect(str(plan))
    con.row_factory = sqlite3.Row
    row = con.execute(
        "SELECT assessment FROM findings WHERE id=? AND instr(purl,?)>0", (cve, name)).fetchone()
    con.close()
    assert row, f"no finding {cve} on {name}"
    return (json.loads(row["assessment"]).get("reachability") or {})


def _check(plan: Path, cve=_CVE) -> dict:
    r = subprocess.run([sys.executable, str(_PLAN_PY), "component-check", "--plan", str(plan),
                        "--cve", cve], capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


# A rollup host (requests) whose declared range admits a vulnerable certifi, and the resolved certifi.
def _rollup(cert_purl, *, cert_cve=None):
    cert_base = cert_purl.split("?")[0]
    return [
        _pkg("pkg:pypi/requests@2.34.2?artifact=requests-2.34.2-py3-none-any.whl",
             cve=_CVE, deps=[cert_base]),
        _pkg(cert_purl, cve=cert_cve),
    ]


class TestComponentCheck:
    """Read-only remediation aid: name the vulnerable transitive dependency to pin, or unknown."""

    def test_affected_when_leaf_dep_carries_the_cve(self, tmp_path):
        # certifi (a LEAF dependency of requests) itself carries the CVE -> it is the pin target.
        plan = _make_plan(tmp_path, _rollup("pkg:pypi/certifi@2022.6.15", cert_cve=_CVE))
        res = _check(plan)
        assert res["recommendation"] == "affected"
        assert len(res["fix_targets"]) == 1
        assert "certifi" in res["fix_targets"][0]["purl"]

    def test_unknown_when_shared_dep_is_clean(self, tmp_path):
        # certifi resolved clean; the CVE is a range-flag on requests -> NOT a pin target. We do not
        # manufacture "component_fixed" -- trust the scanner (and its TRIAGED clearance where present).
        plan = _make_plan(tmp_path, _rollup("pkg:pypi/certifi@2024.7.4"))
        res = _check(plan)
        assert res["recommendation"] == "unknown"

    def test_unknown_for_a_packages_own_cve(self, tmp_path):
        # axios's OWN CVE: single non-leaf carrier with clean deps. Must NOT look resolvable -> unknown
        # (the old heuristic wrongly flagged axios's clean deps as a component_fixed candidate).
        plan = _make_plan(tmp_path, [
            _pkg("pkg:npm/axios@1.9.0", cve=_CVE, deps=["pkg:npm/follow-redirects@1.15.6"]),
            _pkg("pkg:npm/follow-redirects@1.15.6")])
        res = _check(plan)
        assert res["recommendation"] == "unknown"

    def test_unknown_when_host_has_no_scanned_dependency(self, tmp_path):
        plan = _make_plan(tmp_path, [_pkg("pkg:pypi/requests@2.34.2", cve=_CVE, deps=[])])
        assert _check(plan)["recommendation"] == "unknown"

    def test_is_read_only(self, tmp_path):
        # component-check must never mutate a finding -- resolution is the triager's / scanner's job.
        plan = _make_plan(tmp_path, _rollup("pkg:pypi/certifi@2024.7.4"))
        before = _reachability(plan, "requests", _CVE)
        _check(plan)                                   # affected case too
        _check(_make_plan(tmp_path, _rollup("pkg:pypi/certifi@2022.6.15", cert_cve=_CVE)))
        assert _reachability(plan, "requests", _CVE) == before


class TestVulnerableCodeNotPresentSticky:
    """A triager can still set not_affected/vulnerable_code_not_present for the SAME-package case
    (installed version outside the advisory's affected range) via `assess`. Once set, a later assess
    must NOT downgrade it to the weaker component_not_present -- but a genuine exploitable overrides.
    (This is the render/guard path that survives after the automated component_fixed sweep was removed.)"""

    def _plan(self, tmp_path) -> Path:
        plan = _make_plan(tmp_path, [_pkg("pkg:pypi/requests@2.34.2", cve=_CVE, deps=[])])
        r = subprocess.run([sys.executable, str(_PLAN_PY), "assess", "--plan", str(plan),
                            "--manifest", _MANIFEST, "--purl", "pkg:pypi/requests@2.34.2", "--cve", _CVE,
                            "--state", "not_affected", "--justification", "vulnerable_code_not_present"],
                           capture_output=True, text=True, encoding="utf-8")
        assert r.returncode == 0, r.stderr
        return plan

    def _assess(self, plan, *args):
        return subprocess.run(
            [sys.executable, str(_PLAN_PY), "assess", "--plan", str(plan), "--manifest", _MANIFEST,
             "--purl", "pkg:pypi/requests@2.34.2", "--cve", _CVE, *args],
            capture_output=True, text=True, encoding="utf-8")

    def test_set(self, tmp_path):
        plan = self._plan(tmp_path)
        assert _reachability(plan, "requests", _CVE)["justification"] == "vulnerable_code_not_present"

    def test_assess_cannot_downgrade(self, tmp_path):
        plan = self._plan(tmp_path)
        r = self._assess(plan, "--state", "not_affected", "--justification", "component_not_present")
        assert r.returncode == 0, r.stderr
        assert _reachability(plan, "requests", _CVE)["justification"] == "vulnerable_code_not_present"

    def test_exploitable_overrides(self, tmp_path):
        plan = self._plan(tmp_path)
        r = self._assess(plan, "--state", "exploitable")
        assert r.returncode == 0, r.stderr
        assert _reachability(plan, "requests", _CVE)["state"] == "exploitable"


def _repo_pkg(purl, *, available, cves=()):
    """A report package whose repository SAFE card is available or 'unavailable, check later'."""
    repo = ({"status": "pass", "label": "No repository issues detected", "override": None}
            if available else
            {"status": "neutral", "label": "Package unavailable, check later.", "override": None})
    vulns = {c: {"summary": "vuln " + c, "cvss": {"version": 3, "baseScore": 7.5},
                 "exploit": ["EXISTS"]} for c in cves}
    return {"purl": purl, "analysis": {
        "recommendation": "REJECT" if (not available or cves) else "APPROVE",
        "assessment": {"repository": repo},
        "vulnerabilities": vulns, "policy": {"violations": {}}}}


def _report_file(tmp_path, packages, name="fresh.report.json") -> Path:
    p = tmp_path / name
    p.write_text(json.dumps({"analysis": {"schema": 1, "timestamp": "2026-07-04T00:00:00+00:00",
                                          "report": {"packages": packages}}}), encoding="utf-8")
    return p


def _pkg_row(plan: Path, name: str) -> dict:
    con = sqlite3.connect(str(plan)); con.row_factory = sqlite3.Row
    row = con.execute("SELECT recommendation, safe_assessment FROM packages WHERE instr(purl,?)>0",
                      (name,)).fetchone()
    con.close()
    return {"recommendation": row["recommendation"], "safe": json.loads(row["safe_assessment"])}


def _finding_ids(plan: Path, name: str) -> set:
    con = sqlite3.connect(str(plan)); con.row_factory = sqlite3.Row
    ids = {r["id"] for r in con.execute("SELECT id FROM findings WHERE instr(purl,?)>0", (name,))}
    con.close()
    return ids


class TestRefreshPackage:
    """`refresh-package` — the "Fetch again" action: re-scan ONE package (a just-published
    version that scanned 'unavailable, check later') and merge the fresh scan back into the plan,
    preserving decisions we already recorded."""

    PURL = "pkg:pypi/setuptools@83.0.0"

    def _refresh(self, plan, report):
        return subprocess.run(
            [sys.executable, str(_PLAN_PY), "refresh-package", "--plan", str(plan),
             "--manifest", _MANIFEST, "--purl", self.PURL, "--report", str(report)],
            capture_output=True, text=True, encoding="utf-8")

    def test_merges_now_available_scan_and_preserves_prior_triage(self, tmp_path):
        # start: unavailable + one CVE we then triage (verdict) + assess (reachability)
        plan = _make_plan(tmp_path, [_repo_pkg(self.PURL, available=False, cves=["CVE-XY-1"])])
        assert "unavailable" in _pkg_row(plan, "setuptools")["safe"]["repository"]["label"].lower()
        t = subprocess.run(
            [sys.executable, str(_PLAN_PY), "triage", "--plan", str(plan), "--manifest", _MANIFEST,
             "--purl", self.PURL, "--cve", "CVE-XY-1", "--verdict", "CONFIRMED",
             "--severity-adjustment", "DOWNGRADED", "--notes", "not reachable"],
            capture_output=True, text=True, encoding="utf-8")
        assert t.returncode == 0, t.stderr
        a = subprocess.run(
            [sys.executable, str(_PLAN_PY), "assess", "--plan", str(plan), "--manifest", _MANIFEST,
             "--purl", self.PURL, "--cve", "CVE-XY-1", "--state", "not_affected",
             "--justification", "component_not_present"], capture_output=True, text=True, encoding="utf-8")
        assert a.returncode == 0, a.stderr
        # re-fetch: now available, same CVE + a brand-new one
        fresh = _report_file(tmp_path, [_repo_pkg(self.PURL, available=True, cves=["CVE-XY-1", "CVE-XY-2"])])
        r = self._refresh(plan, fresh)
        assert r.returncode == 0, r.stderr
        out = json.loads(r.stdout)
        assert out["ok"] is True and out["available"] is True
        assert out["decisions_carried"] >= 1
        # repository card is now available; our decision on the shared CVE survived; the new CVE landed
        assert "unavailable" not in _pkg_row(plan, "setuptools")["safe"]["repository"]["label"].lower()
        assert _reachability(plan, "setuptools", "CVE-XY-1")["justification"] == "component_not_present"
        con = sqlite3.connect(str(plan)); con.row_factory = sqlite3.Row
        tri = con.execute("SELECT triage FROM findings WHERE id='CVE-XY-1' AND instr(purl,'setuptools')>0").fetchone()
        con.close()
        assert json.loads(tri["triage"])["verdict"] == "CONFIRMED"        # verdict carried across the re-fetch
        assert _finding_ids(plan, "setuptools") == {"CVE-XY-1", "CVE-XY-2"}

    def test_still_unavailable_reports_without_failing(self, tmp_path):
        plan = _make_plan(tmp_path, [_repo_pkg(self.PURL, available=False)])
        fresh = _report_file(tmp_path, [_repo_pkg(self.PURL, available=False)])
        r = self._refresh(plan, fresh)
        assert r.returncode == 0, r.stderr
        out = json.loads(r.stdout)
        assert out["ok"] is True and out["available"] is False

    def test_package_absent_from_rescan_errors(self, tmp_path):
        plan = _make_plan(tmp_path, [_repo_pkg(self.PURL, available=False)])
        fresh = _report_file(tmp_path, [_repo_pkg("pkg:pypi/other@1.0", available=True)])
        r = self._refresh(plan, fresh)
        assert r.returncode == 1
        assert json.loads(r.stdout)["ok"] is False
