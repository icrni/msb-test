#!/usr/bin/env python3
"""
plan.py — manages rl-protect remediation plan

Reads rl-protect.report.json and creates a structured remediation plan that each
appsec agent (assessor, triager, remediator) enriches in turn.

The plan is stored as a SQLite database (rl-protect.remediation-plan.db).
Multiple agents can write to it concurrently — SQLite serializes writers natively
via WAL mode, so no external locking is required.

Subcommands:
  create          --report <path> --manifest-id <uuid> [--manifest <name>] [--profile <path>]
                  [--check-deps <scope>] [--transitive-depth <N>] [--target-json <json>]
                  (scan recipe, for an identical re-scan)
  set-target      --plan <path> --target-json <json>        (durable artifact-selection override)
  target-flags    --plan <path> [--json]                    (recipe target -> rl-protect scan flags)
  tasks           --plan <path> [--limit <n>] [--offset <n>]
  assess          --plan <path> --manifest <uuid> --purl <purl> --cve <id> --state <state>
                  [--justification <j>] [--detail <s>] [--call-site <f:l> ...] [--notes <s>]
  assess-batch    --plan <path> (--data '<json-array>' | --data-file <path>)
                  (each entry: {manifest_id, purl, cve, assessment:{state, justification, detail, call_sites, notes?}})
  triage-lookup   --plan <path> --manifest <uuid> --purl <purl> --cve <id>
                  (fetches NVD/OSV/GitHub/EPSS, extracts structured fields, writes sources)
  triage          --plan <path> --manifest <uuid> --purl <purl> --cve <id>
                  --verdict <v> --severity-adjustment <a>
                  [--cvss-score <f> --cvss-version <i> --cvss-vector <s>]
                  [--epss-score <f> --epss-percentile <f>]
                  [--exploit <flag> ...] [--affected-range <s>]
                  [--fix-version <s>] [--fix-version-revised <s>] [--notes <s>]
  triage-batch    --plan <path> (--data '<json-array>' | --data-file <path>)
                  (each entry must include manifest_id)
  remediate       --plan <path> --manifest <uuid> --purl <purl> --cve <id>
                  --status <s> --action <a>
                  [--old-version <s>] [--new-version <s>] [--blocker <s>]
                  [--compensating-control <s> ...] [--rescan-recommendation <r>]
                  [--diff <json>] [--diff-file <path>] [--notes <s>] [--remediated-at <iso>]
  remediate-batch --plan <path> (--data '<json-array>' | --data-file <path>)
                  (each entry must include manifest_id)
  revert          --plan <path> --manifest <uuid> --purl <purl> --cve <id>
                  (clear a finding's accepted_risk overlay - render-only, no re-scan)
  accept-governance --plan <path> --manifest <uuid> --purl <purl>
                  --statement <s> --author <s> --reason <s> [--timestamp <iso>] | --clear
  implement       --plan <path> [--file <path:change> ...]
                  [--suite <s>] [--passed <n>] [--failed <n>] [--test-notes <s>]
  investigate     --plan <path> --manifest <uuid> --purl <purl> --cve <id>
                  [--infected-file <path> ...] [--call-site <f:l> ...] [--indicator <i> ...] [--exposure <s>] [--notes <s>]
  findings        --plan <path> [--untriaged] [--unresolved] [--uninvestigated] [--purl <purl>]
                  [--manifest <uuid>]
  finding         --plan <path> --manifest <uuid> --purl <purl> --cve <id>
  export          --plan <path> [--output <path>]
                  (export plan as JSON to stdout, or to --output file)
  indicators      --plan <path> --purl <purl>
                  (print behavioral indicators JSON for a package; substring match)
  drop-manifest   --plan <path> --manifest <uuid>
                  (remove all findings, packages, and metadata for one manifest)
  acceptance      --plan <path>
                  (print risk-acceptance rules stored in the plan as JSON)
  locate          (print absolute paths of all companion scripts as JSON)
                  keys: plan, lookup_policy, find_malicious_files, summarize, interpret, deptree, diff_behavior

Exit codes:
  0  Success
  1  Validation error or missing finding
  2  File not found or invalid JSON
"""

import argparse
import copy
import json
import os
import re
import random
import sqlite3
import sys
import time
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import layout  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

TRIAGE_VERDICTS = {"CONFIRMED", "UPGRADED", "DOWNGRADED", "FIX_REVISED", "FALSE_POSITIVE", "NOT_CVE", "CONFIRMED_MALWARE"}
SEVERITY_ADJUSTMENTS = {"UPGRADED", "DOWNGRADED", "UNCHANGED"}
REMEDIATE_STATUSES = {"resolved", "blocked", "accepted_risk", "skipped"}
REMEDIATE_ACTIONS = {"upgrade", "override", "remove", "code_change", "none"}

TRIAGE_ALLOWED = {
    "triaged_at", "verdict", "severity_adjustment", "cvss", "epss", "exploit",
    "affected_range", "fix_version", "fix_version_revised", "sources", "notes",
}
SOURCE_ALLOWED   = {"name", "url", "advisory_id", "cvss", "epss", "severity", "affected_range", "fix_version", "error", "references", "git_fix_commits"}
CVSS_ALLOWED     = {"version", "score", "vector"}
SOURCE_NAMES     = {"nvd", "osv", "github"}
SEVERITY_ALLOWED = {"critical", "high", "medium", "low", None}
MALWARE_INDICATORS = {
    "network_communication", "credential_access", "data_exfiltration",
    "file_system_access", "process_execution", "persistence",
    "obfuscation", "code_injection", "malware_download", "supply_chain_staging",
}


def _validate_sources(sources) -> str | None:
    """Return an error message if sources is malformed, else None."""
    if not isinstance(sources, list):
        return (
            "triage.sources must be a JSON array of objects — "
            "never collapse source data into a dict of strings"
        )
    for i, src in enumerate(sources):
        if not isinstance(src, dict):
            return f"triage.sources[{i}] must be an object"
        if "name" not in src:
            return f"triage.sources[{i}] missing required field 'name'"
        if src["name"] not in SOURCE_NAMES:
            return (
                f"triage.sources[{i}].name must be one of {sorted(SOURCE_NAMES)} — "
                f"got {src['name']!r}. Use lowercase exact values."
            )
        bad = set(src) - SOURCE_ALLOWED
        if bad:
            return f"triage.sources[{i}] has unknown fields {sorted(bad)} — allowed: {sorted(SOURCE_ALLOWED)}"
        if src.get("severity") not in SEVERITY_ALLOWED:
            return (
                f"triage.sources[{i}].severity must be one of {sorted(str(s) for s in SEVERITY_ALLOWED)} or null — "
                f"got {src['severity']!r}. Do not store error messages in this field."
            )
        fv = src.get("fix_version")
        if fv is not None and " " in str(fv):
            return (
                f"triage.sources[{i}].fix_version must be a bare version string (e.g. '2.13.6') — "
                f"got {fv!r}. Do not include package names, parentheticals, or 'or' expressions."
            )
        if src.get("cvss") is not None:
            cvss = src["cvss"]
            if not isinstance(cvss, dict):
                return f"triage.sources[{i}].cvss must be an object or null"
            bad_cvss = set(cvss) - CVSS_ALLOWED
            if bad_cvss:
                return (
                    f"triage.sources[{i}].cvss has unknown fields {sorted(bad_cvss)} — "
                    f"allowed: {sorted(CVSS_ALLOWED)}. "
                    f"Source attribution belongs in sources[{i}].name, not inside cvss"
                )
    return None


REACHABILITY_STATES = {
    "exploitable", "not_affected", "in_triage", "false_positive", "resolved",
}
REACHABILITY_JUSTIFICATIONS = {
    "component_not_present",
    "vulnerable_code_not_in_execute_path",
    "inline_mitigations_already_exist",
    "no_tainted_dataflow_to_sink",   # sink is called, but no attacker-controlled data reaches it
    # tainted data reaches the sink, but its source is operator/trusted per the project's threat
    # model — the adversary cannot control it (VEX justification). Set by the triager only when the
    # threat model explicitly designates that source class trusted.
    "vulnerable_code_cannot_be_controlled_by_adversary",
    # the affected component resolves in the dependency graph ONLY at versions >= the fix, so the
    # vulnerable code isn't in the build (VEX vulnerable_code_not_present). Set by the triager from a
    # `component-check` component_fixed result — e.g. a certifi CVE rolled up onto requests where the
    # resolved certifi is already patched.
    "vulnerable_code_not_present",
}
# How a reachability verdict was reached: "heuristic" (grep / import-level, the default) vs
# "taint_confirmed" (opengrep dataflow analysis). Absent -> "heuristic" for backward compatibility.
REACHABILITY_CONFIDENCE = {"heuristic", "taint_confirmed"}
_TAINT_STEP_ROLES = {"source", "step", "sink"}
REMEDIATE_ALLOWED = {
    "remediated_at", "status", "action", "old_version", "new_version",
    "blocker", "compensating_controls", "rescan", "diff", "notes", "summary",
    "acceptance",
}

MANIFEST_CANDIDATES = [
    "requirements.txt", "pyproject.toml", "setup.cfg",            # PyPI
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",  # npm
    "Gemfile", "gemspec",                                          # RubyGems
]


# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------

def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _load_json(path: Path) -> dict:
    """Load a JSON file (used for rl-protect report files, not the plan)."""
    if not path.exists():
        print(f"Error: file not found: {path}", file=sys.stderr)
        sys.exit(2)
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"Error: invalid JSON in {path}: {exc}", file=sys.stderr)
        sys.exit(2)


# Columns added to `packages` after the initial schema shipped. Applied lazily to existing
# plans on open so older databases upgrade in place (the CREATE TABLE above carries them too,
# so fresh plans never need the migration).
_PACKAGE_LATE_COLUMNS: tuple[tuple[str, str], ...] = (
    ("version_options", "TEXT"),
    ("op_risk",         "TEXT"),
    ("provenance",      "TEXT"),
    ("target_miss",     "INTEGER"),
    ("artifact",        "TEXT"),
)


def _ensure_package_columns(conn: sqlite3.Connection) -> None:
    """Idempotent migration: add any missing late `packages` columns to an existing plan."""
    existing = {r["name"] for r in conn.execute("PRAGMA table_info(packages)")}
    if not existing:
        return  # not a plan database yet (e.g. before _init_db ran)
    added = False
    for name, decl in _PACKAGE_LATE_COLUMNS:
        if name not in existing:
            conn.execute(f"ALTER TABLE packages ADD COLUMN {name} {decl}")
            added = True
    if added:
        conn.commit()


def _ensure_manifest_columns(conn: sqlite3.Connection) -> None:
    """Idempotent migration: add the late `source` column (paired source manifest for a scanned lock
    file) to an existing plan's `manifests` table."""
    existing = {r["name"] for r in conn.execute("PRAGMA table_info(manifests)")}
    if not existing:
        return
    if "source" not in existing:
        conn.execute("ALTER TABLE manifests ADD COLUMN source TEXT")
        conn.commit()


def _open_db(path: Path) -> sqlite3.Connection:
    """Open an existing plan database with WAL mode."""
    if not path.exists():
        print(f"Error: file not found: {path}", file=sys.stderr)
        sys.exit(2)
    conn = sqlite3.connect(str(path))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.row_factory = sqlite3.Row
    _ensure_package_columns(conn)
    _ensure_manifest_columns(conn)
    return conn


def _init_db(path: Path) -> sqlite3.Connection:
    """Create or open a plan database and ensure the schema exists."""
    conn = sqlite3.connect(str(path))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.row_factory = sqlite3.Row
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS plan_meta (
            key   TEXT PRIMARY KEY,
            value TEXT
        );
        CREATE TABLE IF NOT EXISTS manifests (
            id          TEXT PRIMARY KEY,
            file        TEXT,
            report      TEXT,
            assessed_at TEXT,
            source      TEXT
        );
        CREATE TABLE IF NOT EXISTS packages (
            manifest_id      TEXT,
            purl             TEXT,
            recommendation   TEXT,
            effective_status TEXT,
            license          TEXT,
            published        TEXT,
            removed          INTEGER DEFAULT 0,
            quarantined      INTEGER DEFAULT 0,
            report_url       TEXT,
            dependencies     TEXT,
            governance       TEXT,
            classifications  TEXT,
            overrides        TEXT,
            safe_assessment  TEXT,
            policy_violations TEXT,
            indicators        TEXT,
            version_options  TEXT,
            op_risk          TEXT,
            provenance       TEXT,
            target_miss      INTEGER,
            artifact         TEXT,
            PRIMARY KEY (manifest_id, purl)
        );
        CREATE TABLE IF NOT EXISTS findings (
            manifest_id   TEXT,
            purl          TEXT,
            id            TEXT,
            type          TEXT,
            priority      INTEGER,
            label         TEXT,
            assessment    TEXT,
            triage        TEXT,
            remediation   TEXT,
            investigation TEXT,
            PRIMARY KEY (manifest_id, purl, id)
        );
    """)
    # Upgrade an older plan being created-into/merged-into: the CREATE TABLE IF NOT EXISTS above is a
    # no-op on an existing DB, so a pre-upgrade plan lacks the late columns. cmd_create then stamps
    # provenance (and version_options/op_risk are written by the explorer), so both tables must migrate
    # here too — not only in _open_db.
    _ensure_manifest_columns(conn)
    _ensure_package_columns(conn)
    return conn


def _get_finding_row(conn: sqlite3.Connection, manifest_id: str, purl: str, cve: str) -> sqlite3.Row:
    """Return the findings row matching (manifest_id, purl_pattern, cve). Exits 1 on miss."""
    row = conn.execute("""
        SELECT * FROM findings
        WHERE manifest_id = ?
          AND (purl = ? OR purl LIKE ? OR instr(purl, ?) > 0)
          AND id = ?
    """, (manifest_id, purl, purl + "?%", purl, cve)).fetchone()
    if row is None:
        print(
            f"Error: finding '{cve}' not found in manifest '{manifest_id}' package matching '{purl}'",
            file=sys.stderr,
        )
        sys.exit(1)
    return row


def _recompute_effective_statuses_db(conn: sqlite3.Connection, manifest_id: str, purl: str) -> None:
    """Recompute effective_status for packages matching (manifest_id, purl_pattern), AND re-propagate
    the installed version's decisions onto each package's alternate-version cards so every version
    stays evaluated by the same rules (see apply_installed_decisions_to_card)."""
    pkg_rows = conn.execute("""
        SELECT manifest_id, purl, recommendation, governance, version_options FROM packages
        WHERE manifest_id = ?
          AND (purl = ? OR purl LIKE ? OR instr(purl, ?) > 0)
    """, (manifest_id, purl, purl + "?%", purl)).fetchall()
    for pkg_row in pkg_rows:
        finding_rows = conn.execute(
            "SELECT id, type, assessment, triage, remediation FROM findings WHERE manifest_id=? AND purl=?",
            (pkg_row["manifest_id"], pkg_row["purl"]),
        ).fetchall()
        findings = [
            {
                # `id` feeds apply_installed_decisions_to_card's same-CVE inheritance; `type` is
                # required: _compute_pkg_effective_status filters the untriaged fallback on
                # type=="vulnerability"; omitting it here silently disabled the fallback on the whole
                # recompute path (every mutation), so an untriaged CVE stopped holding the badge.
                "id":          fr["id"],
                "type":        fr["type"],
                "assessment":  json.loads(fr["assessment"]),
                "triage":      json.loads(fr["triage"])      if fr["triage"]      else None,
                "remediation": json.loads(fr["remediation"]) if fr["remediation"] else None,
            }
            for fr in finding_rows
        ]
        pkg = {
            "recommendation": pkg_row["recommendation"],
            "governance":     json.loads(pkg_row["governance"] or "[]"),
            "findings":       findings,
        }
        status = _compute_pkg_effective_status(pkg)
        conn.execute(
            "UPDATE packages SET effective_status=? WHERE manifest_id=? AND purl=?",
            (status, pkg_row["manifest_id"], pkg_row["purl"]),
        )
        # Keep alternate-version cards in step with this decision so every version is evaluated
        # equally -- not a stale explore-time snapshot. No-op for packages without version_options.
        vo_raw = pkg_row["version_options"]
        if vo_raw:
            vo = json.loads(vo_raw)
            touched = False
            for cand in vo.get("candidates", []):
                card = cand.get("card")
                if card:
                    apply_installed_decisions_to_card(card, findings)
                    touched = True
            if touched:
                conn.execute(
                    "UPDATE packages SET version_options=? WHERE manifest_id=? AND purl=?",
                    (json.dumps(vo), pkg_row["manifest_id"], pkg_row["purl"]),
                )


def _parse_data(raw: str) -> dict:
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"Error: invalid JSON in --data: {exc}", file=sys.stderr)
        sys.exit(1)
    if not isinstance(data, dict):
        print("Error: --data must be a JSON object", file=sys.stderr)
        sys.exit(1)
    return data


def _priority(exploit: list, base_score: float) -> int:
    if "MANDATE" in exploit:
        return 0
    if "MALWARE" in exploit and "EXISTS" in exploit:
        return 0
    if "EXISTS" in exploit or base_score >= 9.0:
        return 1
    if base_score >= 7.0:
        return 2
    return 3


_SCRIPTS_DIR    = Path(__file__).parent
_REPO_ROOT      = _SCRIPTS_DIR.parent.parent.parent
_INTERPRET_DIR  = _REPO_ROOT / "plugins" / "rl-protect-interpret" / "skills" / "rl-protect-interpret" / "scripts"

COMPANION_SCRIPTS: dict[str, Path] = {
    "plan":                  _SCRIPTS_DIR  / "plan.py",

    "lookup_policy":         _SCRIPTS_DIR  / "lookup-policy.py",
    "validator":             _SCRIPTS_DIR  / "validator.py",
    "find_malicious_files":  _SCRIPTS_DIR  / "find-malicious-files.py",
    "make_report":           _SCRIPTS_DIR  / "make-report.py",
    "apply_action":          _SCRIPTS_DIR  / "apply-action.py",
    "edit_profile":          _SCRIPTS_DIR  / "edit-profile.py",
    "find_manifests":    _SCRIPTS_DIR  / "find-manifests.py",
    "explore_versions":      _SCRIPTS_DIR  / "explore-versions.py",
    "taint_check":           _SCRIPTS_DIR  / "taint-check.py",
    "export_vex":            _SCRIPTS_DIR  / "export-vex.py",
    "summarize":             _INTERPRET_DIR / "summarize.py",
    "interpret":             _INTERPRET_DIR / "interpret.py",
    "deptree":               _INTERPRET_DIR / "deptree.py",
    "diff_behavior":         _INTERPRET_DIR / "diff-behavior.py",
}

_CATALOGUE_PATH = Path(__file__).parent.parent / "data" / "rl-scanner-metadata" / "catalogue.json"


def _build_code_ranges() -> list[tuple[str, int, int, str]]:
    """Parse catalogue.json → sorted list of (prefix, id_first, id_last, category)."""
    try:
        catalogue = json.loads(_CATALOGUE_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    entries = []
    for issue in catalogue.get("ui-display", {}).get("issues", []):
        category = issue.get("category", "")
        prefix = issue.get("enumeration", {}).get("prefix", "")
        for r in issue.get("enumeration", {}).get("ranges", []):
            entries.append((prefix, int(r["id-first"]), int(r["id-last"]), category))
    return sorted(entries, key=lambda x: (x[0], x[1]))


_CODE_RANGES: list[tuple[str, int, int, str]] = _build_code_ranges()


# Priority by catalogue category name.  vulnerabilities (SQ31xxx) intentionally
# absent — those codes are folded into CVE findings and never reach this table.
VIOLATION_PRIORITY: dict[str, int] = {
    "threats":      0,
    "integrity":    0,
    "secrets":      1,
    "licenses":     1,
    "signatures":   1,
    "hardening":    2,
    "containers":   2,
    "hunting":      3,
    "diff-hunting": 3,
}


def _violation_type(code: str) -> str:
    """Map a policy code (e.g. SQ14125, TH17101) to its catalogue category name."""
    i = 0
    while i < len(code) and code[i].isalpha():
        i += 1
    prefix = code[:i]
    try:
        num = int(code[i:])
    except ValueError:
        return "indicator"
    for p, first, last, category in _CODE_RANGES:
        if p == prefix and first <= num <= last:
            return category
    return "indicator"


def _load_code_risk_tiers() -> "dict[str, str]":
    """Map policy code -> catalogue assessment.status (its inherent risk tier:
    fail/warning/pass). Read from the per-category metadata JSONs. Codes with no
    assessment.status are omitted, so a missing lookup means 'no risk tier'.

    Snapshotted into each finding at create time — a report is a point-in-time
    record, so later catalogue edits intentionally do not change an existing plan.
    """
    tiers: "dict[str, str]" = {}
    data_dir = _CATALOGUE_PATH.parent
    try:
        for path in data_dir.glob("*.json"):
            if path.stem == "catalogue":
                continue
            with path.open(encoding="utf-8") as f:
                for code, entry in json.load(f).items():
                    status = (entry.get("assessment") or {}).get("status")
                    if status is not None:
                        tiers[code] = status
    except Exception:
        pass
    return tiers


_CODE_RISK_TIERS: "dict[str, str]" = _load_code_risk_tiers()


def _code_risk_tier(code: str) -> "str | None":
    """Inherent risk tier (catalogue assessment.status) for a policy code, or None."""
    return _CODE_RISK_TIERS.get(code)


def _detect_manifest(directory: Path) -> str:
    for name in MANIFEST_CANDIDATES:
        if (directory / name).exists():
            return name
    return "unknown"



def _pkg_name_from_purl(purl: str) -> "str | None":
    """pkg:pypi/requests@2.33.1?... → 'requests'; bare name → itself."""
    if "/" not in purl:
        return purl or None
    tail = purl.split("/")[-1]
    name = tail.split("@")[0].split("?")[0]
    return name or None


def _ecosystem_from_purl(purl: str) -> str:
    """pkg:pypi/... → 'pypi'; pkg:npm/... → 'npm'."""
    if ":" not in purl:
        return "unknown"
    return purl.split(":")[1].split("/")[0]


# ---------------------------------------------------------------------------
# External API fetching for triage-lookup
# ---------------------------------------------------------------------------

_RETRY_ON = {429, 503}
_MAX_RETRIES = 3
_BACKOFF_BASE = 1.5  # seconds


def _http_get(url: str, extra_headers: "dict | None" = None) -> "tuple[dict | list | None, str | None]":
    """GET url with exponential backoff on 429/503.

    Returns (parsed_json, None) on success or (None, error_str) on failure.
    Retries up to _MAX_RETRIES times on transient errors, honouring
    Retry-After headers when present.
    """
    headers = {
        "Accept": "application/vnd.github+json, application/json",
        "User-Agent": "rl-protect-plan/1.0",
    }
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if extra_headers:
        headers.update(extra_headers)

    delay = _BACKOFF_BASE
    for attempt in range(_MAX_RETRIES + 1):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=15) as resp:
                return json.loads(resp.read().decode("utf-8")), None
        except urllib.error.HTTPError as exc:
            if exc.code in _RETRY_ON and attempt < _MAX_RETRIES:
                retry_after = exc.headers.get("Retry-After", "")
                try:
                    wait = float(retry_after)
                except (ValueError, TypeError):
                    wait = delay + random.uniform(0.0, 0.5)
                print(
                    f"  HTTP {exc.code} from {url[:70]} — "
                    f"retry {attempt + 1}/{_MAX_RETRIES} in {wait:.1f}s",
                    file=sys.stderr,
                )
                time.sleep(wait)
                delay = min(delay * 2, 30.0)
                continue
            return None, f"HTTP {exc.code}"
        except urllib.error.URLError:
            return None, "connection error"
        except TimeoutError:
            return None, "timeout"
        except Exception:
            return None, "error"

    # Unreachable: the final attempt always returns inside the loop (a retryable HTTPError on the last
    # attempt falls through to `return None, f"HTTP {exc.code}"`). Kept as a defensive fallback that
    # does NOT reference `exc` (Python clears the except-bound name after the block, so it's undefined
    # here) so a future loop-shape change can't NameError.
    return None, "HTTP error (max retries exceeded)"


_NVD_TAG_MAP = {
    "Exploit":         "exploit",
    "Patch":           "patch",
    "Vendor Advisory": "vendor_advisory",
    "Mitigation":      "mitigation",
    "Release Notes":   "patch",
}
_OSV_TYPE_MAP = {
    "FIX":      "patch",
    "GIT":      "patch",
    "ADVISORY": "vendor_advisory",
    "EVIDENCE": "exploit",
    "ARTICLE":  "article",
}

# URL-based fallback heuristics applied when source tags/types yield "other".
# Ordered from most specific to most general within each category.
_URL_HEURISTICS: list[tuple[str, str]] = [
    # exploit / PoC
    ("exploit-db.com/",                 "exploit"),
    ("packetstormsecurity.com/",        "exploit"),
    ("vulhub.org/",                     "exploit"),
    # article — mixed-content lists (vendor announcements, research, occasional PoC)
    ("seclists.org/fulldisclosure/",    "article"),
    # patch — git commit and fix PR links (GitHub, GitLab, Gitea, Bitbucket, kernel.org)
    ("/commit/",                        "patch"),
    ("/pull/",                          "patch"),
    ("git.kernel.org/",                 "patch"),
    # vendor advisories — dedicated advisory domains per major vendor
    ("access.redhat.com/errata/",       "vendor_advisory"),
    ("access.redhat.com/security/",     "vendor_advisory"),
    ("ubuntu.com/security/",            "vendor_advisory"),
    ("ubuntu.com/usn/",                 "vendor_advisory"),
    ("security-tracker.debian.org/",    "vendor_advisory"),
    ("msrc.microsoft.com/",             "vendor_advisory"),
    ("security.apple.com/",             "vendor_advisory"),
    ("security.netapp.com/advisory/",   "vendor_advisory"),
    ("cisa.gov/",                       "vendor_advisory"),
]


def _nvd_ref_type(tags: list) -> str:
    for tag in tags:
        t = _NVD_TAG_MAP.get(tag)
        if t:
            return t
    return "other"


def _osv_ref_type(osv_type: str) -> str:
    return _OSV_TYPE_MAP.get(osv_type, "other")


def _classify_ref_by_url(url: str) -> str:
    """URL-based fallback classifier. Applied when source tags/types yield 'other'."""
    url_lower = url.lower()
    for pattern, rtype in _URL_HEURISTICS:
        if pattern in url_lower:
            return rtype
    return "other"


def _empty_source(name: str, url: "str | None") -> dict:
    return {"name": name, "url": url, "advisory_id": None, "cvss": None,
            "epss": None, "severity": None, "affected_range": None, "fix_version": None,
            "error": None, "references": []}


def _extract_nvd(data: "dict | None", cve_id: str) -> dict:
    src = _empty_source("nvd", f"https://nvd.nist.gov/vuln/detail/{cve_id}")
    if not isinstance(data, dict):
        return src
    vulns = data.get("vulnerabilities") or []
    if not vulns:
        return src
    cve = vulns[0].get("cve", {})
    metrics = cve.get("metrics", {})
    for key, ver in [("cvssMetricV31", 3), ("cvssMetricV30", 3), ("cvssMetricV2", 2)]:
        for entry in metrics.get(key, []):
            d = entry.get("cvssData", {})
            score = d.get("baseScore")
            if score is not None:
                sev = d.get("baseSeverity", "").lower()
                src["cvss"] = {"version": ver, "score": float(score), "vector": d.get("vectorString")}
                src["severity"] = sev if sev in ("critical", "high", "medium", "low") else None
                break
        if src["cvss"]:
            break
    for ref in cve.get("references") or []:
        url = ref.get("url")
        if url:
            rtype = _nvd_ref_type(ref.get("tags") or [])
            if rtype == "other":
                rtype = _classify_ref_by_url(url)
            src["references"].append({"url": url, "type": rtype})
    return src


def _parse_osv_ranges(affected: list, pkg_name: "str | None") -> "tuple[str|None, str|None]":
    """Return (affected_range, fix_version) from OSV affected[] array."""
    def _from_entry(aff: dict) -> "tuple[str|None, str|None]":
        for rng in aff.get("ranges", []):
            if rng.get("type") in ("SEMVER", "ECOSYSTEM"):
                introduced = fixed = None
                for ev in rng.get("events", []):
                    if "introduced" in ev:
                        introduced = ev["introduced"]
                    if "fixed" in ev:
                        fixed = ev["fixed"]
                if fixed:
                    ar = f"< {fixed}" if not introduced or introduced == "0" else f">= {introduced}, < {fixed}"
                    return ar, fixed
        return None, None

    # Try package-name match first, then fall back to first entry
    candidates = []
    if pkg_name:
        candidates = [a for a in affected if a.get("package", {}).get("name", "").lower() == pkg_name.lower()]
    if not candidates:
        candidates = affected
    for aff in candidates:
        ar, fv = _from_entry(aff)
        if fv:
            return ar, fv
    return None, None


def _parse_purl(purl: str) -> "tuple[str, str, str | None]":
    """(ecosystem, name, version|None) from a purl; handles npm scopes and ?qualifiers."""
    p = (purl or "").split("?", 1)[0]
    if p.startswith("pkg:"):
        p = p[4:]
    eco, _, rest = p.partition("/")
    name, sep, ver = rest.rpartition("@")
    if not sep:                       # no @version present
        return eco.lower(), rest, None
    return eco.lower(), name, ver or None


def _extract_osv(data: "dict | None", cve_id: str, pkg_name: "str | None") -> dict:
    src = _empty_source("osv", f"https://osv.dev/vulnerability/{cve_id}")
    if not isinstance(data, dict) or data.get("code"):   # {"code": 5} = not found
        return src
    if cve_id.upper().startswith("GHSA-"):
        src["advisory_id"] = cve_id  # GHSA is the primary OSV id; CVE would be in aliases
    else:
        src["advisory_id"] = next((a for a in data.get("aliases", []) if a.startswith("GHSA-")), None)
    sev = (data.get("database_specific") or {}).get("severity", "").lower()
    src["severity"] = sev if sev in ("critical", "high", "medium", "low") else None
    for sev_entry in data.get("severity") or []:
        sev_type = sev_entry.get("type", "")
        vector = sev_entry.get("score")
        if not vector:
            continue
        if sev_type == "CVSS_V4":
            src["cvss"] = {"version": 4, "score": None, "vector": vector}
            break
        if sev_type == "CVSS_V3" and not src["cvss"]:
            src["cvss"] = {"version": 3, "score": None, "vector": vector}
        elif sev_type == "CVSS_V2" and not src["cvss"]:
            src["cvss"] = {"version": 2, "score": None, "vector": vector}
    src["affected_range"], src["fix_version"] = _parse_osv_ranges(data.get("affected") or [], pkg_name)
    # When no ECOSYSTEM/SEMVER range is available, surface GIT fix commits so the
    # triager knows a fix exists upstream even though no PyPI/npm version can be derived.
    if not src["fix_version"]:
        git_commits: list[str] = []
        for aff in data.get("affected") or []:
            for rng in aff.get("ranges") or []:
                if rng.get("type") == "GIT":
                    for ev in rng.get("events") or []:
                        if "fixed" in ev:
                            git_commits.append(ev["fixed"])
        if git_commits:
            src["git_fix_commits"] = list(dict.fromkeys(git_commits))
    for ref in data.get("references") or []:
        url = ref.get("url") if isinstance(ref, dict) else str(ref)
        rtype = _osv_ref_type(ref.get("type", "") if isinstance(ref, dict) else "")
        if rtype == "other" and url:
            rtype = _classify_ref_by_url(url)
        if url:
            src["references"].append({"url": url, "type": rtype})
    return src


_PURL_TO_GH_ECOSYSTEM = {
    "pypi": "pypi",
    "npm":  "npm",
    "gem":  "rubygems",
}


def _extract_github(data: "list | dict | None", cve_id: str, pkg_name: "str | None", ecosystem: str = "") -> dict:
    src = _empty_source("github", None)
    if isinstance(data, dict):
        adv = data          # direct GHSA lookup returns a single object
    elif isinstance(data, list) and data:
        adv = data[0]       # CVE search returns a list
    else:
        return src
    ghsa = adv.get("ghsa_id")
    src["advisory_id"] = ghsa
    src["url"] = f"https://github.com/advisories/{ghsa}" if ghsa else None
    sev = (adv.get("severity") or "").lower()
    src["severity"] = sev if sev in ("critical", "high", "medium", "low") else None
    cvss_raw = adv.get("cvss") or {}
    if cvss_raw.get("score") is not None:
        vector = cvss_raw.get("vector_string")
        version = 3
        if vector and vector.startswith("CVSS:"):
            try:
                version = int(float(vector.split("/")[0][len("CVSS:"):]))
            except (ValueError, IndexError):
                version = 3
        src["cvss"] = {"version": version, "score": float(cvss_raw["score"]), "vector": vector}
    vulns = adv.get("vulnerabilities") or []
    gh_ecosystem = _PURL_TO_GH_ECOSYSTEM.get((ecosystem or "").lower())
    match = None
    if pkg_name and gh_ecosystem:
        # Most precise: name + ecosystem
        match = next((v for v in vulns
                      if v.get("package", {}).get("name", "").lower() == pkg_name.lower()
                      and v.get("package", {}).get("ecosystem", "").lower() == gh_ecosystem.lower()), None)
    if not match and pkg_name:
        # Name-only fallback (ecosystem unknown or unrecognised)
        match = next((v for v in vulns
                      if v.get("package", {}).get("name", "").lower() == pkg_name.lower()), None)
    if not match and gh_ecosystem:
        # Ecosystem-only: any package in the right ecosystem
        match = next((v for v in vulns
                      if v.get("package", {}).get("ecosystem", "").lower() == gh_ecosystem.lower()), None)
    # No vulns[0] fallback — wrong-ecosystem version data is worse than no data.
    if match:
        src["affected_range"] = match.get("vulnerable_version_range")
        src["fix_version"] = match.get("first_patched_version") or None
    for ref in adv.get("references") or []:
        if isinstance(ref, str):
            url = ref
        elif isinstance(ref, dict):
            url = ref.get("url")
        else:
            url = None
        if url:
            src["references"].append({"url": url, "type": _classify_ref_by_url(url)})
    return src


def _extract_epss(data: "dict | None", cve_id: str) -> "tuple[float|None, float|None]":
    """Return (score, percentile) as 0-1 floats, or (None, None)."""
    if not isinstance(data, dict):
        return None, None
    for entry in data.get("data", []):
        if (entry.get("cve") or "").upper() == cve_id.upper():
            score = entry.get("epss")
            pct   = entry.get("percentile")
            return (
                round(float(score), 6) if score is not None else None,
                round(float(pct), 5)   if pct   is not None else None,
            )
    return None, None


# ---------------------------------------------------------------------------
# triage-lookup
# ---------------------------------------------------------------------------

def cmd_triage_lookup(args) -> int:
    db_path  = Path(args.plan)
    conn     = _open_db(db_path)
    cve_id   = args.cve
    row      = _get_finding_row(conn, args.manifest, args.purl, cve_id)
    pkg_name  = _pkg_name_from_purl(args.purl)
    ecosystem = _ecosystem_from_purl(args.purl)
    is_ghsa  = cve_id.upper().startswith("GHSA-")

    nvd_url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
    nvd_api_key = os.environ.get("NVD_API_KEY")
    nvd_headers = {"apiKey": nvd_api_key} if nvd_api_key else None

    gh_url = (
        f"https://api.github.com/advisories/{cve_id}"
        if is_ghsa else
        f"https://api.github.com/advisories?cve_id={cve_id}"
    )

    # OSV / NVD / GitHub / EPSS are fetched live from their public APIs (no local mirror). OSV serves
    # any CVE/GHSA/PYSEC id at /v1/vulns/{id}; this is the version-independent evidence path (CVSS,
    # references, EPSS) -- distinct from the structural component-check, which needs no network.
    fetch_sources = "GitHub Advisory / OSV" if is_ghsa else "NVD / OSV / GitHub Advisory / FIRST EPSS"
    print(f"Fetching {cve_id} from {fetch_sources} ...", file=sys.stderr)

    with ThreadPoolExecutor(max_workers=4) as pool:
        osv_f  = pool.submit(_http_get, f"https://api.osv.dev/v1/vulns/{cve_id}")
        gh_f   = pool.submit(_http_get, gh_url)
        nvd_f  = None if is_ghsa else pool.submit(_http_get, nvd_url, nvd_headers)
        epss_f = None if is_ghsa else pool.submit(_http_get, f"https://api.first.org/data/v1/epss?cve={cve_id}")

    nvd_data,  nvd_err  = nvd_f.result()  if nvd_f  else (None, "not applicable for GHSA advisories")
    osv_data,  osv_err  = osv_f.result()
    gh_data,   gh_err   = gh_f.result()
    epss_data, epss_err = epss_f.result() if epss_f else (None, None)
    epss_score, epss_pct = _extract_epss(epss_data, cve_id)

    nvd_src    = _extract_nvd(nvd_data, cve_id)
    osv_src    = _extract_osv(osv_data, cve_id, pkg_name)
    github_src = _extract_github(gh_data, cve_id, pkg_name, ecosystem=ecosystem)

    if nvd_err:  nvd_src["error"]    = nvd_err
    if osv_err:  osv_src["error"]    = osv_err
    if gh_err:   github_src["error"] = gh_err

    triage = json.loads(row["triage"]) if row["triage"] else {}
    triage["sources"] = [nvd_src, osv_src, github_src]

    for src in (nvd_src, github_src, osv_src):
        if src.get("cvss"):
            triage.setdefault("cvss", src["cvss"])
            break

    if epss_score is not None:
        triage["epss"] = {"score": epss_score, "percentile": epss_pct}

    for src in (github_src, osv_src):
        if src.get("fix_version") and "fix_version" not in triage:
            triage["fix_version"] = src["fix_version"]
        if src.get("affected_range") and "affected_range" not in triage:
            triage["affected_range"] = src["affected_range"]

    if "triaged_at" not in triage:
        triage["triaged_at"] = _now_iso()

    conn.execute(
        "UPDATE findings SET triage=? WHERE manifest_id=? AND purl=? AND id=?",
        (json.dumps(triage), args.manifest, row["purl"], cve_id),
    )
    conn.execute("UPDATE plan_meta SET value=? WHERE key='triaged_at'", (_now_iso(),))
    conn.commit()
    conn.close()

    # Summary printed to stdout for the agent to read
    cvss = triage.get("cvss") or {}
    epss = triage.get("epss") or {}
    print(f"cve:            {cve_id}")
    print(f"purl:           {args.purl}")
    print(f"cvss_score:     {cvss.get('score')}")
    print(f"cvss_vector:    {cvss.get('vector')}")
    print(f"epss_score:     {epss.get('score')}  (percentile {epss.get('percentile')})")
    print(f"affected_range: {triage.get('affected_range')}")
    print(f"fix_version:    {triage.get('fix_version')}")
    print(f"osv_advisory:   {osv_src.get('advisory_id')}")
    print(f"gh_advisory:    {github_src.get('advisory_id')}  severity={github_src.get('severity')}")
    git_commits = osv_src.get("git_fix_commits") or []
    if git_commits and not triage.get("fix_version"):
        short = "  ".join(c[:12] for c in git_commits)
        print(f"git_fix_commits: {short}  (upstream C library commits; no PyPI/npm version mapping available)")
    if nvd_err or osv_err or gh_err or epss_err:
        print(f"lookup_errors:  nvd={nvd_err}  osv={osv_err}  github={gh_err}  epss={epss_err}")

    all_refs: list[tuple[str, str, str]] = []
    for src_obj in (nvd_src, osv_src, github_src):
        for ref in src_obj.get("references") or []:
            all_refs.append((src_obj["name"], ref["url"], ref["type"]))
    seen_urls: set[str] = set()
    unique_refs: list[tuple[str, str, str]] = []
    for sname, url, rtype in all_refs:
        if url not in seen_urls:
            seen_urls.add(url)
            unique_refs.append((sname, url, rtype))
    _TYPE_PRIORITY = {"exploit": 0, "vendor_advisory": 1, "patch": 2, "mitigation": 3, "article": 4, "other": 5}
    unique_refs.sort(key=lambda x: _TYPE_PRIORITY.get(x[2], 5))
    has_notable = any(r[2] in ("exploit", "vendor_advisory", "patch", "mitigation") for r in unique_refs)
    printed_refs = 0
    for rtype in ("exploit", "vendor_advisory", "patch", "mitigation", "article", "other"):
        if rtype in ("article", "other") and has_notable:
            continue
        group = [(n, u) for n, u, t in unique_refs if t == rtype]
        if not group:
            continue
        print(f"references ({rtype}):")
        for sname, url in group[:5]:
            print(f"  [{sname}] {url}")
            printed_refs += 1
            if printed_refs >= 10:
                break
        if printed_refs >= 10:
            break

    print()
    print("Source data written. Now record verdict:")
    print(f"  python plan.py triage --plan {db_path} --manifest {args.manifest}")
    print(f"    --purl {args.purl!r} --cve {cve_id}")
    print("    --verdict <CONFIRMED|UPGRADED|DOWNGRADED|FIX_REVISED|FALSE_POSITIVE|NOT_CVE|CONFIRMED_MALWARE>")
    print("    --severity-adjustment <UPGRADED|DOWNGRADED|UNCHANGED>")
    print("    --notes <reasoning>")
    return 0


def _reach_is_component_fixed(reach: "dict | None") -> bool:
    """True for the strongest, graph-backed not_affected resolution: the vulnerable component version
    is not in the build (component_fixed). It is a graph FACT, not a heuristic — so a later
    import-reachability or re-triage pass must not silently downgrade it to a weaker not_affected
    reason (component_not_present) or back to in_triage. Guards `cmd_assess`/`cmd_assess_batch`."""
    r = reach or {}
    return r.get("state") == "not_affected" and r.get("justification") == "vulnerable_code_not_present"


_LOCK_BASENAMES: "set[str] | None" = None


def _lock_basenames() -> "set[str]":
    """The set of lock-file basenames the scanner parses, IMPORTED from find-manifests.py's
    `_LOCK_INDEX` (the single source of truth for scan-target selection) rather than re-listed here.
    Cached; falls back to an empty set if the import fails (fail-open -> nothing is forced to `lock`)."""
    global _LOCK_BASENAMES
    if _LOCK_BASENAMES is None:
        try:
            import importlib.util
            spec = importlib.util.spec_from_file_location(
                "_fm_for_provenance", str(COMPANION_SCRIPTS["find_manifests"]))
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            _LOCK_BASENAMES = set(mod._LOCK_INDEX.keys())
        except Exception:
            _LOCK_BASENAMES = set()
    return _LOCK_BASENAMES


# ---------------------------------------------------------------------------
# scan target (artifact selection, rl-protect >= 1.1.0.0)
# ---------------------------------------------------------------------------
# The scanner can select WHICH PyPI artifact (wheel/sdist) it assesses for a declared platform
# target. That matters because CVEs are version-level but behavioral/TH findings, hashes and malware
# verdicts are FILE-level: without a target the Community default picks an artifact and the report
# may describe a binary the project never installs. The target lives in the plan's scan RECIPE so
# every later scan (re-scan gate, explorer role manifests, suppress re-audit) resolves the SAME
# artifact -- otherwise version-to-version diffs silently compare different wheels.
#
# Measured constraints -- see plans/ARTIFACT-TARGET-SELECTION.md for the full probe transcript:
#   * `--target-python` ALONE selects the HOST platform (not "no selection"), so python/os/arch are
#     all required and a partial target is refused rather than emitted.
#   * `--target-os` without `--target-arch` is a fatal scanner error (exit 1, no report written).
#   * `--target-abi=cp3XX` is a measured no-op; `=abi3` narrows destructively (misses cp3xx-only
#     packages, downgrades others to py3-none-any) -> never auto-emitted.
#   * a `:version` floor on os/libc means "accept tags >= it" -- a build-baseline policy, NOT the
#     host's version -> never auto-emitted (feeding it the host's glibc misses valid older-baseline
#     wheels). Both stay reachable through an explicit user-set target.
#   * `--target-platform` is deliberately unused: the target is assembled from os/arch/libc.
_TARGET_REQUIRED = ("python", "os", "arch")
_TARGET_FIELDS = ("python", "implementation", "abi", "os", "arch", "libc", "source", "evidence")
_TARGET_OS = {"linux", "macos", "windows"}
_TARGET_ARCH = {"x86_64", "x86", "arm64"}
_TARGET_LIBC = {"glibc", "musl", "none"}
_TARGET_IMPL = {"cp", "pp", "jy", "ip", "py"}
_TARGET_SOURCE = {"user", "detected", "fallback"}


def parse_target(raw, *, source: "str | None" = None) -> "dict | None":
    """Validate a scan-target object (dict or JSON text) -> normalized dict; None when empty.

    A HARD gate, never a warning: a partial target does not under-select, it selects the developer's
    own platform, so refusing is strictly safer than emitting one. Raises ValueError when invalid."""
    if raw in (None, "", {}, b""):
        return None
    try:
        target = json.loads(raw) if isinstance(raw, (str, bytes)) else dict(raw)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise ValueError(f"not a JSON object ({exc})") from None
    if not isinstance(target, dict):
        raise ValueError("target must be a JSON object")
    unknown = sorted(set(target) - set(_TARGET_FIELDS))
    if unknown:
        hint = " (assemble the target from os/arch/libc)" if "platform" in unknown else ""
        raise ValueError(f"unknown field(s): {', '.join(unknown)}{hint}")
    missing = [f for f in _TARGET_REQUIRED if not target.get(f)]
    if missing:
        raise ValueError(f"missing required field(s): {', '.join(missing)} -- python, os and arch are "
                         "all required (a partial target silently selects the host platform)")

    out: dict = {"python": str(target["python"]).strip()}
    for key, allowed in (("os", _TARGET_OS), ("arch", _TARGET_ARCH), ("libc", _TARGET_LIBC),
                         ("implementation", _TARGET_IMPL)):
        value = target.get(key)
        if value in (None, ""):
            continue
        value = str(value).strip()
        # os and libc may carry an optional ":version" build-baseline floor; validate the base token.
        base = value.split(":", 1)[0] if key in ("os", "libc") else value
        if base not in allowed:
            raise ValueError(f"{key}: {base!r} is not one of {', '.join(sorted(allowed))}")
        out[key] = value
    abi = target.get("abi")
    if abi:
        out["abi"] = [str(a).strip() for a in ([abi] if isinstance(abi, str) else list(abi)) if str(a).strip()]
    src = source or target.get("source")
    if src:
        if src not in _TARGET_SOURCE:
            raise ValueError(f"source: {src!r} is not one of {', '.join(sorted(_TARGET_SOURCE))}")
        out["source"] = src
    if target.get("evidence"):
        out["evidence"] = str(target["evidence"])
    return out


def target_flags(target: "dict | None") -> list:
    """rl-protect scan flags for a validated target; empty list when there is no target.

    The single place flags are assembled -- `explore-versions.py` imports this so a plan scan and an
    explorer scan can never drift onto different artifacts."""
    if not target:
        return []
    flags = [f"--target-python={target['python']}",
             f"--target-os={target['os']}",
             f"--target-arch={target['arch']}"]
    if target.get("implementation"):
        flags.append(f"--target-implementation={target['implementation']}")
    if target.get("libc"):
        flags.append(f"--target-libc={target['libc']}")
    flags += [f"--target-abi={a}" for a in target.get("abi") or []]
    return flags


def _recipe_of(conn) -> dict:
    row = conn.execute("SELECT value FROM plan_meta WHERE key='recipe'").fetchone()
    try:
        return json.loads(row[0]) if row and row[0] else {}
    except (json.JSONDecodeError, TypeError):
        return {}


def _stamp_target_miss_db(conn, manifest_id: str, target: "dict | None") -> None:
    """Stamp `packages.target_miss` for one manifest's packages.

    Measured rule: an unsatisfiable target is NOT an error -- the scan succeeds (exit 0) and the purl
    comes back WITHOUT its `?artifact=` qualifier, silently describing the scanner's default artifact
    instead. So under a configured target, a bare PyPI purl IS the miss signal; the findings on that
    package describe a file the project may never install. Selection is PyPI-only, so other
    ecosystems are left NULL (not applicable), and with no target nothing is stamped at all
    (fail-open, exactly like the provenance stamp)."""
    if not target:
        return
    for row in conn.execute("SELECT purl FROM packages WHERE manifest_id=?", (manifest_id,)).fetchall():
        purl = row["purl"] or ""
        if not purl.startswith("pkg:pypi/"):
            continue
        conn.execute("UPDATE packages SET target_miss=? WHERE manifest_id=? AND purl=?",
                     (0 if "artifact=" in purl else 1, manifest_id, purl))


def _compute_provenance(packages: list, *, lock_sourced: bool) -> dict:
    """Return {purl -> {level, reason}} for ONE manifest's package set, using ONLY the plan's resolved
    graph (the same `build_reverse_deps` rule the report's dep-tree already uses to label a card
    "Direct dependency in <manifest>" vs "via <chain>"). No manifest parsing, no network.

    The graph edges are registry METADATA (optional extras, version-mismatched references), so this
    answers only the BINARY question "does anything in the scan claim this package?" — it must never
    be walked to name a fix-parent. A package no other package lists is a graph root == declared
    direct; anything with an inbound edge is transitive. Known residual: a declared package that some
    other package's optional-extra metadata also lists gets a parent and mis-labels `transitive` (errs
    SAFE — a fixable package loses the button, nothing unfixable gains one); the execution-side
    NO_CHANGES backstop catches the residue. Do NOT treat the stamp as ground truth.

    Levels: `lock` (lock-sourced scan — every pinned entry editable via its source manifest),
    `direct`/`transitive` (manifest-sourced, by inbound edges), `unknown` (report carries no graph
    at all — FAIL-OPEN so working flows never regress)."""
    reverse: "dict[str, list]" = {}
    graph_has_edges = False
    for p in packages:
        parent = (p.get("purl") or "").split("?")[0]
        for dep in (p.get("dependencies") or []):
            graph_has_edges = True
            reverse.setdefault(dep.split("?")[0], []).append(parent)
    out: dict = {}
    for p in packages:
        purl = p.get("purl") or ""
        base = purl.split("?")[0]
        if lock_sourced:
            out[purl] = {"level": "lock",
                         "reason": "lock-sourced scan: every pinned entry is editable via its source manifest"}
        elif not graph_has_edges:
            out[purl] = {"level": "unknown",
                         "reason": "the scan report carries no dependency graph; actionability cannot be proven"}
        elif reverse.get(base):
            out[purl] = {"level": "transitive",
                         "reason": "another package in the scan lists it as a dependency; not declared in the selected manifest"}
        else:
            out[purl] = {"level": "direct",
                         "reason": "no package in the scan lists it as a dependency"}
    return out


def _stamp_provenance_db(conn, manifest_id: str) -> None:
    """(Re)compute and store `packages.provenance` for every package in a manifest from the plan's own
    graph. Idempotent — called by `create` (fresh import) and `refresh-package` (a single-package
    re-scan can shift edges). Lock-sourced is KNOWN, not sniffed: the manifest's `source` column is set
    when the scan targeted a lock file (via `--source-manifest`); the fallback classifies the manifest
    `file` basename through the imported find-manifests lock table. No file contents are ever read."""
    src_row = conn.execute("SELECT file, source FROM manifests WHERE id=?", (manifest_id,)).fetchone()
    lock_sourced = bool(src_row and src_row["source"])
    if not lock_sourced and src_row:
        lock_sourced = Path((src_row["file"] or "")).name in _lock_basenames()
    rows = [{"purl": r["purl"], "dependencies": json.loads(r["dependencies"] or "[]")}
            for r in conn.execute(
                "SELECT purl, dependencies FROM packages WHERE manifest_id=?", (manifest_id,))]
    prov = _compute_provenance(rows, lock_sourced=lock_sourced)
    for purl, pv in prov.items():
        conn.execute("UPDATE packages SET provenance=? WHERE manifest_id=? AND purl=?",
                     (json.dumps(pv), manifest_id, purl))


def _component_resolve_structural(db_path: Path, cve: str) -> dict:
    """Report-structural component-check (no OSV, no network): a **read-only remediation aid** that
    names the transitive dependency to PIN for a rolled-up CVE the host upgrade can't clear, using ONLY
    the plan's resolved graph (packages.dependencies) + which node carries the CVE (findings).

    It deliberately does NOT decide "the vulnerable version is already out of the build" -- that is
    rl-protect's call, not ours: the scanner marks an inactive rolled-up finding with the `TRIAGED`
    exploit flag (the finding's embedded dependency was updated to a fixed version) and the report
    already treats it as closed. A CVE the scanner keeps flagged on a host by dependency RANGE is a
    real finding; whether it is reachable is the triager's reachability call. Reconstructing an
    "is the dep clean in the build" verdict here would resolve findings rl-protect intentionally kept.

    Two recommendations:
      affected -- a LEAF carrier (a no-dependency node that carries the CVE, so an unambiguous native
                  owner: nothing can roll UP into a leaf) is a transitive dependency of a host. That
                  leaf is the dependency to pin -- the fix VERSION comes from the explorer, not here.
      unknown  -- no such distinct vulnerable dependency; trust the scanner attribution / reachability.
    """
    conn = _open_db(db_path)
    carriers = sorted({r["purl"].split("?")[0] for r in conn.execute(
        "SELECT purl FROM findings WHERE id=? AND type='vulnerability'", (cve,))})
    deps_of: "dict[str, list]" = {}
    for r in conn.execute("SELECT purl, dependencies FROM packages"):
        deps_of[r["purl"].split("?")[0]] = [d.split("?")[0]
                                            for d in json.loads(r["dependencies"] or "[]")]
    conn.close()

    result = {"cve": cve, "host_purl": None, "recommendation": "unknown", "reason": "",
              "carriers": carriers, "fix_targets": [], "graph_matches": []}
    if not carriers:
        result["reason"] = "CVE not present in the plan"
        return result

    def _subtree(root: str) -> set:
        seen: "set[str]" = set()
        stack = list(deps_of.get(root, []))
        while stack:
            n = stack.pop()
            if n in seen:
                continue
            seen.add(n)
            stack.extend(deps_of.get(n, []))
        return seen

    # A LEAF carrier that is a (transitive) dependency of a host is the affected dependency to pin:
    # nothing rolls UP into a leaf, so a leaf carrying the CVE is genuinely vulnerable itself. A
    # non-leaf carrier is ambiguous (rollup host vs its own code) -> unknown, trust the scanner.
    all_sub = set().union(*(_subtree(c) for c in carriers))
    leaf_owners = sorted(n for n in carriers if not deps_of.get(n) and n in all_sub)
    if leaf_owners:
        result["recommendation"] = "affected"
        result["fix_targets"]   = [{"purl": n} for n in leaf_owners]
        result["graph_matches"] = [{"purl": n, "name": _parse_purl(n)[1],
                                    "version": _parse_purl(n)[2], "status": "vulnerable"}
                                   for n in leaf_owners]
        result["reason"] = ("the affected dependency is present in the resolved graph at a vulnerable "
                            "version; pin/upgrade it (fix version resolved by the explorer)")
        return result

    result["reason"] = ("no distinct vulnerable dependency to pin -- trust the scanner attribution "
                        "(rl-protect's TRIAGED clears an embedded-dep-updated finding; otherwise the "
                        "triager's reachability decides)")
    return result


def cmd_component_check(args) -> int:
    """Read-only remediation aid (report-structural, no OSV, no stamping): for a rolled-up CVE the host
    upgrade can't clear, name the transitive dependency to PIN.

      - affected : `fix_targets` names the vulnerable leaf dependency to pin (the fix version comes from
                   the explorer's version_options). A *transitive* fix -- the host is not upgraded.
      - unknown  : no distinct vulnerable dependency -- trust the scanner attribution; let the triager's
                   reachability decide, and honour rl-protect's own TRIAGED clearance where present.

    It never stamps a finding: whether a rolled-up vuln is inactive is rl-protect's call (TRIAGED) or a
    reachability determination, not something to synthesise across hosts.
    """
    result = _component_resolve_structural(Path(args.plan), args.cve)
    result["host_purl"] = args.purl
    print(json.dumps(result, indent=2))
    return 0


def cmd_actionability(args) -> int:
    """Read-only actionability lookup (for the Electron preflight and any caller that needs to know
    whether a package's Fix/Upgrade is eligible). Returns the stored provenance level and an `eligible`
    flag; a transitive package is not directly editable so it is ineligible, everything else fails open
    (direct/lock editable; unknown -> the NO_CHANGES backstop decides). `found:false` doubles as the
    staleness signal — a queued action naming a package no longer in the plan."""
    conn = _open_db(Path(args.plan))
    want = args.purl.split("?")[0]
    rows = [r for r in conn.execute("SELECT manifest_id, purl, provenance FROM packages")
            if r["purl"].split("?")[0] == want
            and (not args.manifest or r["manifest_id"] == args.manifest)]
    conn.close()
    if not rows:
        print(json.dumps({"ok": True, "found": False, "purl": args.purl, "eligible": False,
                          "reason": "package not in the plan (stale or removed)"}))
        return 0
    # A purl can appear under several manifests (monorepo) — direct in one, transitive in another. With
    # no --manifest to disambiguate, pick DETERMINISTICALLY and toward actionable: prefer an eligible row
    # (non-transitive) so the preflight doesn't refuse an action that IS editable somewhere; sort so the
    # choice is stable run-to-run. Only when EVERY row is transitive is the package ineligible.
    def _lvl(r):
        return (json.loads(r["provenance"] or "null") or {}).get("level", "unknown")
    rows.sort(key=lambda r: (_lvl(r) == "transitive", r["manifest_id"]))   # eligible first, then stable
    r = rows[0]
    prov = json.loads(r["provenance"] or "null") or {"level": "unknown", "reason": "no provenance recorded"}
    level = prov.get("level", "unknown")
    print(json.dumps({"ok": True, "found": True, "purl": r["purl"], "manifest_id": r["manifest_id"],
                      "level": level, "reason": prov.get("reason", ""),
                      "eligible": level != "transitive"}))
    return 0


def cmd_set_target(args) -> int:
    """Set the plan's scan target explicitly (the durable user override)."""
    try:
        target = parse_target(args.target_json, source="user")
    except ValueError as exc:
        print(f"Error: --target-json: {exc}", file=sys.stderr)
        return 2
    if not target:
        print("Error: --target-json is empty", file=sys.stderr)
        return 2
    conn = _open_db(Path(args.plan))
    recipe = _recipe_of(conn)
    previous = recipe.get("target")
    recipe["target"] = target
    conn.execute("INSERT OR REPLACE INTO plan_meta VALUES ('recipe', ?)", (json.dumps(recipe),))
    conn.commit()
    conn.close()
    # Deliberately no re-stamp of target_miss: the stored purls came from the PREVIOUS target's scan,
    # so re-deriving misses here would describe the old scan under the new target's name. A target
    # change requires a --reset re-scan; say so rather than leaving a half-updated plan.
    print(json.dumps({"ok": True, "target": target, "changed": previous != target,
                      "note": ("target recorded; re-scan with --reset to re-import against it "
                               "(the stored findings still describe the previous target's artifacts)")
                      if previous != target else "target unchanged"}))
    return 0


def cmd_target_flags(args) -> int:
    """Print a scan target as rl-protect flags -- what an agent pastes into its scan command.

    Two inputs, one implementation (so flag assembly can never drift between them): `--plan` for a
    re-scan that must resolve the same artifacts the plan was built from, and `--target-json` for the
    FIRST scan of a run, which happens before any plan exists (the assessor pipes
    `find-manifests.py detect-target` straight in). Empty output when there is no target."""
    if args.target_json:
        try:
            target = parse_target(args.target_json)
        except ValueError as exc:
            print(f"Error: --target-json: {exc}", file=sys.stderr)
            return 2
    elif args.plan:
        conn = _open_db(Path(args.plan))
        target = _recipe_of(conn).get("target")
        conn.close()
    else:
        print("Error: pass --plan or --target-json", file=sys.stderr)
        return 2
    flags = target_flags(target)
    if getattr(args, "json", False):
        print(json.dumps({"ok": True, "target": target, "flags": flags}))
    else:
        print(" ".join(flags))
    return 0


# ---------------------------------------------------------------------------
# create helpers
# ---------------------------------------------------------------------------

def _build_packages(packages_raw: list, manifest_id: str) -> list:
    packages = []
    for pkg in packages_raw:
        purl = pkg.get("purl", "")
        pkg_analysis = pkg.get("analysis", {})
        recommendation = pkg_analysis.get("recommendation", "APPROVE")
        assessment_cats = pkg_analysis.get("assessment", {})
        policy_violations = pkg_analysis.get("policy", {}).get("violations", {})

        findings: list = []

        for cve_id, cve_data in pkg_analysis.get("vulnerabilities", {}).items():
            score = float(cve_data.get("cvss", {}).get("baseScore", 0))
            exploit = cve_data.get("exploit", [])
            findings.append({
                "id": cve_id,
                "type": "vulnerability",
                "priority": _priority(exploit, score),
                "label": cve_data.get("summary", ""),
                "assessment": {
                    "status": "fail",
                    "cvss": {
                        "version": int(cve_data.get("cvss", {}).get("version", 3)),
                        "score":   round(score, 1),
                        "vector":  None,
                    },
                    "exploit": exploit,
                    "reachability": {
                        "state": "in_triage",
                        "justification": None,
                        "detail": "",
                        "call_sites": [],
                        "confidence": "heuristic",
                        "taint_path": [],
                    },
                },
                "triage": None,
                "remediation": None,
                "investigation": None,
            })

        for code, viol in policy_violations.items():
            gate = viol.get("status")                 # report policy-gate decision
            ftype = _violation_type(code)
            if ftype == "vulnerabilities":            # folded into CVE findings; never collected here
                continue
            tier = _code_risk_tier(code)              # catalogue assessment.status (inherent risk)
            # Collect gate violations (fail/warning) AND gate-passing checks that
            # still carry an inherent risk tier. Skip only pass-gate with no tier —
            # a passing policy that the catalogue does not flag is nothing to track.
            if gate not in ("fail", "warning") and tier is None:
                continue
            findings.append({
                "id": code,
                "type": ftype,
                "priority": VIOLATION_PRIORITY.get(ftype, 3),
                "label": viol.get("description", ""),
                "assessment": {
                    "status": gate,        # GATE: the policy-gate decision (pass/warning/fail)
                    "risk_tier": tier,     # TIER: catalogue assessment.status snapshot (or None)
                    "cvss": None,
                    "exploit": [],
                    "reachability": None,
                },
                "triage": None,
                "remediation": None,
                "investigation": None,
            })

        classifications = [
            {"result": c.get("result", ""), "status": c.get("status", ""), "hashes": dict(c.get("hashes") or [])}
            for c in (pkg_analysis.get("classifications") or [])
            if c.get("status") in ("Malicious", "Suspicious")
        ]

        overrides = []
        for cat, cat_data in assessment_cats.items():
            ov = cat_data.get("override")
            if ov:
                audit = ov.get("audit") or {}
                overrides.append({
                    "type": "assessment",
                    "category": cat,
                    "to_status": ov.get("to_status"),
                    "author": audit.get("author"),
                    "reason": audit.get("reason"),
                    "timestamp": audit.get("timestamp"),
                })
        for code, viol in policy_violations.items():
            ov = viol.get("override")
            if ov:
                audit = ov.get("audit") or {}
                overrides.append({
                    "type": "policy",
                    "id": code,
                    "to_status": ov.get("to_status"),
                    "author": audit.get("author"),
                    "reason": audit.get("reason"),
                    "timestamp": audit.get("timestamp"),
                })

        governance = [
            {"status": g.get("status", ""), "reason": g.get("reason", "")}
            for g in (pkg_analysis.get("policy", {}).get("governance") or [])
        ]

        policy_violations_raw = pkg_analysis.get("policy", {}).get("violations", {})
        policy_violations = {
            code: {
                "status":      v.get("status", "pass"),
                "description": v.get("description", ""),
                "violations":  v.get("violations", 0),
                "override":    v.get("override"),
            }
            for code, v in policy_violations_raw.items()
        }
        indicators = pkg_analysis.get("indicators") or []

        packages.append({
            "purl": purl,
            "manifest_id": manifest_id,
            "recommendation": recommendation,
            "effective_status": recommendation,
            "license": pkg.get("license", ""),
            "published": pkg.get("published"),
            "removed": pkg.get("removed") or False,
            "quarantined": pkg.get("quarantined") or False,
            "report_url": pkg_analysis.get("report", ""),
            # The distribution rl-protect actually assessed. Quoted verbatim by the report so a
            # target mismatch can state WHAT was scanned instead of inferring what exists upstream.
            "artifact": (pkg.get("artifact") or {}).get("name") or "",
            "dependencies": pkg_analysis.get("dependencies") or pkg.get("dependencies") or [],
            "governance": governance,
            "classifications": classifications,
            "overrides": overrides,
            "safe_assessment": assessment_cats,
            "policy_violations": policy_violations,
            "indicators": indicators,
            "findings": findings,
        })
    return packages


def _is_component_fixed(f: dict) -> bool:
    """A CVE cleared because the affected component resolves in the graph only at fixed
    versions (component-check -> not_affected / vulnerable_code_not_present): the vulnerable
    version isn't in the build, so the risk is genuinely resolved. Treat it as *closed* for
    the package badge, exactly like remediation resolved/accepted -- it must not hold the
    package at WARN. (Distinct from the other STRUCTURAL not_affected reasons -- component_not_present,
    vulnerable_code_not_in_execute_path -- which also close the badge via _is_not_reachable but render
    NOT REACHABLE/grey rather than FIXED/green; and distinct again from the UNPROVEN reason
    no_tainted_dataflow_to_sink, which does NOT close -- see _is_unproven_reachability. component_fixed
    is the stronger, genuinely-resolved subset.)"""
    r = (f.get("assessment") or {}).get("reachability") or {}
    return r.get("state") == "not_affected" and r.get("justification") == "vulnerable_code_not_present"


# not_affected justifications too WEAK to clear a package to APPROVE. opengrep taint analysis is
# INTRAPROCEDURAL, so its "no tainted dataflow reaches the sink" result cannot see a flow that
# crosses function boundaries -- absence of a hit is not proof. Such a finding therefore does NOT
# close the package; it stays a soft WARN residual (amber vulnerabilities SAFE card + "unproven --
# review" note) so the badge reflects that we could not actually prove non-reachability. Every OTHER
# not_affected reason is structural/graph-backed (package not imported, vulnerable code not called,
# fixed version already in the build) or taint_confirmed (a real hit backed it), and DOES clear.
_UNPROVEN_REACH_JUSTIFICATIONS = frozenset({"no_tainted_dataflow_to_sink"})


def _is_not_reachable(f: dict) -> bool:
    """A finding cleared as not_affected by a determination trustworthy enough to CLOSE the package
    badge (-> APPROVE): reachability not_affected with a *provable/structural or evidence-backed*
    justification -- package not imported (component_not_present), vulnerable code never called
    (vulnerable_code_not_in_execute_path), fixed version already in the build
    (vulnerable_code_not_present), an evidence-backed inline sanitizer, or a threat-model trust
    boundary. The report is app-centric: a genuinely unused/unreachable dependency has no attack
    surface, so it does not hold the package at WARN. EXCLUDES the *unproven* reasons
    (`_UNPROVEN_REACH_JUSTIFICATIONS` -- opengrep's intraprocedurally-blind no-dataflow result),
    which stay a soft WARN residual (see `_is_unproven_reachability`). Mirrored by
    `_summary_finding_active`; the render side caps the unproven residual at a warning-tier SAFE card
    so the badge and card agree. (`_is_component_fixed` is the stronger subset that also renders
    FIXED/green rather than merely NOT REACHABLE.)"""
    r = (f.get("assessment") or {}).get("reachability") or {}
    return r.get("state") == "not_affected" and r.get("justification") not in _UNPROVEN_REACH_JUSTIFICATIONS


def _is_unproven_reachability(f: dict) -> bool:
    """A not_affected verdict resting on an UNPROVEN reason (opengrep found no tainted dataflow to the
    sink, but taint analysis is intraprocedural, so a cross-function flow is invisible -- absence of a
    hit is not proof). It does NOT close the badge (see `_is_not_reachable`); it holds the package at a
    soft WARN residual and, on the report, renders an amber vulnerabilities SAFE card + an
    'unproven -- review' note, so the badge and card agree that non-reachability was not proven."""
    r = (f.get("assessment") or {}).get("reachability") or {}
    return r.get("state") == "not_affected" and r.get("justification") in _UNPROVEN_REACH_JUSTIFICATIONS


def _is_triaged_rollup(f: dict) -> bool:
    """rl-protect's pre-attributed transitive roll-up flag (`TRIAGED` in assessment.exploit): the CVE
    is surfaced (and REJECTs) on its SOURCE package, and hidden on THIS host across every report
    surface -- the CVE table, the SAFE cards, `_summary_finding_active`, and `_still_open_untriaged`
    all exclude it. So it must not hold this host's badge either: otherwise the host renders WARN with
    an empty card (no finding the user can see explains the warning). The exploitable->REJECT loop
    deliberately does NOT skip it -- when the source package is absent from the plan a TRIAGED +
    exploitable roll-up is the only signal of a real risk, so it still escalates (the F5 design call)."""
    return "TRIAGED" in ((f.get("assessment") or {}).get("exploit") or [])


def _gov_blocking_plan(pkg: dict) -> bool:
    """True if the package has an UNACCEPTED governance block (blocked, no acceptance overlay). The
    plan-side twin of make-report's `_gov_blocking`: governance is a supply-chain gate that wins the
    badge regardless of findings. `_compute_pkg_effective_status` / `_compute_summary` used to ignore
    it, so once triage cleared a gov-blocked package's CVEs the recompute dropped it to APPROVE while
    the report still rendered REJECT (and the export summary under-counted rejects)."""
    return any(g.get("status") == "blocked" and not g.get("acceptance")
               for g in (pkg.get("governance") or []))


def _still_open_untriaged(f: dict) -> bool:
    """A vulnerability finding that is genuinely still an OPEN question: untriaged (verdict None) AND
    not already closed by remediation (resolved/accepted_risk), by reachability (not_affected --
    reachability was determined, so it is no longer an open question), or by rl-protect's own TRIAGED
    roll-up flag. This is what the recompute fallback keys on. An untriaged-but-closed finding must
    NOT force the raw-recommendation fallback -- that over-reach is why component-check had to
    force-fill a verdict just so the badge could leave WARN, and it is also why an assessor-stamped
    not_affected/component_not_present package (verdict still None between the assess and triage
    stages) would otherwise render the raw REJECT while every card is green."""
    if f.get("type") != "vulnerability":
        return False
    if (f.get("triage") or {}).get("verdict") is not None:
        return False
    if (f.get("remediation") or {}).get("status") in ("resolved", "accepted_risk"):
        return False
    if _is_not_reachable(f):          # not_affected (any justification) -- incl. component_fixed
        return False
    if _is_triaged_rollup(f):
        return False
    return True


def _compute_pkg_effective_status(pkg: dict) -> str:
    """
    Derive post-triage package status (REJECT/WARN/APPROVE) from finding verdicts,
    reachability and remediation. An unaccepted governance block wins (REJECT). Otherwise
    falls back to the raw scan recommendation when an OPEN CVE finding is still untriaged.

    Closed findings (remediation accepted_risk / resolved) are no longer active risks:
    they neither escalate to REJECT (exploitable loop) nor hold the package at WARN. A
    not_affected (NOT REACHABLE) finding is likewise closed for the badge -- the report is
    about how the *application* works, and an unused/unreachable dependency has no attack
    surface, so it does not hold the package at WARN (see _is_not_reachable). It can still be
    NOT REACHABLE in the CVE row; only the badge relaxes.
    A NOT_CVE policy finding only pins the recommendation when its risk_tier is "fail";
    warning/informational policy residual is surfaced by the report's SAFE-residual
    badge instead, not by escalating effective_status here.
    """
    findings = pkg.get("findings", [])
    recommendation = pkg.get("recommendation", "APPROVE")
    if _gov_blocking_plan(pkg):
        return "REJECT"          # governance wins the badge, exactly like the report's _gov_blocking
    if not findings:
        return recommendation
    # Fall back to the raw recommendation only while a genuinely OPEN CVE is untriaged -- not for one
    # already closed by remediation / component-fix / TRIAGED (those must not pin the badge). NOTE the
    # finding dicts MUST carry `type`; the recompute path once omitted it, silently disabling this.
    if any(_still_open_untriaged(f) for f in findings):
        return recommendation
    for f in findings:
        verdict = (f.get("triage") or {}).get("verdict")
        if verdict not in ("CONFIRMED", "UPGRADED", "FIX_REVISED"):
            continue
        if (f.get("remediation") or {}).get("status") in ("resolved", "accepted_risk") or _is_component_fixed(f):
            continue  # fixed / risk-accepted / vulnerable version not in build — does not escalate
        if ((f.get("assessment") or {}).get("reachability") or {}).get("state") == "exploitable":
            return "REJECT"
    # CONFIRMED_MALWARE (investigated malware) and *severe* NOT_CVE policy findings
    # (fail risk tier) preserve the raw recommendation — they are not resolved by CVE
    # triage. Checked after the exploitable escalation above so CONFIRMED+exploitable
    # CVEs can still escalate a WARN package to REJECT. A NOT_CVE finding with a
    # warning/informational (or absent) risk tier does NOT pin the recommendation —
    # its lesser residual is reflected by the report's SAFE-residual badge instead.
    # Findings already handled (accepted_risk / resolved) never pin it.
    if any(
        (
            (f.get("triage") or {}).get("verdict") == "CONFIRMED_MALWARE"
            or (
                (f.get("triage") or {}).get("verdict") == "NOT_CVE"
                and (f.get("assessment") or {}).get("risk_tier") == "fail"
            )
        )
        and (f.get("remediation") or {}).get("status") not in ("accepted_risk", "resolved")
        for f in findings
    ):
        return recommendation
    for f in findings:
        verdict = (f.get("triage") or {}).get("verdict")
        if (f.get("remediation") or {}).get("status") in ("resolved", "accepted_risk") \
                or _is_not_reachable(f) or _is_triaged_rollup(f):
            # fixed / risk-accepted / not reachable in this app / roll-up surfaced on the source
            # package — none are an active risk on THIS host, so none hold it at WARN. (A TRIAGED
            # roll-up left holding WARN here rendered a phantom WARN badge with an empty card, since
            # every display surface hides it — the celery/redis/pytest-celery cases.)
            continue
        if verdict in ("CONFIRMED", "UPGRADED", "FIX_REVISED", "DOWNGRADED"):
            return "WARN"
    return "APPROVE"


_PKG_NOT_IMPORTED_JUSTIFICATION = "component_not_present"


def apply_installed_decisions_to_card(card: dict, installed_findings: list) -> dict:
    """Propagate the INSTALLED version's user decisions onto an alternate-version card so EVERY
    version is judged by the same rules -- otherwise a package we triaged to WARN shows its
    candidates as a raw scanner REJECT and the user can't compare them. This is the single source of
    truth for that transfer, called (a) when the explorer builds a card and (b) after any decision
    mutation (via _recompute_effective_statuses_db) so candidate cards never go stale -- i.e. every
    user decision applies to all versions equally and stays fresh. It mutates `card` in place and
    returns it. Idempotent.

    The transferred decisions are all version-independent or CVE-keyed, hence SOUND across versions:
      - component_not_present is PACKAGE-level: if the package isn't imported, no version's findings
        are reachable -> clears the whole candidate, including its brand-new CVEs.
      - same-id inheritance: a candidate finding for a CVE/code we already triaged or accepted on the
        installed version inherits that exact verdict + remediation (same id -> same code path / same
        risk decision -- covers reachability, acceptance and downgrade alike).
      - a resolved-by-upgrade merge row is left untouched (this very upgrade fixes it).
      - a genuinely-new finding with no installed match goes to `needs_triage`: function-level
        reachability can only be re-derived, not transferred, so it renders raw until triaged.
    Then the card's effective_status is recomputed from the transferred findings."""
    try:
        name = (card.get("purl") or "").split("/")[-1].split("@")[0]
    except Exception:
        name = ""
    not_imported = any(
        f.get("type") == "vulnerability"
        and ((f.get("assessment") or {}).get("reachability") or {}).get("justification")
        == _PKG_NOT_IMPORTED_JUSTIFICATION
        for f in installed_findings
    )
    by_id = {f.get("id"): f for f in installed_findings if f.get("id")}
    needs_triage: list = []
    for cf in card.get("findings", []):
        if cf.get("type") != "vulnerability":
            continue
        rem = cf.get("remediation") or {}
        if rem.get("action") == "upgrade" and rem.get("status") == "resolved":
            continue  # resolved-by-upgrade merge -- this upgrade fixes it, keep the FIXED stamp
        src = by_id.get(cf.get("id"))
        if src is not None:                                    # inherit our decision for the same CVE
            if src.get("triage") is not None:
                cf["triage"] = copy.deepcopy(src["triage"])
            if src.get("remediation") is not None:
                cf["remediation"] = copy.deepcopy(src["remediation"])
            src_reach = (src.get("assessment") or {}).get("reachability")
            if src_reach:
                cf.setdefault("assessment", {})["reachability"] = copy.deepcopy(src_reach)
        elif not_imported:                                     # package absent at every version
            cf.setdefault("assessment", {})["reachability"] = {
                "state": "not_affected", "justification": _PKG_NOT_IMPORTED_JUSTIFICATION,
                "confidence": "heuristic",
                "detail": f"{name} not imported in project source (propagated from the installed version)"}
        else:                                                  # no installed decision to inherit
            reach = (cf.get("assessment") or {}).get("reachability") or {}
            if reach.get("source") != "candidate_triage":      # keep a verdict triaged on THIS version
                needs_triage.append(cf.get("id"))              # genuinely new & unevaluated -> re-triage
    card["needs_triage"] = needs_triage
    card["effective_status"] = _compute_pkg_effective_status(card)
    return card


def _summary_finding_active(f: dict) -> bool:
    """Whether a finding still counts as an OPEN risk for the headline histogram — mirrors the
    report's _cve_active/_policy_active_for 'fixed' lens so the summary can't count a finding the
    per-package effective status already cleared (FALSE_POSITIVE / not-reachable / component-fixed /
    accepted / resolved). NOT_CVE stays active (a real policy residual)."""
    if (f.get("remediation") or {}).get("status") in ("accepted_risk", "resolved"):
        return False
    if (f.get("triage") or {}).get("verdict") == "FALSE_POSITIVE":
        return False
    a = f.get("assessment") or {}
    # Drop ALL not_affected (incl. the UNPROVEN no-dataflow residual) from the severity histogram,
    # mirroring the report's _cve_active tiles — a not-reachable CVE is not a live severity count.
    # The unproven residual's WARN is carried by effective_status (the recommendations rollup), not
    # by a severity bucket here, so the summary and the report tiles stay in lockstep.
    if (a.get("reachability") or {}).get("state") == "not_affected":
        return False
    if "TRIAGED" in (a.get("exploit") or []):
        return False
    return True


def _compute_summary(packages: list) -> dict:
    # Count from the reconciled *effective_status* (triage/remediation applied), not the raw scanner
    # recommendation, and gate the finding histogram on the active predicate — so the export headline
    # can't disagree with each package's own effective status (e.g. report REJECT + a lone
    # not-reachable CVE that the per-package status already relaxed to WARN).
    rec_counts = {"approve": 0, "warn": 0, "reject": 0}
    finding_counts = {"0": 0, "1": 0, "2": 0, "3": 0}
    overall = "APPROVE"
    for pkg in packages:
        # An unaccepted governance block is REJECT regardless of the stored effective_status -- the
        # plan side otherwise ignored governance, so a gov-blocked package whose CVEs were triaged
        # away recomputed to APPROVE and the summary under-counted rejects (a regression that
        # sharpened once this summary started trusting effective_status over the raw recommendation).
        if _gov_blocking_plan(pkg):
            status = "REJECT"
        else:
            status = pkg.get("effective_status") or pkg.get("recommendation", "APPROVE")
        active = [f for f in pkg.get("findings", []) if _summary_finding_active(f)]
        if status == "REJECT":
            rec_counts["reject"] += 1
            overall = "REJECT"
        # WARN badge, OR an APPROVE package that still carries active (open) findings — the headline
        # surfaces it as warn. Gating on `active` (not just "has findings") means a package whose
        # findings were all cleared by triage counts as approve, not a stale warn.
        elif status == "WARN" or active:
            rec_counts["warn"] += 1
            if overall == "APPROVE":
                overall = "WARN"
        else:
            rec_counts["approve"] += 1
        for f in active:
            p = str(f.get("priority", 3))
            if p in finding_counts:
                finding_counts[p] += 1
    return {
        "packages": len(packages),
        "recommendations": rec_counts,
        "findings": finding_counts,
        "overall": overall,
    }


# ---------------------------------------------------------------------------
# create
# ---------------------------------------------------------------------------

def cmd_create(args) -> int:
    # Validate the scan target before touching anything: a malformed/partial target must fail the
    # import outright rather than silently produce a plan scanned against the host's platform.
    try:
        cli_target = parse_target(getattr(args, "target_json", None))
    except ValueError as exc:
        print(f"Error: --target-json: {exc}", file=sys.stderr)
        return 2

    report_path = Path(args.report).resolve()
    report = _load_json(report_path)

    raw = report.get("analysis", {})
    scan_ts = raw.get("timestamp", _now_iso())
    packages_raw = raw.get("report", {}).get("packages", [])

    manifest_file = args.manifest or _detect_manifest(report_path.parent)
    manifest_id = args.manifest_id
    # The paired *source* manifest for a scanned lock file (e.g. pyproject.toml for a poetry.lock),
    # so the remediator knows what to edit before regenerating the lock. Informational — absent for
    # source-manifest scans, and the remediator can re-derive it via find-manifests source-of.
    source_manifest = getattr(args, "source_manifest", None)

    new_packages = _build_packages(packages_raw, manifest_id)
    # The report may now live under <project>/.rl-protect/reports/, so the plan can't be
    # placed beside it — walk up to the project root and use the canonical plan/ subfolder.
    project = layout.project_root(report_path) or report_path.parent
    db_path = layout.plan_db(project)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    # --reset: start fresh so a re-scan doesn't accumulate a prior scan's rows. plan.py create is
    # INSERT OR IGNORE keyed on (manifest_id, purl); with a new UUID per run an un-deleted plan keeps
    # the old scan's packages/findings alongside the new ones (duplicate manifests, stale data). Pass
    # --reset on the FIRST create of a run to clear it; later manifests in the same run merge in.
    # WAL sidecars are removed too so no stale pages survive.
    preserved_meta = {}
    carried_target = None
    if getattr(args, "reset", False):
        # --reset drops the whole plan DB. But the profile-derived globals (acceptance rules and
        # threat model) are shared across every manifest and are re-seeded ONLY when a --profile is
        # passed, via _sync_profile_meta. A no-profile reset re-scan would therefore silently wipe
        # the risk-acceptance policy the assessor still relies on. Carry those globals across the
        # reset when nothing will reload them; a --profile create reloads them itself.
        if db_path.exists():
            old = sqlite3.connect(str(db_path))
            try:
                if not args.profile:
                    for key in ("acceptance_rules", "threat_model"):
                        row = old.execute("SELECT value FROM plan_meta WHERE key=?", (key,)).fetchone()
                        if row and row[0] is not None:
                            preserved_meta[key] = row[0]
                # The scan target has NO other home (the scan profile is not an option), so a bare
                # --reset rebuild that doesn't re-supply one -- e.g. the threat-model re-triage path,
                # which rebuilds from cached reports -- would silently drop a user's target and
                # re-import against the default artifact. Carry it; a --target-json still wins.
                row = old.execute("SELECT value FROM plan_meta WHERE key='recipe'").fetchone()
                if row and row[0]:
                    carried_target = (json.loads(row[0]) or {}).get("target")
            except (sqlite3.Error, json.JSONDecodeError):
                preserved_meta = {}
                carried_target = None
            finally:
                old.close()
        for p in (db_path, db_path.with_name(db_path.name + "-wal"), db_path.with_name(db_path.name + "-shm")):
            p.unlink(missing_ok=True)

    conn = _init_db(db_path)
    for key, value in preserved_meta.items():
        conn.execute("INSERT OR REPLACE INTO plan_meta VALUES (?, ?)", (key, value))

    if not conn.execute("SELECT value FROM plan_meta WHERE key='project'").fetchone():
        conn.execute("INSERT INTO plan_meta VALUES ('project', ?)", (str(project),))
        conn.execute("INSERT INTO plan_meta VALUES ('schema_version', '2')")
        conn.execute("INSERT INTO plan_meta VALUES ('triaged_at', NULL)")
        conn.execute("INSERT INTO plan_meta VALUES ('remediated_at', NULL)")
        # The recipe lets a Suppress re-scan identically (it disables a policy, which only
        # the scanner can apply). Defaults match the assessor's default scan scope.
        recipe = {
            "check_deps": args.check_deps or "release",
            "transitive_depth": args.transitive_depth,
        }
        # Only present when a target was actually used, so an untargeted plan's recipe is unchanged
        # from before this feature (and every consumer reads it with .get("target")).
        if cli_target or carried_target:
            recipe["target"] = cli_target or carried_target
        conn.execute("INSERT INTO plan_meta VALUES ('recipe', ?)", (json.dumps(recipe),))

    conn.execute("INSERT OR IGNORE INTO manifests VALUES (?, ?, ?, ?, ?)",
                 (manifest_id, manifest_file, report_path.name, scan_ts, source_manifest))

    for pkg in new_packages:
        conn.execute("""
            INSERT OR IGNORE INTO packages
            (manifest_id, purl, recommendation, effective_status, license, published,
             removed, quarantined, report_url, dependencies, governance, classifications, overrides,
             safe_assessment, policy_violations, indicators, artifact)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            pkg["manifest_id"], pkg["purl"], pkg["recommendation"], pkg["effective_status"],
            pkg.get("license") or "", pkg.get("published"),
            int(pkg.get("removed") or False), int(pkg.get("quarantined") or False),
            pkg.get("report_url") or "",
            json.dumps(pkg.get("dependencies") or []),
            json.dumps(pkg.get("governance") or []),
            json.dumps(pkg.get("classifications") or []),
            json.dumps(pkg.get("overrides") or []),
            json.dumps(pkg.get("safe_assessment") or {}),
            json.dumps(pkg.get("policy_violations") or {}),
            json.dumps(pkg.get("indicators") or []),
            pkg.get("artifact") or "",
        ))
        for finding in pkg.get("findings", []):
            conn.execute("""
                INSERT OR IGNORE INTO findings
                (manifest_id, purl, id, type, priority, label, assessment, triage, remediation, investigation)
                VALUES (?,?,?,?,?,?,?,NULL,NULL,NULL)
            """, (
                pkg["manifest_id"], pkg["purl"], finding["id"], finding["type"],
                finding["priority"], finding["label"], json.dumps(finding["assessment"]),
            ))

    _annotate_transitive_sources(conn)
    _stamp_provenance_db(conn, manifest_id)  # actionability stamp (direct/transitive/lock/unknown)
    # Artifact-selection miss stamp. Read the target back from the recipe rather than using
    # cli_target: on a merge create (a later manifest of the same run) the recipe was written by the
    # first create, and that stored target is the one this scan actually ran under.
    _stamp_target_miss_db(conn, manifest_id, _recipe_of(conn).get("target"))

    # Record the profile actually used for the scan so the report generator and the
    # editor reference it directly instead of assuming a path on disk -- the user may
    # keep their profile elsewhere, use a named profile, or change it after the scan.
    # The scanner records name/info/file under analysis.profile; when the editable
    # profile path is passed we also store its location and a content snapshot.
    profile_meta = dict(raw.get("profile") or {})
    if args.profile:
        profile_path = Path(args.profile)
        if not profile_path.exists():
            print(f"Warning: profile not found: {profile_path}", file=sys.stderr)
        else:
            try:
                profile_doc = _load_json(profile_path)
                inner = profile_doc.get("rl-profile") or profile_doc
                profile_meta["path"] = str(profile_path)
                profile_meta["content"] = inner
                n_acc, has_tm = _sync_profile_meta(conn, inner)
                if n_acc:
                    print(f"Acceptance rules loaded from {profile_path}", file=sys.stderr)
                if has_tm:
                    print(f"Threat model loaded from {profile_path}", file=sys.stderr)
            except Exception as exc:
                print(f"Warning: could not load profile content: {exc}", file=sys.stderr)
    if profile_meta:
        conn.execute("INSERT OR REPLACE INTO plan_meta VALUES ('profile', ?)", (json.dumps(profile_meta),))
        print(f"Profile recorded: {profile_meta.get('name') or profile_meta.get('path') or '(unnamed)'}",
              file=sys.stderr)

    conn.commit()
    conn.close()

    print(f"Plan saved: {db_path}", file=sys.stderr)
    return 0


def cmd_refresh_package(args) -> int:
    """Re-scan ONE package (from a fresh single-purl rl-protect report) and merge it back into the
    plan -- the "Fetch again" action for a package whose scan came back unavailable (e.g. it
    was just published and the backend had not ingested it yet: "Package unavailable, check later").

    Preserves any triage / remediation / reachability we already recorded, keyed by finding id, so a
    retry never discards decisions. Prints a JSON result; exits non-zero when the re-scan still does
    not resolve the package (so the caller can surface "still unavailable, try later")."""
    db_path  = Path(args.plan)
    report   = _load_json(Path(args.report))
    raw_pkgs = report.get("analysis", {}).get("report", {}).get("packages", [])
    built    = _build_packages(raw_pkgs, args.manifest)
    want_base = args.purl.split("?")[0]
    new_pkg  = next((p for p in built if p["purl"].split("?")[0] == want_base), None)
    if new_pkg is None:
        print(json.dumps({"ok": False, "purl": args.purl,
                          "reason": "the re-scan did not resolve this package (still unavailable) -- try again later"}))
        return 1

    conn = _open_db(db_path)
    old_row = conn.execute(
        "SELECT purl FROM packages WHERE manifest_id=? AND (purl=? OR instr(purl,?)>0) LIMIT 1",
        (args.manifest, args.purl, want_base)).fetchone()
    if old_row is None:
        conn.close()
        print(json.dumps({"ok": False, "purl": args.purl, "reason": "package not found in plan"}))
        return 1
    old_purl = old_row["purl"]

    # Preserve our decisions on the existing findings, keyed by finding id (CVE / policy code).
    preserved = {}
    for r in conn.execute(
        "SELECT id, triage, remediation, assessment FROM findings WHERE manifest_id=? AND purl=?",
        (args.manifest, old_purl),
    ):
        preserved[r["id"]] = {
            "triage":       r["triage"],
            "remediation":  r["remediation"],
            "reachability": (json.loads(r["assessment"]).get("reachability") if r["assessment"] else None),
        }

    repo = (new_pkg.get("safe_assessment") or {}).get("repository") or {}
    still_unavailable = "unavailable" in (repo.get("label", "") or "").lower()
    new_purl = new_pkg["purl"]

    # Replace the package row and its findings (delete + insert, since create uses INSERT OR IGNORE).
    conn.execute("DELETE FROM findings WHERE manifest_id=? AND purl=?", (args.manifest, old_purl))
    conn.execute("DELETE FROM packages WHERE manifest_id=? AND purl=?", (args.manifest, old_purl))
    conn.execute("""
        INSERT INTO packages
        (manifest_id, purl, recommendation, effective_status, license, published,
         removed, quarantined, report_url, dependencies, governance, classifications, overrides,
         safe_assessment, policy_violations, indicators, artifact)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    """, (
        args.manifest, new_purl, new_pkg["recommendation"], new_pkg["effective_status"],
        new_pkg.get("license") or "", new_pkg.get("published"),
        int(new_pkg.get("removed") or False), int(new_pkg.get("quarantined") or False),
        new_pkg.get("report_url") or "",
        json.dumps(new_pkg.get("dependencies") or []),
        json.dumps(new_pkg.get("governance") or []),
        json.dumps(new_pkg.get("classifications") or []),
        json.dumps(new_pkg.get("overrides") or []),
        json.dumps(new_pkg.get("safe_assessment") or {}),
        json.dumps(new_pkg.get("policy_violations") or {}),
        json.dumps(new_pkg.get("indicators") or []),
        new_pkg.get("artifact") or "",
    ))
    carried = 0
    for f in new_pkg.get("findings", []):
        keep = preserved.get(f["id"])
        assessment = f["assessment"]
        triage = remediation = None
        if keep:
            if keep["reachability"]:
                assessment = {**assessment, "reachability": keep["reachability"]}
            triage, remediation = keep["triage"], keep["remediation"]
            if triage or remediation:
                carried += 1
        conn.execute("""
            INSERT INTO findings
            (manifest_id, purl, id, type, priority, label, assessment, triage, remediation, investigation)
            VALUES (?,?,?,?,?,?,?,?,?,NULL)
        """, (
            args.manifest, new_purl, f["id"], f["type"], f["priority"], f["label"],
            json.dumps(assessment), triage, remediation,
        ))
    _annotate_transitive_sources(conn)
    _stamp_provenance_db(conn, args.manifest)  # a re-scanned package can shift inbound edges
    _stamp_target_miss_db(conn, args.manifest, _recipe_of(conn).get("target"))
    conn.commit()
    conn.close()

    conn2 = _open_db(db_path)
    _recompute_effective_statuses_db(conn2, args.manifest, new_purl)
    conn2.commit()
    conn2.close()

    print(json.dumps({
        "ok": True, "available": not still_unavailable, "purl": new_purl,
        "recommendation": new_pkg["recommendation"], "findings": len(new_pkg.get("findings", [])),
        "decisions_carried": carried,
    }))
    return 0


def _annotate_transitive_sources(conn) -> None:
    """Mark findings whose CVE comes from a dependency.

    Two signals, evaluated in order:
    - Case A — plan cross-reference: same CVE appears on a package in the
      dependency list. Source is positively identified.
    - Case B — all-TRIAGED heuristic: every CVE finding on the package carries
      the TRIAGED exploit flag AND Case A did not fire. This means rl-protect
      attributed all findings to dependencies, but the source was not included
      in this scan (or appears only at greater transitive depth). When scanned
      deeper the source package's self-reference causes Case A to fire instead,
      so Case B is only a fallback for shallower scans.

    transitive_sources absent    → normal finding.
    transitive_sources = []      → dependency finding, source not in this plan.
    transitive_sources = [...]   → dependency finding, source identified.
    """
    # base purl (no artifact qualifier) -> set of CVE ids
    base_cves: dict[str, set] = {}
    for row in conn.execute("SELECT purl, id FROM findings"):
        base = row["purl"].split("?")[0]
        base_cves.setdefault(base, set()).add(row["id"])

    # full purl -> dependency list (dep purls have no artifact qualifier)
    pkg_deps: dict[str, list] = {}
    for row in conn.execute("SELECT purl, dependencies FROM packages"):
        pkg_deps[row["purl"]] = json.loads(row["dependencies"] or "[]")

    # Case A: per-finding cross-reference
    case_a: set[tuple] = set()
    updates = []
    for row in conn.execute("SELECT manifest_id, purl, id, assessment FROM findings"):
        assessment = json.loads(row["assessment"])
        deps    = pkg_deps.get(row["purl"], [])
        sources = [dep for dep in deps if row["id"] in base_cves.get(dep, set())]
        if sources:
            assessment["transitive_sources"] = sources
            updates.append((json.dumps(assessment), row["manifest_id"], row["purl"], row["id"]))
            case_a.add(row["purl"])

    # Case B: all CVEs on this package carry TRIAGED and Case A did not fire
    pkg_exploits: dict[str, list[set]] = {}
    for row in conn.execute("SELECT purl, id, assessment FROM findings WHERE type='vulnerability'"):
        exploit = json.loads(row["assessment"]).get("exploit") or []
        pkg_exploits.setdefault(row["purl"], []).append(set(exploit))

    for purl, exploit_sets in pkg_exploits.items():
        if purl in case_a:
            continue
        if all("TRIAGED" in flags for flags in exploit_sets):
            for row in conn.execute(
                "SELECT manifest_id, purl, id, assessment FROM findings WHERE purl=? AND type='vulnerability'",
                (purl,),
            ):
                assessment = json.loads(row["assessment"])
                if "transitive_sources" not in assessment:
                    assessment["transitive_sources"] = []
                    updates.append((json.dumps(assessment), row["manifest_id"], row["purl"], row["id"]))

    for new_assessment, manifest_id, purl, cve_id in updates:
        conn.execute(
            "UPDATE findings SET assessment=? WHERE manifest_id=? AND purl=? AND id=?",
            (new_assessment, manifest_id, purl, cve_id),
        )


# ---------------------------------------------------------------------------
# tasks
# ---------------------------------------------------------------------------

def cmd_tasks(args) -> int:
    db_path = Path(args.plan)
    conn = _open_db(db_path)

    policy_codes: set[str] = set()
    reachability_traces: list[dict] = []
    malware_checks: list[dict] = []
    non_cve_findings: list[dict] = []
    cve_count = 0

    for pkg_row in conn.execute("SELECT manifest_id, purl, classifications FROM packages"):
        classifications = json.loads(pkg_row["classifications"] or "[]")
        if classifications:
            malware_checks.append({
                "manifest_id": pkg_row["manifest_id"],
                "purl":        pkg_row["purl"],
                "name":        _pkg_name_from_purl(pkg_row["purl"]),
                "ecosystem":   _ecosystem_from_purl(pkg_row["purl"]),
            })

    for f_row in conn.execute("SELECT manifest_id, purl, id, type, priority, label, assessment FROM findings"):
        fid   = f_row["id"]
        ftype = f_row["type"]
        assessment = json.loads(f_row["assessment"])

        if ftype == "vulnerability":
            cve_count += 1
            exploit = assessment.get("exploit") or []
            if any(x in exploit for x in ("EXISTS", "MALWARE", "MANDATE")):
                reachability_traces.append({
                    "manifest_id": f_row["manifest_id"],
                    "purl":        f_row["purl"],
                    "cve":         fid,
                    "label":       f_row["label"],
                    "exploit":     exploit,
                    "cvss":        (assessment.get("cvss") or {}).get("score"),
                    "priority":    f_row["priority"],
                })
        elif ftype not in ("threats", "malware"):
            # threats/malware findings are owned by the investigator (CONFIRMED_MALWARE);
            # the assessor only marks policy/hardening codes NOT_CVE
            policy_codes.add(fid)
            non_cve_findings.append({
                "manifest_id": f_row["manifest_id"],
                "purl":        f_row["purl"],
                "id":          fid,
                "type":        ftype,
            })

    conn.close()

    all_policy  = sorted(policy_codes)
    all_reach   = reachability_traces
    all_malware = malware_checks
    all_non_cve = non_cve_findings

    limit  = args.limit
    offset = args.offset

    if limit is not None:
        end = offset + limit
        page_policy   = all_policy[offset:end]
        page_reach    = all_reach[offset:end]
        page_malware  = all_malware[offset:end]
        page_non_cve  = all_non_cve[offset:end]
        has_more = (
            len(all_policy)  > end or
            len(all_reach)   > end or
            len(all_malware) > end or
            len(all_non_cve) > end
        )
        out: dict = {
            "policy_lookups":           page_policy,
            "reachability_traces":      page_reach,
            "malware_installed_checks": page_malware,
            "non_cve_findings":         page_non_cve,
            "cve_count":                cve_count,
            "non_cve_count":            len(all_non_cve),
            "offset":                   offset,
            "limit":                    limit,
            "has_more":                 has_more,
        }
    else:
        out = {
            "policy_lookups":           all_policy,
            "reachability_traces":      all_reach,
            "malware_installed_checks": all_malware,
            "non_cve_findings":         all_non_cve,
            "cve_count":                cve_count,
            "non_cve_count":            len(all_non_cve),
        }

    print(json.dumps(out, indent=2))
    return 0


def cmd_stages(args) -> int:
    """Live pipeline-stage counts at PACKAGE granularity for the report's progress chips — a user
    asking to triage/remediate thinks in **packages**, not individual CVE rows. The SAME judgment
    `make-report._pkg_judgment_counts` bakes in at generation, but read fresh from the plan so the
    bridge can serve it mid-run (a triager/remediator commits verdicts in batches). A package needs
    judgment if it has any CVE/malware/threats finding; it's triaged when EVERY such finding has a
    verdict, closed when EVERY one is FALSE_POSITIVE or carries a remediation status. Cheap: group a
    few JSON columns by (manifest_id, purl)."""
    important = getattr(args, "scope", "all") == "important"
    conn = _open_db(Path(args.plan))
    by_pkg: dict = {}
    for row in conn.execute(
        "SELECT manifest_id, purl, priority, assessment, triage, remediation FROM findings "
        "WHERE type IN ('vulnerability','threats','malware')"
    ):
        # Skip findings rl-protect pre-attributed to an out-of-scan dependency (the TRIAGED exploit
        # flag): the triager never gives them a verdict by design, so they are not pending triage
        # WORK — counting them would stall the chip below 100% forever. Mirrors _pkg_judgment_counts.
        if "TRIAGED" in ((json.loads(row["assessment"] or "{}") or {}).get("exploit") or []):
            continue
        verdict    = (json.loads(row["triage"] or "{}") or {}).get("verdict")
        rem_status = (json.loads(row["remediation"] or "{}") or {}).get("status")
        st = by_pkg.setdefault((row["manifest_id"], row["purl"]),
                               {"triaged": True, "closed": True, "pending_important": False})
        if not verdict:
            st["triaged"] = False
            # an "important" run (priority 0/1) only touches these findings — track them separately so
            # `current` doesn't point at a priority 2/3 package the scoped run will never triage.
            if (row["priority"] if row["priority"] is not None else 9) <= 1:
                st["pending_important"] = True
        if not (verdict == "FALSE_POSITIVE" or rem_status):
            st["closed"] = False
    conn.close()
    total   = len(by_pkg)
    triaged = sum(1 for st in by_pkg.values() if st["triaged"])
    closed  = sum(1 for st in by_pkg.values() if st["closed"])
    # `current` = the package a run-stage agent is working on RIGHT NOW, derived (no agent needed):
    # the agent commits per package, so the first package still carrying pending work is the one in
    # flight. Full canonical purl (pkg:eco/name@version), minus the noisy ?artifact= wheel qualifier;
    # the report shows it as "Working on pkg:pypi/pylibmc@1.6.3". SCOPE-aware: an important-scoped run
    # (`--scope important`, priority 0/1 only) points at the first package with an untriaged priority
    # 0/1 finding (not the first untriaged package overall, which could be a priority 2/3 one the run
    # skips — that would look stuck). An `all` run uses the first untriaged package, then (once all are
    # triaged, i.e. remediation) the first un-closed one. Iteration order is the findings' DB order,
    # matching what `findings --untriaged` hands the agent.
    def _pending(st):
        return st["pending_important"] if important else not st["triaged"]

    current = ""
    for (_mid, purl), st in by_pkg.items():
        if _pending(st):
            current = purl.split("?")[0]
            break
    if not current and not important:
        for (_mid, purl), st in by_pkg.items():
            if not st["closed"]:
                current = purl.split("?")[0]
                break
    # The derivation above GUESSES from table order, and the guess is only right for an agent that
    # works in table order — true for the triager (it processes the findings list as handed), wrong
    # for the remediator, which picks its own order (ecosystem grouping, easy wins first, deferrals).
    # Live-observed: the ribbon read "Working on pkg:pypi/kubernetes@36.0.3" for a whole run while
    # the remediator demonstrably worked elsewhere. So the remediator REPORTS its position — the
    # working-on marker beside the plan (the stop-signal's twin, written at each package-loop start
    # via `plan.py working-on`) — and a report that names a still-open package OUTRANKS the guess.
    # A marker naming a closed/unknown package is stale (crash leftover, package just committed) and
    # is ignored; an important-scoped run never reads it (the marker is remediation's voice, and a
    # scoped triage run must not be relabeled by a dead remediation's leftovers).
    if not important:
        reported = _read_working_on(Path(args.plan))
        if reported:
            open_purls = {purl.split("?")[0] for (_mid, purl), st in by_pkg.items() if not st["closed"]}
            if reported in open_purls:
                current = reported
    print(json.dumps({"pkg_total": total, "pkg_triaged": triaged, "pkg_closed": closed, "current": current}))
    return 0


def _working_on_path(plan: Path) -> Path:
    # The remediator's position marker, beside the plan like the stop-signal. Same lifecycle
    # ownership: the drainer clears it before spawning an agent and after resolving the run, so a
    # stale marker can never relabel the next run; `cmd_stages` additionally ignores a marker whose
    # package is already closed, so even an uncleared leftover cannot point at finished work.
    return plan.parent / "working-on"


def _read_working_on(plan: Path):
    try:
        text = _working_on_path(plan).read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return text.split("?")[0] or None


def cmd_working_on(args) -> int:
    """Record (or clear) which package a run-stage agent is on RIGHT NOW. The report's ribbon shows
    it as "Working on <purl>"; without a marker the ribbon falls back to a table-order guess that is
    wrong whenever the agent works out of table order (the remediator always may). Written at each
    package-loop start, cleared when the run ends; the ?artifact= qualifier is stripped exactly like
    `stages` strips it, so the two can never disagree on identity."""
    path = _working_on_path(Path(args.plan))
    if args.clear:
        path.unlink(missing_ok=True)
        return 0
    purl = (args.purl or "").split("?")[0].strip()
    if not purl:
        print("working-on needs --purl (or --clear)", file=sys.stderr)
        return 2
    tmp = path.with_suffix(".tmp")
    tmp.write_text(purl + "\n", encoding="utf-8")
    os.replace(tmp, path)   # atomic: a /stages poll never reads a half-written marker
    return 0


# ---------------------------------------------------------------------------
# assess
# ---------------------------------------------------------------------------

def _validate_taint_path(steps):
    """Validate a taint_path value (a dataflow trace). Returns an error string, or None if valid.
    Each step must be an object with exactly role/file/line/label; role in _TAINT_STEP_ROLES,
    file a non-empty string, line a positive int, label a string."""
    if not isinstance(steps, list):
        return "taint_path must be a list"
    for i, step in enumerate(steps):
        if not isinstance(step, dict):
            return f"taint_path[{i}] must be an object"
        extra = set(step) - {"role", "file", "line", "label"}
        if extra:
            return f"taint_path[{i}] has unexpected keys: {sorted(extra)}"
        if step.get("role") not in _TAINT_STEP_ROLES:
            return f"taint_path[{i}].role must be one of {sorted(_TAINT_STEP_ROLES)}"
        if not isinstance(step.get("file"), str) or not step["file"]:
            return f"taint_path[{i}].file must be a non-empty string"
        line = step.get("line")
        if not isinstance(line, int) or isinstance(line, bool) or line <= 0:
            return f"taint_path[{i}].line must be a positive integer"
        if not isinstance(step.get("label"), str):
            return f"taint_path[{i}].label must be a string"
    return None


def _parse_taint_steps(raw_steps):
    """Parse repeatable --taint-step 'ROLE:FILE:LINE:LABEL' CLI strings into taint_path step
    objects. Splits on ':' with maxsplit=3 so LABEL may itself contain colons. Returns
    (steps, error): error is a string on the first malformed entry, else None."""
    steps = []
    for raw in raw_steps:
        parts = raw.split(":", 3)
        if len(parts) < 3:
            return [], f"--taint-step {raw!r} must be ROLE:FILE:LINE[:LABEL]"
        role, file, line_s = parts[0], parts[1], parts[2]
        label = parts[3] if len(parts) == 4 else ""
        if role not in _TAINT_STEP_ROLES:
            return [], f"--taint-step {raw!r}: role must be one of {sorted(_TAINT_STEP_ROLES)}"
        try:
            line = int(line_s)
        except ValueError:
            return [], f"--taint-step {raw!r}: line must be an integer"
        steps.append({"role": role, "file": file, "line": line, "label": label})
    err = _validate_taint_path(steps)
    return (steps, err) if err else (steps, None)


def cmd_assess(args) -> int:
    if args.state not in REACHABILITY_STATES:
        print(f"Error: invalid --state '{args.state}' — must be one of: {sorted(REACHABILITY_STATES)}", file=sys.stderr)
        sys.exit(1)
    if args.state == "not_affected" and not args.justification:
        print("Error: --justification is required when --state is not_affected", file=sys.stderr)
        sys.exit(1)
    if args.justification and args.justification not in REACHABILITY_JUSTIFICATIONS:
        print(
            f"Error: invalid --justification '{args.justification}' — must be one of: {sorted(REACHABILITY_JUSTIFICATIONS)}",
            file=sys.stderr,
        )
        sys.exit(1)
    for site in (args.call_site or []):
        if "," in site:
            print(
                f"Error: --call-site {site!r} contains a comma — pass one --call-site flag per location, not a CSV list",
                file=sys.stderr,
            )
            sys.exit(1)
    if args.confidence not in REACHABILITY_CONFIDENCE:
        print(f"Error: invalid --confidence '{args.confidence}' — must be one of: {sorted(REACHABILITY_CONFIDENCE)}", file=sys.stderr)
        sys.exit(1)
    taint_path, err = _parse_taint_steps(args.taint_step or [])
    if err:
        print(f"Error: {err}", file=sys.stderr)
        sys.exit(1)

    db_path = Path(args.plan)
    conn    = _open_db(db_path)
    row     = _get_finding_row(conn, args.manifest, args.purl, args.cve)

    assessment = json.loads(row["assessment"])
    # component_fixed is a graph fact (the vulnerable version isn't installed) and the strongest
    # resolution — never let a later not_affected/component_not_present or in_triage pass weaken it.
    # An exploitable signal is still allowed through (never hide a real exploit).
    if _reach_is_component_fixed(assessment.get("reachability")) and args.state != "exploitable":
        conn.close()
        print(f"Assessment preserved (component_fixed): {args.cve} in {args.purl}", file=sys.stderr)
        return 0
    assessment["reachability"] = {
        "state":         args.state,
        "justification": args.justification,
        "detail":        args.detail or "",
        "call_sites":    args.call_site or [],
        "confidence":    args.confidence,
        "taint_path":    taint_path,
    }
    # Keep the *triage* record consistent with the refined reachability, so the report's ASSESSMENT
    # row (which renders triage.notes, NOT assessment.notes) can never contradict the REACHABILITY
    # row. assess is the reachability authority, so it owns these derived triage fields -- otherwise
    # a fast-bucket note like "conservatively left exploitable" survives a not_affected re-assessment
    # and reads as stale. Two syncs, both atomic with the reachability write:
    #   * --notes updates triage.notes (the DISPLAYED note): the caller passes reasoning that matches
    #     the new verdict, replacing any stale note in one call. (Older code wrote assessment.notes,
    #     an unrendered field -- so --notes never reached the report; it now targets triage.notes.)
    #   * a not_affected (not-reachable) verdict applies the documented "not_affected -> DOWNGRADED"
    #     severity rule when the finding is already triaged and severity was left UNCHANGED, so the
    #     severity badge/text can't drift from the reachability. It never fabricates a verdict for an
    #     untriaged finding, nor overrides an explicit UPGRADED/DOWNGRADED.
    triage = json.loads(row["triage"]) if row["triage"] else {}
    triage_changed = False
    if args.notes is not None:
        triage["notes"] = args.notes
        triage_changed = True
    if (args.state == "not_affected" and triage.get("verdict")
            and triage.get("severity_adjustment", "UNCHANGED") == "UNCHANGED"):
        triage["severity_adjustment"] = "DOWNGRADED"
        triage_changed = True

    if triage_changed:
        conn.execute(
            "UPDATE findings SET assessment=?, triage=? WHERE manifest_id=? AND purl=? AND id=?",
            (json.dumps(assessment), json.dumps(triage), args.manifest, row["purl"], args.cve),
        )
    else:
        conn.execute(
            "UPDATE findings SET assessment=? WHERE manifest_id=? AND purl=? AND id=?",
            (json.dumps(assessment), args.manifest, row["purl"], args.cve),
        )
    # Reachability drives the package badge (an exploitable CVE escalates to REJECT; clearing it to
    # not_affected must relax that) -- so recompute effective_status here, exactly like triage/remediate.
    # Without this, a standalone assess (verdict unchanged) leaves a stale REJECT on the package.
    _recompute_effective_statuses_db(conn, args.manifest, row["purl"])
    # assess is the reachability authority, so carry this reachability onto the CVE's transitive rollup
    # hosts too (the triage-verdict twin doesn't, and the badge reads assessment.reachability) -- else a
    # host stays in_triage / WARN while its source reads not_affected. Recompute each host's badge.
    for m_id, p in _propagate_reachability_to_hosts(conn, args.cve, row["purl"]):
        _recompute_effective_statuses_db(conn, m_id, p)
        print(f"Reachability propagated: {args.cve} → {p}", file=sys.stderr)
    conn.commit()
    conn.close()
    print(f"Assessment updated: {args.cve} in {args.purl}", file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------
# batch helpers
# ---------------------------------------------------------------------------

def _load_batch_data(args) -> list:
    """Load a JSON array from --data (inline string) or --data-file (file path)."""
    if not getattr(args, "data_file", None) and not getattr(args, "data", None):
        print("Error: one of --data or --data-file is required", file=sys.stderr)
        sys.exit(1)
    if getattr(args, "data_file", None):
        try:
            raw = Path(args.data_file).read_text(encoding="utf-8")
        except OSError as exc:
            print(f"Error: cannot read --data-file: {exc}", file=sys.stderr)
            sys.exit(1)
    else:
        raw = args.data
    try:
        entries = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"Error: invalid JSON in batch data: {exc}", file=sys.stderr)
        sys.exit(1)
    if not isinstance(entries, list):
        print("Error: batch data must be a JSON array", file=sys.stderr)
        sys.exit(1)
    return entries


# ---------------------------------------------------------------------------
# assess-batch
# ---------------------------------------------------------------------------

def cmd_assess_batch(args) -> int:
    db_path = Path(args.plan)
    entries = _load_batch_data(args)

    conn    = _open_db(db_path)
    updated = 0
    preserved = 0
    touched = set()
    assessed = []   # (cve, src_purl) written this batch -- reachability propagated to hosts after the loop
    for entry in entries:
        manifest_id = entry.get("manifest_id", "")
        if not manifest_id:
            print("Error: each assess-batch entry must include 'manifest_id'", file=sys.stderr)
            sys.exit(1)
        purl        = entry.get("purl", "")
        cve         = entry.get("cve", "")
        data        = entry.get("assessment", {})
        state       = data.get("state", "")
        justification = data.get("justification")
        detail      = data.get("detail", "")
        call_sites  = data.get("call_sites", [])
        confidence  = data.get("confidence", "heuristic")
        taint_path  = data.get("taint_path", [])

        if state not in REACHABILITY_STATES:
            print(f"Error: invalid state '{state}' for {cve} — must be one of: {sorted(REACHABILITY_STATES)}", file=sys.stderr)
            sys.exit(1)
        if state == "not_affected" and not justification:
            print(f"Error: --justification required when state is not_affected (finding {cve})", file=sys.stderr)
            sys.exit(1)
        if justification and justification not in REACHABILITY_JUSTIFICATIONS:
            print(f"Error: invalid justification '{justification}' for {cve}", file=sys.stderr)
            sys.exit(1)
        if confidence not in REACHABILITY_CONFIDENCE:
            print(f"Error: invalid confidence '{confidence}' for {cve} — must be one of: {sorted(REACHABILITY_CONFIDENCE)}", file=sys.stderr)
            sys.exit(1)
        tp_err = _validate_taint_path(taint_path)
        if tp_err:
            print(f"Error: {tp_err} (finding {cve})", file=sys.stderr)
            sys.exit(1)

        row        = _get_finding_row(conn, manifest_id, purl, cve)
        assessment = json.loads(row["assessment"])
        # Preserve component_fixed (graph fact / strongest resolution) against a weaker downgrade;
        # an exploitable signal still gets through. Mirrors cmd_assess.
        if _reach_is_component_fixed(assessment.get("reachability")) and state != "exploitable":
            preserved += 1
            continue
        assessment["reachability"] = {
            "state":         state,
            "justification": justification,
            "detail":        detail,
            "call_sites":    call_sites,
            "confidence":    confidence,
            "taint_path":    taint_path,
        }

        # Mirror cmd_assess: keep the TRIAGE record (which the report renders as the ASSESSMENT row)
        # consistent with the refined reachability, so the two sibling commands honor the same
        # "assess owns the derived triage fields" contract. An optional per-entry "notes" updates
        # triage.notes; a not_affected verdict applies the documented "not_affected -> DOWNGRADED"
        # severity rule for an already-triaged finding (never fabricates a verdict for an untriaged one).
        triage = json.loads(row["triage"]) if row["triage"] else {}
        triage_changed = False
        note = data.get("notes")
        if note is not None:
            triage["notes"] = note
            triage_changed = True
        if (state == "not_affected" and triage.get("verdict")
                and triage.get("severity_adjustment", "UNCHANGED") == "UNCHANGED"):
            triage["severity_adjustment"] = "DOWNGRADED"
            triage_changed = True

        if triage_changed:
            conn.execute(
                "UPDATE findings SET assessment=?, triage=? WHERE manifest_id=? AND purl=? AND id=?",
                (json.dumps(assessment), json.dumps(triage), manifest_id, row["purl"], cve),
            )
        else:
            conn.execute(
                "UPDATE findings SET assessment=? WHERE manifest_id=? AND purl=? AND id=?",
                (json.dumps(assessment), manifest_id, row["purl"], cve),
            )
        touched.add((manifest_id, row["purl"]))
        assessed.append((cve, row["purl"]))
        updated += 1

    # Carry each assessed source's reachability onto the CVE's transitive rollup hosts (assess is the
    # reachability authority; the badge reads assessment.reachability). Run AFTER the whole loop so a
    # host directly assessed later in the same batch can't clobber a propagated verdict -- worst-source
    # -wins in _propagate_reachability_to_hosts then fills only the still-weaker (in_triage) hosts.
    for cve, src_purl in assessed:
        for m_id, p in _propagate_reachability_to_hosts(conn, cve, src_purl):
            touched.add((m_id, p))
    # Reachability drives the package badge, so recompute effective_status for every touched package
    # (same as triage-batch) -- a standalone assess must not leave a stale REJECT/WARN.
    for m_id, p in touched:
        _recompute_effective_statuses_db(conn, m_id, p)
    conn.commit()
    conn.close()
    msg = f"assess-batch: updated {updated} finding(s)"
    if preserved:
        msg += f"; preserved {preserved} component_fixed finding(s)"
    print(msg, file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------
# investigate
# ---------------------------------------------------------------------------

def _parse_infected_files(items):
    """Parse --infected-file values into {path, sha256} dicts (or a bare-path string when no hash is
    available, per the agent's non-sha256-algorithm case). Malformed input is REJECTED with a
    ValueError rather than stored: a serialized dict/JSON object (an easy investigator mistake that
    the report would otherwise render verbatim) or a broken sha256 suffix. So bad data never reaches
    the plan in the first place."""
    out = []
    for item in (items or []):
        m = re.match(r'^(.*)\|sha256:([0-9a-f]{64})$', item, re.DOTALL)
        if m:
            out.append({"path": m.group(1), "sha256": m.group(2)})
            continue
        if item.strip()[:1] in "{[":
            raise ValueError(
                f"--infected-file {item!r} looks like a serialized object -- pass the "
                "'path|sha256:hash' format (one flag per file), or a bare path when no sha256 is available")
        if "|sha256:" in item:
            raise ValueError(
                f"--infected-file {item!r} has a malformed sha256 -- expected 'path|sha256:<64 hex chars>'")
        out.append(item)   # bare path (no hash available)
    return out


def cmd_investigate(args) -> int:
    for site in (args.call_site or []):
        if "," in site:
            print(
                f"Error: --call-site {site!r} contains a comma — pass one --call-site flag per location, not a CSV list",
                file=sys.stderr,
            )
            sys.exit(1)
    for ind in (args.indicator or []):
        if ind not in MALWARE_INDICATORS:
            print(
                f"Error: unknown indicator {ind!r} — valid: {sorted(MALWARE_INDICATORS)}",
                file=sys.stderr,
            )
            sys.exit(1)

    db_path = Path(args.plan)
    conn    = _open_db(db_path)
    row     = _get_finding_row(conn, args.manifest, args.purl, args.cve)

    try:
        infected_files = _parse_infected_files(args.infected_file)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    investigation = {
        "investigated_at": _now_iso(),
        "infected_files":  infected_files,
        "call_sites":      args.call_site or [],
        "indicators":      args.indicator or [],
        "exposure":        args.exposure or "",
        "notes":           args.notes or "",
    }

    conn.execute(
        "UPDATE findings SET investigation=? WHERE manifest_id=? AND purl=? AND id=?",
        (json.dumps(investigation), args.manifest, row["purl"], args.cve),
    )
    conn.commit()
    conn.close()
    print(f"Investigation recorded: {args.cve} in {args.purl}", file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------
# triage
# ---------------------------------------------------------------------------

def _triage_severity_rank(triage: "dict | None") -> int:
    """Rank a triage verdict by how much residual risk it leaves, so a rollup host reachable from
    MULTIPLE sources takes the WORST source (order-independent) rather than whichever verdict
    happened to propagate last. Higher = more severe. `None` (untriaged) sorts below every real
    verdict so a host's first propagated verdict always lands.

    The triage column carries `severity_adjustment` (UNCHANGED = reachable/kept, DOWNGRADED = not
    reachable) and, when present, a `reachability.state` — both are consulted."""
    if not triage:
        return -1
    verdict = (triage.get("verdict") or "").upper()
    if verdict in ("FALSE_POSITIVE", "NOT_CVE"):
        return 0
    reach = ((triage.get("reachability") or {}).get("state") or "").lower()
    sev = (triage.get("severity_adjustment") or "").upper()
    if reach == "exploitable" or sev == "UNCHANGED":
        return 3
    if reach == "not_affected" or sev == "DOWNGRADED":
        return 1
    return 2   # CONFIRMED, reachability not yet determined


def _propagate_triage_to_hosts(conn, cve: str, src_purl: str, triage_json: str) -> "list[tuple[str, str]]":
    """Copy a triage verdict to every transitive HOST finding for the same CVE — a finding on a
    *different* package whose `assessment.transitive_sources` lists `src_purl` (rl-protect rolls a
    transitive CVE up to the host; triaging the source must carry to the host). Returns the list of
    (manifest_id, purl) hosts updated so the caller recomputes their effective_status. Shared by
    cmd_triage AND cmd_triage_batch so batch triage propagates identically to single triage.

    **Worst-source-wins.** A host reachable from several sources (e.g. certifi rolled up via BOTH
    httpx and requests) must reflect its MOST-severe source, not whichever was triaged last. So a
    source verdict only overwrites the host when it is strictly more severe than what the host
    already carries — making the outcome order-independent and never downgrading an exploitable
    host to a benign sibling's verdict."""
    src_base = src_purl.split("?")[0]
    incoming_rank = _triage_severity_rank(json.loads(triage_json) if triage_json else None)
    hosts = []
    for host_row in conn.execute(
        "SELECT manifest_id, purl, assessment, triage FROM findings WHERE id=? AND purl!=?",
        (cve, src_purl),
    ).fetchall():
        host_sources = (json.loads(host_row["assessment"]).get("transitive_sources") or [])
        if not any(s.split("?")[0] == src_base for s in host_sources):
            continue
        cur_rank = _triage_severity_rank(json.loads(host_row["triage"]) if host_row["triage"] else None)
        if incoming_rank <= cur_rank:
            continue   # host already carries an equal-or-worse verdict — keep it
        conn.execute(
            "UPDATE findings SET triage=? WHERE manifest_id=? AND purl=? AND id=?",
            (triage_json, host_row["manifest_id"], host_row["purl"], cve),
        )
        hosts.append((host_row["manifest_id"], host_row["purl"]))
    return hosts


def _reach_severity_rank(state: "str | None") -> int:
    """Rank a reachability STATE by residual risk, for worst-source-wins propagation of reachability
    onto rollup hosts. exploitable = worst; not_affected = resolved; in_triage / None / unknown =
    undetermined, sorting below every real verdict so a host's first real reachability always lands.
    Distinct from `_triage_severity_rank`, which ranks the triage VERDICT (severity_adjustment)."""
    s = (state or "").lower()
    if s == "exploitable":
        return 2
    if s == "not_affected":
        return 1
    return -1   # in_triage / None / unknown -- undetermined


def _propagate_reachability_to_hosts(conn, cve: str, src_purl: str) -> "list[tuple[str, str]]":
    """Copy a source finding's `assessment.reachability` onto every transitive HOST finding of the
    same CVE (a different package whose `assessment.transitive_sources` lists `src_purl`). This is the
    reachability twin of `_propagate_triage_to_hosts`: that helper carries only the `triage` column
    (the verdict), but the package badge / effective_status read `assessment.reachability` (via
    `_is_not_reachable`), so without this a rollup host is left `in_triage` and held at WARN even
    though its propagated verdict says not-reachable (the CVE row shows NOT REACHABLE while the badge
    shows WARN -- the exact split this closes). A CVE-global carry, like the triage propagation twin.

    **Worst-source-wins, order-independent** (same guard as the triage twin): overwrite a host only
    when the source's reachability is strictly MORE severe than what the host already carries, and
    never weaken a host's own `exploitable` or `component_fixed` (a graph fact). So an exploitable
    source escalates a benign host, a not_affected source clears an undetermined (`in_triage`) host,
    and neither can downgrade a host already reachable. A `source:` marker records the provenance."""
    src_row = conn.execute(
        "SELECT assessment FROM findings WHERE id=? AND purl=?", (cve, src_purl),
    ).fetchone()
    if not src_row:
        return []
    src_reach = (json.loads(src_row["assessment"]).get("reachability") or {})
    src_state = src_reach.get("state")
    if not src_state or src_state == "in_triage":
        return []                       # source itself undetermined -- nothing to propagate yet
    incoming_rank = _reach_severity_rank(src_state)
    src_base = src_purl.split("?")[0]
    hosts = []
    for host_row in conn.execute(
        "SELECT manifest_id, purl, assessment FROM findings WHERE id=? AND purl!=?",
        (cve, src_purl),
    ).fetchall():
        host_assess   = json.loads(host_row["assessment"])
        host_sources  = host_assess.get("transitive_sources") or []
        if not any(s.split("?")[0] == src_base for s in host_sources):
            continue
        host_reach = host_assess.get("reachability") or {}
        if _reach_is_component_fixed(host_reach):
            continue                    # never weaken the strongest, graph-backed resolution
        if _reach_severity_rank(host_reach.get("state")) >= incoming_rank:
            continue                    # host already carries an equal-or-worse reachability
        propagated = dict(src_reach)
        propagated["source"] = src_base   # provenance: reachability inherited from this source
        host_assess["reachability"] = propagated
        conn.execute(
            "UPDATE findings SET assessment=? WHERE manifest_id=? AND purl=? AND id=?",
            (json.dumps(host_assess), host_row["manifest_id"], host_row["purl"], cve),
        )
        hosts.append((host_row["manifest_id"], host_row["purl"]))
    return hosts


def _propagate_acceptance_to_hosts(conn, cve: str, src_purl: str, remediation_json) -> "list[tuple[str, str]]":
    """The remediation twin of _propagate_triage_to_hosts: a risk-acceptance applied to a CVE at its
    SOURCE package is CVE-GLOBAL -- it accepts the CVE everywhere rl-protect rolled it up. Copy the
    acceptance to every transitive HOST finding for the same CVE (a *different* package whose
    assessment.transitive_sources lists src_purl), so a rollup host is never left counted/badged
    active while its source is accepted (the class of bug where the dashboard tiles + host badge
    disagreed with the accepted source card). Pass remediation_json=None to CLEAR (the revert path).

    Conservative: on accept it only writes hosts with no remediation yet (or already accepted_risk),
    never clobbering an independent host remediation; on clear it only touches hosts we accepted.
    Returns the (manifest_id, purl) hosts updated so the caller recomputes their effective_status."""
    src_base = src_purl.split("?")[0]
    hosts = []
    for host_row in conn.execute(
        "SELECT manifest_id, purl, assessment, remediation FROM findings WHERE id=? AND purl!=?",
        (cve, src_purl),
    ).fetchall():
        host_sources = (json.loads(host_row["assessment"]).get("transitive_sources") or [])
        if not any(s.split("?")[0] == src_base for s in host_sources):
            continue
        cur = json.loads(host_row["remediation"]) if host_row["remediation"] else None
        if remediation_json is None:                       # clear (revert): only hosts we accepted
            if not cur or cur.get("status") != "accepted_risk":
                continue
        elif cur and cur.get("status") != "accepted_risk":  # accept: don't clobber an independent rem
            continue
        conn.execute(
            "UPDATE findings SET remediation=? WHERE manifest_id=? AND purl=? AND id=?",
            (remediation_json, host_row["manifest_id"], host_row["purl"], cve),
        )
        hosts.append((host_row["manifest_id"], host_row["purl"]))
    return hosts


def cmd_triage(args) -> int:
    data: dict = {
        "verdict":             args.verdict,
        "severity_adjustment": args.severity_adjustment,
    }

    if args.cvss_score is not None:
        data["cvss"] = {
            "version": args.cvss_version,
            "score":   args.cvss_score,
            "vector":  args.cvss_vector,
        }
    if args.epss_score is not None:
        data["epss"] = {
            "score":      args.epss_score,
            "percentile": args.epss_percentile,
        }
    if args.exploit:
        data["exploit"] = args.exploit
    if args.affected_range is not None:
        ar = args.affected_range
        first_token = ar.split()[0] if ar.split() else ""
        # Reject a leading package name (e.g. "certifi >= 1.0") while still allowing
        # v-prefixed versions like "v1.2.3". Operator-led tokens (>=, <, ~, ^, =) are
        # not alphabetic, so they pass the isalpha gate untouched.
        if first_token and first_token[0].isalpha() and not re.match(r"[vV]\d", first_token):
            print(
                f"Error: --affected-range must be a version expression only (e.g. '>= 2021.5.30, < 2024.7.4') — "
                f"got {ar!r}. Do not include package names.",
                file=sys.stderr,
            )
            sys.exit(1)
        data["affected_range"] = ar
    if args.fix_version is not None:
        fv = args.fix_version
        if " " in fv:
            print(
                f"Error: --fix-version must be a bare version string (e.g. '2024.7.4') — "
                f"got {fv!r}. Do not include package names or parentheticals.",
                file=sys.stderr,
            )
            sys.exit(1)
        data["fix_version"] = fv
    if args.fix_version_revised is not None:
        fvr = args.fix_version_revised
        if " " in fvr:
            print(
                f"Error: --fix-version-revised must be a bare version string — got {fvr!r}.",
                file=sys.stderr,
            )
            sys.exit(1)
        data["fix_version_revised"] = fvr
    if args.notes is not None:
        data["notes"] = args.notes

    if args.source:
        sources = []
        for raw in args.source:
            try:
                src = json.loads(raw)
            except json.JSONDecodeError as exc:
                print(f"Error: invalid JSON in --source: {exc}", file=sys.stderr)
                sys.exit(1)
            sources.append(src)
        err = _validate_sources(sources)
        if err:
            print(f"Error: {err}", file=sys.stderr)
            sys.exit(1)
        data["sources"] = sources

    db_path = Path(args.plan)
    conn    = _open_db(db_path)
    row     = _get_finding_row(conn, args.manifest, args.purl, args.cve)

    triage = json.loads(row["triage"]) if row["triage"] else {}
    triage.update(data)
    if "triaged_at" not in triage:
        triage["triaged_at"] = _now_iso()

    triage_json = json.dumps(triage)
    conn.execute(
        "UPDATE findings SET triage=? WHERE manifest_id=? AND purl=? AND id=?",
        (triage_json, args.manifest, row["purl"], args.cve),
    )
    _recompute_effective_statuses_db(conn, args.manifest, args.purl)

    # Propagate to transitive host findings and recompute each host's badge -- both the triage VERDICT
    # (triage column) and the source's REACHABILITY (assessment column, which the badge reads). A
    # dict de-dups hosts touched by either so each badge recomputes once.
    host_keys = set(_propagate_triage_to_hosts(conn, args.cve, row["purl"], triage_json))
    host_keys.update(_propagate_reachability_to_hosts(conn, args.cve, row["purl"]))
    for m_id, p in host_keys:
        _recompute_effective_statuses_db(conn, m_id, p)
        print(f"Triage propagated: {args.cve} → {p}", file=sys.stderr)

    conn.execute("UPDATE plan_meta SET value=? WHERE key='triaged_at'", (_now_iso(),))
    conn.commit()
    conn.close()
    print(f"Triage updated: {args.cve} in {args.purl}", file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------
# remediate
# ---------------------------------------------------------------------------

def cmd_remediate(args) -> int:
    if args.summary is None:
        print(
            f"Warning: --summary not provided for {args.cve}. "
            "Always include a summary — it is the human-readable record in the report.",
            file=sys.stderr,
        )
    db_path = Path(args.plan)
    conn    = _open_db(db_path)
    row     = _get_finding_row(conn, args.manifest, args.purl, args.cve)

    rem = json.loads(row["remediation"]) if row["remediation"] else {"diff": []}

    rem["status"] = args.status
    rem["action"] = args.action
    if args.old_version is not None:
        rem["old_version"] = args.old_version
    if args.new_version is not None:
        rem["new_version"] = args.new_version
    if args.blocker is not None:
        rem["blocker"] = args.blocker
    if args.compensating_control:
        rem["compensating_controls"] = args.compensating_control
    if args.rescan_recommendation is not None:
        rem["rescan"] = {"recommendation": args.rescan_recommendation}
    if args.notes is not None:
        rem["notes"] = args.notes
    if args.summary is not None:
        rem["summary"] = args.summary
    if args.acceptance is not None:
        try:
            rem["acceptance"] = json.loads(args.acceptance)
        except json.JSONDecodeError as exc:
            print(f"Error: invalid JSON in --acceptance: {exc}", file=sys.stderr)
            sys.exit(1)

    if args.diff is not None:
        try:
            diff_obj = json.loads(args.diff)
        except json.JSONDecodeError as exc:
            print(f"Error: invalid JSON in --diff: {exc}", file=sys.stderr)
            sys.exit(1)
        rem.setdefault("diff", [])
        if isinstance(diff_obj, list):
            rem["diff"].extend(diff_obj)
        else:
            rem["diff"].append(diff_obj)

    if args.diff_file is not None:
        try:
            diff_obj = json.loads(Path(args.diff_file).read_text(encoding="utf-8"))
        except OSError as exc:
            print(f"Error: cannot read --diff-file: {exc}", file=sys.stderr)
            sys.exit(1)
        except json.JSONDecodeError as exc:
            print(f"Error: invalid JSON in --diff-file: {exc}", file=sys.stderr)
            sys.exit(1)
        rem.setdefault("diff", [])
        if isinstance(diff_obj, list):
            rem["diff"].extend(diff_obj)
        else:
            rem["diff"].append(diff_obj)

    # A re-applied decision (a drop-and-recreate re-scan's restore) carries its ORIGINAL
    # moment; only a fresh decision stamps now. Without the override every restore
    # rewrote history to restore time.
    if args.remediated_at:
        rem["remediated_at"] = args.remediated_at
    if "remediated_at" not in rem:
        rem["remediated_at"] = _now_iso()

    conn.execute(
        "UPDATE findings SET remediation=? WHERE manifest_id=? AND purl=? AND id=?",
        (json.dumps(rem), args.manifest, row["purl"], args.cve),
    )
    _recompute_effective_statuses_db(conn, args.manifest, row["purl"])
    # A risk-acceptance is CVE-global: propagate it to every host this CVE was rolled up to, so a
    # transitive rollup isn't left active while its source is accepted (mirrors triage propagation).
    if rem.get("status") == "accepted_risk":
        for m_id, p in _propagate_acceptance_to_hosts(conn, args.cve, row["purl"], json.dumps(rem)):
            _recompute_effective_statuses_db(conn, m_id, p)
            print(f"Acceptance propagated: {args.cve} → {p}", file=sys.stderr)
    conn.commit()
    conn.close()
    print(f"Remediation updated: {args.cve} in {args.purl}", file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------
# revert  — clear a finding's accepted_risk overlay (the plan side of "Revert Changes")
# ---------------------------------------------------------------------------

def cmd_revert(args) -> int:
    """Revert a finding's risk-acceptance overlay: clear its remediation stamp so the finding
    renders active again. This is the plan side of "Revert Changes" for an Accept — a render
    overlay, so no re-scan. Guarded to accepted_risk only: a Downgrade revert is a profile +
    re-scan operation (handled by the skill, not here), and a resolved (fixed) remediation is
    out of revert scope, so we refuse to wipe it."""
    db_path = Path(args.plan)
    conn    = _open_db(db_path)
    row     = _get_finding_row(conn, args.manifest, args.purl, args.cve)
    rem     = json.loads(row["remediation"]) if row["remediation"] else {}
    status  = rem.get("status")
    if status != "accepted_risk":
        print(f"Error: {args.cve} on {args.purl} is not accepted_risk "
              f"(status={status or 'none'}); nothing to revert", file=sys.stderr)
        sys.exit(1)
    conn.execute(
        "UPDATE findings SET remediation=NULL WHERE manifest_id=? AND purl=? AND id=?",
        (args.manifest, row["purl"], args.cve),
    )
    _recompute_effective_statuses_db(conn, args.manifest, row["purl"])
    # Reverting a CVE-global acceptance must clear the hosts it was propagated to (inverse of accept).
    for m_id, p in _propagate_acceptance_to_hosts(conn, args.cve, row["purl"], None):
        _recompute_effective_statuses_db(conn, m_id, p)
        print(f"Acceptance revert propagated: {args.cve} → {p}", file=sys.stderr)
    conn.commit()
    conn.close()
    print(f"Reverted acceptance: {args.cve} in {args.purl}", file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------
# accept-governance  — accept a package's governance block (freshness gate, etc.)
# ---------------------------------------------------------------------------

def cmd_accept_governance(args) -> int:
    """Stamp (or, with --clear, remove) an acceptance overlay on a package's *blocked* governance
    entries. A governance acceptance is OUR overlay (like a CVE acceptance) — recomputed at render,
    no re-scan: the report renders the block ACCEPTED and stops forcing REJECT. Governance is
    package-level (not a finding), so this writes/removes `acceptance` on each blocked entry of the
    package's governance list. --clear is the revert path (drops the overlay, restoring the block)."""
    db_path = Path(args.plan)
    conn    = _open_db(db_path)
    if not args.clear and not (args.statement and args.author and args.reason):
        print("Error: --statement, --author and --reason are required (omit only with --clear)",
              file=sys.stderr)
        sys.exit(1)
    audit   = {"author": args.author, "reason": args.reason,
               "timestamp": args.timestamp or _now_iso()}

    def _canon(p):
        return (p or "").split("?", 1)[0]

    rows  = conn.execute(
        "SELECT manifest_id, purl, governance FROM packages WHERE manifest_id=?",
        (args.manifest,),
    ).fetchall()
    want  = _canon(args.purl)
    match = next((r for r in rows if _canon(r["purl"]) == want), None)
    if match is None:
        print(f"Error: package matching '{args.purl}' not found in manifest '{args.manifest}'",
              file=sys.stderr)
        sys.exit(1)

    gov = json.loads(match["governance"]) if match["governance"] else []
    acc = {"statement": args.statement, "audit": audit}
    n = 0
    for g in gov:
        if g.get("status") == "blocked":
            if args.clear:
                if g.pop("acceptance", None) is not None:
                    n += 1
            else:
                g["acceptance"] = acc
                n += 1
    if n == 0:
        msg = ("no accepted governance entry to revert on"
               if args.clear else "no blocked governance entry on")
        print(f"Error: {msg} {match['purl']}", file=sys.stderr)
        sys.exit(1)

    conn.execute("UPDATE packages SET governance=? WHERE manifest_id=? AND purl=?",
                 (json.dumps(gov), match["manifest_id"], match["purl"]))
    conn.commit()
    conn.close()
    verb = "reverted" if args.clear else "accepted"
    print(f"Governance {verb}: {n} block(s) on {match['purl']}", file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------
# implement
# ---------------------------------------------------------------------------

def cmd_implement(args) -> int:
    db_path = Path(args.plan)
    conn    = _open_db(db_path)

    impl_row = conn.execute("SELECT value FROM plan_meta WHERE key='implementation'").fetchone()
    impl = json.loads(impl_row["value"]) if (impl_row and impl_row["value"]) else {}

    if args.file:
        files_changed = []
        for entry in args.file:
            path_part, sep, change = entry.partition(":")
            files_changed.append({"path": path_part, "change": change if sep else ""})
        impl["files_changed"] = files_changed

    if args.suite or args.passed is not None or args.failed is not None:
        impl["test_results"] = {
            "ran":    True,
            "suite":  args.suite or "",
            "passed": args.passed or 0,
            "failed": args.failed or 0,
            "notes":  args.test_notes or "",
        }

    conn.execute("INSERT OR REPLACE INTO plan_meta VALUES ('implementation', ?)", (json.dumps(impl),))
    conn.execute("UPDATE plan_meta SET value=? WHERE key='remediated_at'", (_now_iso(),))
    conn.commit()
    conn.close()
    print("Implementation updated.", file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------
# triage-batch
# ---------------------------------------------------------------------------

def cmd_triage_batch(args) -> int:
    db_path = Path(args.plan)
    entries = _load_batch_data(args)

    conn    = _open_db(db_path)
    updated = 0
    host_keys: set[tuple[str, str]] = set()
    for entry in entries:
        manifest_id = entry.get("manifest_id", "")
        if not manifest_id:
            print("Error: each triage-batch entry must include 'manifest_id'", file=sys.stderr)
            sys.exit(1)
        purl = entry.get("purl", "")
        cve  = entry.get("cve", "")
        data = entry.get("triage", {})

        bad = set(data) - TRIAGE_ALLOWED
        if bad:
            print(f"Error: triage cannot set {sorted(bad)} — allowed: {sorted(TRIAGE_ALLOWED)}", file=sys.stderr)
            sys.exit(1)
        if "verdict" in data and data["verdict"] not in TRIAGE_VERDICTS:
            print(f"Error: invalid verdict '{data['verdict']}' — must be one of: {sorted(TRIAGE_VERDICTS)}", file=sys.stderr)
            sys.exit(1)
        if "severity_adjustment" in data and data["severity_adjustment"] not in SEVERITY_ADJUSTMENTS:
            print(f"Error: invalid severity_adjustment '{data['severity_adjustment']}' — must be one of: {sorted(SEVERITY_ADJUSTMENTS)}", file=sys.stderr)
            sys.exit(1)
        if "sources" in data:
            err = _validate_sources(data["sources"])
            if err:
                print(f"Error: {err}", file=sys.stderr)
                sys.exit(1)

        row    = _get_finding_row(conn, manifest_id, purl, cve)
        triage = json.loads(row["triage"]) if row["triage"] else {}
        triage.update(data)
        if "triaged_at" not in triage:
            triage["triaged_at"] = _now_iso()
        triage_json = json.dumps(triage)
        conn.execute(
            "UPDATE findings SET triage=? WHERE manifest_id=? AND purl=? AND id=?",
            (triage_json, manifest_id, row["purl"], cve),
        )
        # Propagate to transitive hosts, exactly like single triage — otherwise a rolled-up host
        # finding triaged only via the source stays untriaged and its badge goes stale. Carry BOTH the
        # verdict (triage column) and the source reachability (assessment column, which the badge reads).
        host_keys.update(_propagate_triage_to_hosts(conn, cve, row["purl"], triage_json))
        host_keys.update(_propagate_reachability_to_hosts(conn, cve, row["purl"]))
        updated += 1

    seen: set[tuple[str, str]] = set()
    for key in [(e.get("manifest_id", ""), e.get("purl", "")) for e in entries] + list(host_keys):
        if key not in seen:
            _recompute_effective_statuses_db(conn, key[0], key[1])
            seen.add(key)
    conn.execute("UPDATE plan_meta SET value=? WHERE key='triaged_at'", (_now_iso(),))
    conn.commit()
    conn.close()
    print(f"Batch triage updated: {updated} findings", file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------
# remediate-batch
# ---------------------------------------------------------------------------

def cmd_remediate_batch(args) -> int:
    db_path = Path(args.plan)
    entries = _load_batch_data(args)

    conn    = _open_db(db_path)
    updated = 0
    host_keys: set[tuple[str, str]] = set()
    for entry in entries:
        manifest_id = entry.get("manifest_id", "")
        if not manifest_id:
            print("Error: each remediate-batch entry must include 'manifest_id'", file=sys.stderr)
            sys.exit(1)
        purl = entry.get("purl", "")
        cve  = entry.get("cve", "")
        data = entry.get("remediation", {})

        bad = set(data) - REMEDIATE_ALLOWED
        if bad:
            print(f"Error: remediate cannot set {sorted(bad)} — allowed: {sorted(REMEDIATE_ALLOWED)}", file=sys.stderr)
            sys.exit(1)
        if "status" in data and data["status"] not in REMEDIATE_STATUSES:
            print(f"Error: invalid status '{data['status']}' — must be one of: {sorted(REMEDIATE_STATUSES)}", file=sys.stderr)
            sys.exit(1)
        if "action" in data and data["action"] not in REMEDIATE_ACTIONS:
            print(f"Error: invalid action '{data['action']}' — must be one of: {sorted(REMEDIATE_ACTIONS)}", file=sys.stderr)
            sys.exit(1)

        row = _get_finding_row(conn, manifest_id, purl, cve)
        rem = json.loads(row["remediation"]) if row["remediation"] else {"diff": []}
        for key, value in data.items():
            if key == "diff":
                rem.setdefault("diff", [])
                if isinstance(value, list):
                    rem["diff"].extend(value)
                else:
                    rem["diff"].append(value)
            else:
                rem[key] = value
        if "remediated_at" not in rem:
            rem["remediated_at"] = _now_iso()
        conn.execute(
            "UPDATE findings SET remediation=? WHERE manifest_id=? AND purl=? AND id=?",
            (json.dumps(rem), manifest_id, row["purl"], cve),
        )
        updated += 1
        # CVE-global acceptance: propagate to rollup hosts, same as single remediate.
        if rem.get("status") == "accepted_risk":
            host_keys.update(_propagate_acceptance_to_hosts(conn, cve, row["purl"], json.dumps(rem)))

    seen: set[tuple[str, str]] = set()
    for entry in entries:
        key = (entry.get("manifest_id", ""), entry.get("purl", ""))
        if key not in seen:
            _recompute_effective_statuses_db(conn, key[0], key[1])
            seen.add(key)
    for key in host_keys:                                  # propagated hosts not already recomputed
        if key not in seen:
            _recompute_effective_statuses_db(conn, key[0], key[1])
            seen.add(key)
    conn.commit()
    conn.close()
    print(f"Batch remediation updated: {updated} findings", file=sys.stderr)
    return 0


# ---------------------------------------------------------------------------
# findings (compact listing)
# ---------------------------------------------------------------------------

def cmd_findings(args) -> int:
    db_path = Path(args.plan)
    conn    = _open_db(db_path)

    query  = """
        SELECT f.manifest_id, f.purl, f.id, f.type, f.priority, f.label,
               f.assessment, f.triage, f.remediation, f.investigation,
               p.recommendation
        FROM findings f
        JOIN packages p ON f.manifest_id = p.manifest_id AND f.purl = p.purl
        WHERE 1=1
    """
    params: list = []
    if args.manifest:
        query += " AND f.manifest_id = ?"
        params.append(args.manifest)
    if args.purl:
        query += " AND instr(f.purl, ?) > 0"
        params.append(args.purl)

    # Base purls of all packages in this plan — used to filter transitive duplicates.
    plan_purls_base = {r["purl"].split("?")[0] for r in conn.execute("SELECT purl FROM packages")}

    results = []
    for row in conn.execute(query, params):
        triage       = json.loads(row["triage"])       if row["triage"]       else None
        remediation  = json.loads(row["remediation"])  if row["remediation"]  else None
        investigation = json.loads(row["investigation"]) if row["investigation"] else None

        if args.untriaged      and triage       is not None: continue
        if args.unresolved     and remediation  is not None: continue
        if args.uninvestigated and investigation is not None: continue

        assessment = json.loads(row["assessment"])

        # When listing untriaged findings, skip transitive host findings whose source
        # package is in this plan — triaging the source propagates to these automatically.
        if args.untriaged:
            sources = assessment.get("transitive_sources") or []
            if sources and any(s.split("?")[0] in plan_purls_base for s in sources):
                continue
        cvss  = assessment.get("cvss") or {}
        reach = assessment.get("reachability") or {}

        results.append({
            "manifest_id":        row["manifest_id"],
            "purl":               row["purl"],
            "recommendation":     row["recommendation"],
            "id":                 row["id"],
            "type":               row["type"],
            "priority":           row["priority"],
            "label":              row["label"],
            "cvss":               cvss.get("score"),
            "exploit":            assessment.get("exploit") or [],
            "reachability":       reach.get("state"),
            "triage_verdict":     triage.get("verdict")          if triage      else None,
            "triage_fix":         triage.get("fix_version")      if triage      else None,
            "triage_fix_revised": triage.get("fix_version_revised") if triage   else None,
            "remediation_status":   remediation.get("status")      if remediation else None,
            "investigated":         investigation is not None,
            "transitive_sources":   assessment.get("transitive_sources"),
        })

    conn.close()
    print(json.dumps(results, indent=2))
    return 0


# ---------------------------------------------------------------------------
# finding (single finding detail)
# ---------------------------------------------------------------------------

def cmd_finding(args) -> int:
    db_path = Path(args.plan)
    conn    = _open_db(db_path)

    row = conn.execute("""
        SELECT f.*, p.recommendation FROM findings f
        JOIN packages p ON f.manifest_id = p.manifest_id AND f.purl = p.purl
        WHERE f.manifest_id = ?
          AND (f.purl = ? OR f.purl LIKE ? OR instr(f.purl, ?) > 0)
          AND f.id = ?
    """, (args.manifest, args.purl, args.purl + "?%", args.purl, args.cve)).fetchone()

    if row is None:
        print(
            f"Error: finding '{args.cve}' not found in manifest '{args.manifest}' package matching '{args.purl}'",
            file=sys.stderr,
        )
        conn.close()
        sys.exit(1)

    print(json.dumps({
        "manifest_id":    row["manifest_id"],
        "purl":           row["purl"],
        "recommendation": row["recommendation"],
        "finding": {
            "id":           row["id"],
            "type":         row["type"],
            "priority":     row["priority"],
            "label":        row["label"],
            "assessment":   json.loads(row["assessment"]),
            "triage":       json.loads(row["triage"])       if row["triage"]       else None,
            "remediation":  json.loads(row["remediation"])  if row["remediation"]  else None,
            "investigation":json.loads(row["investigation"]) if row["investigation"] else None,
        },
    }, indent=2))
    conn.close()
    return 0


# ---------------------------------------------------------------------------
# export
# ---------------------------------------------------------------------------

def cmd_export(args) -> int:
    db_path = Path(args.plan)
    conn    = _open_db(db_path)

    meta = {row["key"]: row["value"] for row in conn.execute("SELECT key, value FROM plan_meta")}

    manifests = [
        {"id": r["id"], "file": r["file"], "report": r["report"], "assessed_at": r["assessed_at"],
         "source": r["source"]}
        for r in conn.execute("SELECT id, file, report, assessed_at, source FROM manifests ORDER BY rowid")
    ]

    packages = []
    for pkg_row in conn.execute("SELECT * FROM packages ORDER BY rowid"):
        findings = []
        for f_row in conn.execute(
            "SELECT * FROM findings WHERE manifest_id=? AND purl=? ORDER BY rowid",
            (pkg_row["manifest_id"], pkg_row["purl"]),
        ):
            _assessment = json.loads(f_row["assessment"])
            findings.append({
                "id":                f_row["id"],
                "type":              f_row["type"],
                "priority":          f_row["priority"],
                "label":             f_row["label"],
                "assessment":        _assessment,
                "triage":            json.loads(f_row["triage"])       if f_row["triage"]       else None,
                "remediation":       json.loads(f_row["remediation"])  if f_row["remediation"]  else None,
                "investigation":     json.loads(f_row["investigation"]) if f_row["investigation"] else None,
                "transitive_sources": _assessment.get("transitive_sources"),
            })
        packages.append({
            "purl":             pkg_row["purl"],
            "manifest_id":      pkg_row["manifest_id"],
            "recommendation":   pkg_row["recommendation"],
            "effective_status": pkg_row["effective_status"],
            "license":          pkg_row["license"],
            "published":        pkg_row["published"],
            "removed":          bool(pkg_row["removed"]),
            "quarantined":      bool(pkg_row["quarantined"]),
            "report_url":       pkg_row["report_url"],
            "dependencies":     json.loads(pkg_row["dependencies"]     or "[]"),
            "governance":       json.loads(pkg_row["governance"]       or "[]"),
            "classifications":  json.loads(pkg_row["classifications"]  or "[]"),
            "overrides":        json.loads(pkg_row["overrides"]        or "[]"),
            "safe_assessment":  json.loads(pkg_row["safe_assessment"]  or "{}"),
            "policy_violations": json.loads(pkg_row["policy_violations"] or "{}"),
            "indicators":        json.loads(pkg_row["indicators"]        or "[]"),
            "version_options":  json.loads(pkg_row["version_options"]   or "null"),
            "op_risk":          json.loads(pkg_row["op_risk"]           or "null"),
            "provenance":       json.loads(pkg_row["provenance"]        or "null"),
            "artifact":         pkg_row["artifact"] or "",
            # None when no target was configured, or for a non-PyPI package (selection is PyPI-only).
            "target_miss":      None if pkg_row["target_miss"] is None else bool(pkg_row["target_miss"]),
            "findings":         findings,
        })

    conn.close()

    triaged_at    = meta.get("triaged_at")    or None
    remediated_at = meta.get("remediated_at") or None
    impl_raw      = meta.get("implementation")

    profile_raw = meta.get("profile")
    recipe_raw  = meta.get("recipe")
    threat_model_raw = meta.get("threat_model")
    plan = {
        "analysis": {
            "schema": int(meta.get("schema_version", 2)),
            "profile": json.loads(profile_raw) if profile_raw else None,
            "recipe": json.loads(recipe_raw) if recipe_raw else None,
            "threat_model": json.loads(threat_model_raw) if threat_model_raw else "",
            "report": {
                "project":       meta.get("project", ""),
                "manifests":     manifests,
                "triaged_at":    triaged_at,
                "remediated_at": remediated_at,
            },
            "summary":        _compute_summary(packages),
            "packages":       packages,
            "implementation": json.loads(impl_raw) if impl_raw else None,
        }
    }

    out = json.dumps(plan, indent=4, ensure_ascii=False) + "\n"
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
        print(f"Exported: {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(out)
    return 0


# ---------------------------------------------------------------------------
# indicators
# ---------------------------------------------------------------------------

def cmd_indicators(args) -> int:
    conn = _open_db(Path(args.plan))
    rows = conn.execute(
        "SELECT purl, indicators FROM packages WHERE purl=? OR purl LIKE ? OR instr(purl,?)>0",
        (args.purl, args.purl + "?%", args.purl)
    ).fetchall()
    conn.close()
    # A substring match can hit several packages (same name across manifests, or a
    # name that is a substring of another). Merge their indicators and dedup so no
    # match is silently dropped.
    merged: list = []
    seen: set = set()
    for row in rows:
        for ind in json.loads(row["indicators"] or "[]"):
            key = ind if isinstance(ind, str) else json.dumps(ind, sort_keys=True)
            if key not in seen:
                seen.add(key)
                merged.append(ind)
    print(json.dumps(merged))
    return 0


# ---------------------------------------------------------------------------
# locate
# ---------------------------------------------------------------------------

def cmd_drop_manifest(args) -> int:
    """Remove all data for a manifest from the plan."""
    conn = _open_db(Path(args.plan))
    mid = args.manifest
    row = conn.execute("SELECT id, file FROM manifests WHERE id = ?", (mid,)).fetchone()
    if not row:
        print(f"Error: manifest {mid} not found in plan", file=sys.stderr)
        return 1
    with conn:
        conn.execute("DELETE FROM findings WHERE manifest_id = ?", (mid,))
        conn.execute("DELETE FROM packages WHERE manifest_id = ?", (mid,))
        conn.execute("DELETE FROM manifests WHERE id = ?", (mid,))
    print(f"Dropped manifest {mid} ({row['file']}) from {args.plan}")
    return 0


def cmd_acceptance(args) -> int:
    conn = _open_db(Path(args.plan))
    row  = conn.execute("SELECT value FROM plan_meta WHERE key='acceptance_rules'").fetchone()
    conn.close()
    print(json.dumps(json.loads(row["value"]) if row and row["value"] else {}))
    return 0


def cmd_modeling(args) -> int:
    """Print the project's threat model (free-text prose) stored in the plan, or "" if none.
    General judgment context for the triager — the counterpart to acceptance's targeted rules."""
    conn = _open_db(Path(args.plan))
    row  = conn.execute("SELECT value FROM plan_meta WHERE key='threat_model'").fetchone()
    conn.close()
    print(json.dumps(json.loads(row["value"]) if row and row["value"] else ""))
    return 0


def _sync_profile_meta(conn, inner) -> "tuple[int, bool]":
    """(Re)load the profile-derived, non-scan settings into plan_meta so the plan's cached copy is
    an exact mirror of the profile: `acceptance` -> acceptance_rules, `modeling` -> threat_model, and
    the full profile `content` (so render-time features that read the profile -- e.g. the disabled-
    assessment cards, which key off configuration.policy.assessments.<cat>.ignored -- reflect the edit
    immediately, without a plan rebuild). Sets them to the profile's CURRENT values -- including an
    empty {} / "" when a rule or the model was removed -- so a removal is reflected too. Pure RELOAD:
    it never applies anything to findings (no stamping, no re-scan). Returns (acceptance_count, has_tm)."""
    pol = (inner.get("configuration") or {}).get("policy") or {}
    acceptance = pol.get("acceptance") or {}
    modeling   = pol.get("modeling") or ""
    conn.execute("INSERT OR REPLACE INTO plan_meta VALUES ('acceptance_rules', ?)", (json.dumps(acceptance),))
    conn.execute("INSERT OR REPLACE INTO plan_meta VALUES ('threat_model', ?)",     (json.dumps(modeling),))
    # Keep the cached full profile (plan_meta.profile) in step with the edit too -- it carries the
    # `content` the report reads. Preserve any existing path/file; refresh name/info/content.
    row = conn.execute("SELECT value FROM plan_meta WHERE key='profile'").fetchone()
    profile_meta = (json.loads(row[0]) if row and row[0] else {})
    profile_meta["content"] = inner
    if inner.get("name"):
        profile_meta["name"] = inner["name"]
    if inner.get("info") is not None:
        profile_meta["info"] = inner["info"]
    conn.execute("INSERT OR REPLACE INTO plan_meta VALUES ('profile', ?)", (json.dumps(profile_meta),))
    return len(acceptance), bool(modeling)


def cmd_sync_profile(args) -> int:
    """Reload a profile's acceptance rules + threat model into the plan's cached metadata, so the
    plan matches the profile *at the moment of the edit* — without re-applying anything to findings
    or re-scanning. Called on every profile write (bridge save_profile) so any later user action
    reads the current rules, never a stale snapshot. A removed rule/model is cleared here too."""
    try:
        doc = _load_json(Path(args.profile))
    except Exception as exc:
        print(f"Error: could not read profile: {exc}", file=sys.stderr)
        return 1
    inner = doc.get("rl-profile") or doc
    conn = _open_db(Path(args.plan))
    n_acc, has_tm = _sync_profile_meta(conn, inner)
    conn.commit()
    conn.close()
    print(json.dumps({"ok": True, "acceptance_categories": n_acc, "threat_model": has_tm}))
    return 0


# ---------------------------------------------------------------------------
# version options  — alternate-version explorer results (written by explore-versions.py)
# ---------------------------------------------------------------------------

_SKIP = object()  # sentinel: leave a column untouched (vs. an explicit None which clears it to NULL)


def _update_pkg_version_cols(conn: sqlite3.Connection, manifest_id: str, purl: str,
                             version_options=_SKIP, op_risk=_SKIP) -> int:
    """Set version_options and/or op_risk on the package matching (manifest_id, purl_pattern).
    Pass _SKIP (default) to leave a column untouched; pass None to clear it to NULL. Returns the
    matched row count."""
    sets, params = [], []
    if version_options is not _SKIP:
        sets.append("version_options=?")
        params.append(json.dumps(version_options) if version_options is not None else None)
    if op_risk is not _SKIP:
        sets.append("op_risk=?")
        params.append(json.dumps(op_risk) if op_risk is not None else None)
    if not sets:
        return 0
    # Match the exact stored purl, or the same purl carrying a `?qualifier` (e.g. pypi `?artifact=`).
    # NOT a loose substring (instr) here: on the write path a substring would also hit a longer purl
    # (e.g. `@1.2.3` matching `@1.2.31`) and clobber the wrong package's version data.
    params += [manifest_id, purl, purl + "?%"]
    cur = conn.execute(
        f"UPDATE packages SET {', '.join(sets)} "
        "WHERE manifest_id=? AND (purl=? OR purl LIKE ?)",
        params,
    )
    return cur.rowcount


def cmd_set_version_options(args) -> int:
    conn = _open_db(Path(args.plan))
    vo  = _parse_data(args.data)    if args.data    else _SKIP
    opr = _parse_data(args.op_risk) if args.op_risk else _SKIP
    if vo is _SKIP and opr is _SKIP:
        print("Error: provide --data (version_options JSON) and/or --op-risk JSON", file=sys.stderr)
        sys.exit(1)
    n = _update_pkg_version_cols(conn, args.manifest, args.purl, vo, opr)
    conn.commit()
    conn.close()
    if not n:
        print(f"Error: no package matched '{args.purl}' in manifest '{args.manifest}'", file=sys.stderr)
        return 1
    print(f"Version options updated for {args.purl}", file=sys.stderr)
    return 0


def cmd_set_version_options_batch(args) -> int:
    conn    = _open_db(Path(args.plan))
    entries = _load_batch_data(args)
    updated = 0
    for entry in entries:
        manifest_id = entry.get("manifest_id", "")
        purl        = entry.get("purl", "")
        if not manifest_id or not purl:
            print("Error: each entry must include 'manifest_id' and 'purl'", file=sys.stderr)
            sys.exit(1)
        n = _update_pkg_version_cols(
            conn, manifest_id, purl,
            entry["version_options"] if "version_options" in entry else _SKIP,
            entry["op_risk"] if "op_risk" in entry else _SKIP,
        )
        if not n:
            print(f"Warning: no package matched '{purl}' in '{manifest_id}'", file=sys.stderr)
        updated += n
    conn.commit()
    conn.close()
    print(f"Version options updated: {updated} package(s)", file=sys.stderr)
    return 0


def cmd_triage_version(args) -> int:
    """Record a reachability verdict for a finding on an ALTERNATE version (a candidate card inside the
    installed package's version_options). This is the seam for auto-triaging a candidate's genuinely-NEW
    CVE -- one with no installed decision to inherit (a `needs_triage` id). The verdict is marked
    `reachability.source=candidate_triage` so the live decision re-propagation preserves it instead of
    clobbering it on the next installed-package recompute. Recomputes the candidate badge and clears the
    id from needs_triage. (Candidate findings aren't first-class findings rows -- they live in the
    version_options JSON -- so this can't reuse the normal `triage` path.)"""
    conn = _open_db(Path(args.plan))
    row = conn.execute(
        "SELECT version_options FROM packages WHERE manifest_id=? AND purl=?",
        (args.manifest, args.purl)).fetchone()
    if not row or not row["version_options"]:
        print(f"Error: no version_options for '{args.purl}' in manifest '{args.manifest}'", file=sys.stderr)
        return 1
    vo = json.loads(row["version_options"])
    cand = next((c for c in vo.get("candidates", []) if c.get("version") == args.version), None)
    if not cand or not cand.get("card"):
        print(f"Error: no candidate version '{args.version}' for '{args.purl}'", file=sys.stderr)
        return 1
    card = cand["card"]
    finding = next((f for f in card.get("findings", []) if f.get("id") == args.cve), None)
    if finding is None:
        print(f"Error: no finding '{args.cve}' on {args.purl} @ {args.version}", file=sys.stderr)
        return 1
    reach = {"state": args.state, "justification": args.justification,
             "confidence": args.confidence or "heuristic", "source": "candidate_triage"}
    if args.detail:
        reach["detail"] = args.detail
    # `.get(...) or {}` (not setdefault): a fresh needs_triage finding stores JSON null for triage
    # (and can for assessment), and setdefault returns that null -> item-assignment TypeError.
    assess = finding.get("assessment") or {}
    assess["reachability"] = reach
    finding["assessment"] = assess
    if args.verdict:
        tri = finding.get("triage") or {}
        tri["verdict"] = args.verdict
        finding["triage"] = tri
    card["needs_triage"] = [i for i in (card.get("needs_triage") or []) if i != args.cve]
    card["effective_status"] = _compute_pkg_effective_status(card)
    _update_pkg_version_cols(conn, args.manifest, args.purl, vo, _SKIP)
    conn.commit()
    conn.close()
    print(json.dumps({"ok": True, "purl": args.purl, "version": args.version, "cve": args.cve,
                      "state": args.state, "effective_status": card["effective_status"],
                      "needs_triage_remaining": card["needs_triage"]}))
    return 0


def cmd_version_options(args) -> int:
    conn   = _open_db(Path(args.plan))
    query  = "SELECT manifest_id, purl, version_options, op_risk FROM packages"
    params: list = []
    if args.purl:
        query += " WHERE purl=? OR purl LIKE ? OR instr(purl,?)>0"
        params = [args.purl, args.purl + "?%", args.purl]
    query += " ORDER BY rowid"
    out = [
        {
            "manifest_id":     r["manifest_id"],
            "purl":            r["purl"],
            "version_options": json.loads(r["version_options"]) if r["version_options"] else None,
            "op_risk":         json.loads(r["op_risk"])         if r["op_risk"]         else None,
        }
        for r in conn.execute(query, params)
    ]
    conn.close()
    print(json.dumps(out, indent=2))
    return 0


def cmd_locate(_args) -> int:
    """Print absolute paths of all companion scripts as JSON."""
    print(json.dumps(
        {name: str(path) for name, path in COMPANION_SCRIPTS.items()},
        indent=4,
    ))
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subs = parser.add_subparsers(dest="subcommand", required=True)

    p = subs.add_parser("create", help="Build plan from rl-protect.report.json")
    p.add_argument("--report", required=True, metavar="PATH")
    p.add_argument("--manifest-id", required=True, dest="manifest_id", metavar="UUID",
                   help="UUID generated by the caller to identify this manifest")
    p.add_argument("--manifest", default=None, metavar="FILENAME",
                   help="Manifest filename (auto-detected if omitted)")
    p.add_argument("--source-manifest", default=None, dest="source_manifest", metavar="PATH",
                   help="Paired source manifest when the scanned file is a lock file (e.g. pyproject.toml "
                        "for a poetry.lock); recorded so the remediator knows what to edit before regenerating the lock")
    p.add_argument("--profile", default=None, metavar="PATH",
                   help="Path to rl-profile.json; the profile is recorded in the plan and its acceptance rules imported")
    p.add_argument("--check-deps", default=None, dest="check_deps", metavar="SCOPE",
                   help="The rl-protect scan scope used (e.g. 'release,develop'); recorded so a Suppress can re-scan identically")
    p.add_argument("--transitive-depth", default=None, dest="transitive_depth", type=int, metavar="N",
                   help="Transitive depth used in the scan; recorded with --check-deps for an identical re-scan")
    p.add_argument("--target-json", default=None, dest="target_json", metavar="JSON",
                   help="Artifact-selection target used for the scan, as JSON: "
                        "{\"python\":\"3.12\",\"os\":\"linux\",\"arch\":\"x86_64\",\"libc\":\"glibc\"}. "
                        "python, os and arch are ALL required (a partial target silently selects the "
                        "host platform). Recorded in the recipe so every later scan resolves the same "
                        "artifacts; carried across a --reset when not re-supplied")
    p.add_argument("--reset", action="store_true",
                   help="Delete any existing plan before importing, so this run starts fresh. Pass on the "
                        "FIRST create of a re-scan to avoid accumulating stale rows from a prior scan; omit on "
                        "later manifests of the same run so they merge into the fresh plan")

    p = subs.add_parser("refresh-package",
                        help="Merge a fresh single-purl re-scan into the plan (the 'Fetch again' "
                             "action for a package that scanned as 'unavailable, check later')")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")
    p.add_argument("--purl", required=True, help="the package to refresh (base or full purl)")
    p.add_argument("--report", required=True, metavar="PATH",
                   help="fresh rl-protect scan report (a single-purl scan of this package)")

    p = subs.add_parser("tasks", help="List tasks the assessor must complete for this plan")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--limit", type=int, default=None, metavar="N",
                   help="Max items per category per page. Omit to return all.")
    p.add_argument("--offset", type=int, default=0, metavar="N",
                   help="Item offset for pagination (default 0)")

    p = subs.add_parser("stages", help="Live (total, triaged, closed) PACKAGE-judgment counts for the report's progress chips")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--scope", choices=["all", "important"], default="all",
                   help="'important' makes `current` point at the first package with an untriaged priority 0/1 finding (matches a 'triage important' run)")

    p = subs.add_parser("working-on", help="Record (or clear) the package a run-stage agent is on right now — the report's 'Working on' line")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--purl", metavar="PURL", help="Full canonical purl of the package now being worked (qualifier stripped on write)")
    p.add_argument("--clear", action="store_true", help="Remove the marker (run finished)")

    p = subs.add_parser("assess", help="Update reachability assessment for a finding")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")
    p.add_argument("--purl", required=True)
    p.add_argument("--cve", required=True, metavar="ID")
    p.add_argument("--state", required=True, choices=sorted(REACHABILITY_STATES))
    p.add_argument("--justification", default=None, metavar="J",
                   help="Required when --state is not_affected")
    p.add_argument("--detail", default=None)
    p.add_argument("--call-site", action="append", default=[], dest="call_site", metavar="FILE:LINE")
    p.add_argument("--confidence", default="heuristic", choices=sorted(REACHABILITY_CONFIDENCE),
                   help="How the verdict was reached (default: heuristic). "
                        "taint_confirmed = opengrep dataflow analysis.")
    p.add_argument("--taint-step", action="append", default=[], dest="taint_step",
                   metavar="ROLE:FILE:LINE:LABEL",
                   help="Repeatable. One dataflow-trace step per flag; ROLE is source|step|sink, "
                        "e.g. 'source:scrapers/base.py:9:request query param'.")
    p.add_argument("--notes", default=None,
                   help="Reasoning to store as the finding's triage note (the ASSESSMENT row the "
                        "report renders). Pass it when a reachability change makes the existing note "
                        "stale, so note and reachability stay consistent in one atomic call.")

    p = subs.add_parser("investigate", help="Record malware exposure investigation for a finding")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")
    p.add_argument("--purl", required=True)
    p.add_argument("--cve", required=True, metavar="ID")
    p.add_argument("--infected-file", action="append", default=[], dest="infected_file", metavar="PATH",
                   help="Repeatable. File path whose hash matched a malicious artifact. Append |sha256:<hex> to store the hash.")
    p.add_argument("--call-site", action="append", default=[], dest="call_site", metavar="FILE:LINE")
    p.add_argument("--indicator", action="append", default=[], dest="indicator", metavar="INDICATOR",
                   help=f"Repeatable. Valid values: {', '.join(sorted(MALWARE_INDICATORS))}")
    p.add_argument("--exposure", default=None, help="What could an attacker do; what data is at risk")
    p.add_argument("--notes", default=None)

    p = subs.add_parser("triage-lookup", help="Fetch NVD/OSV/GitHub/EPSS and write structured source data to the plan")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")
    p.add_argument("--purl", required=True)
    p.add_argument("--cve", required=True, metavar="ID")

    p = subs.add_parser("component-check",
                        help="Read-only remediation aid (report-structural, no OSV): for a rolled-up CVE the "
                             "host upgrade can't clear, name the transitive dependency to pin (affected/unknown)")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--cve", required=True, metavar="ID")
    p.add_argument("--purl", default=None, help="the host package the CVE is attributed to (context only)")

    p = subs.add_parser("actionability",
                        help="Read-only: is a package's Fix/Upgrade eligible? Returns provenance "
                             "level (direct/transitive/lock/unknown) + eligible flag; found:false = stale")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--purl", required=True)
    p.add_argument("--manifest", default=None, metavar="UUID",
                   help="restrict to one manifest (a purl can appear under several)")

    p = subs.add_parser("set-target",
                        help="Set the plan's artifact-selection target (durable user override). "
                             "A target change needs a --reset re-scan to take effect on findings")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--target-json", required=True, dest="target_json", metavar="JSON",
                   help='{"python":"3.12","os":"linux","arch":"x86_64","libc":"glibc"} — python, os '
                        'and arch are all required. Optional: implementation, abi, evidence. `abi` and '
                        'a ":version" floor on os/libc are expert-only narrowing controls: they are '
                        'never auto-detected and can exclude otherwise-valid artifacts')

    p = subs.add_parser("target-flags",
                        help="Print a target as rl-protect scan flags (empty when untargeted) — from "
                             "--plan for a re-scan, or --target-json for the first scan of a run")
    p.add_argument("--plan", default=None, metavar="PATH",
                   help="read the target from this plan's recipe (a re-scan)")
    p.add_argument("--target-json", default=None, dest="target_json", metavar="JSON",
                   help="assemble flags from a target object directly, e.g. the output of "
                        "`find-manifests.py detect-target` (no plan exists yet on a first scan)")
    p.add_argument("--json", action="store_true", help="emit {target, flags} as JSON instead")

    p = subs.add_parser("triage", help="Record triage data for a finding")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")
    p.add_argument("--purl", required=True)
    p.add_argument("--cve", required=True, metavar="ID")
    p.add_argument("--verdict", required=True, choices=sorted(TRIAGE_VERDICTS))
    p.add_argument("--severity-adjustment", required=True, dest="severity_adjustment",
                   choices=sorted(SEVERITY_ADJUSTMENTS))
    p.add_argument("--cvss-version", type=int, default=3, dest="cvss_version")
    p.add_argument("--cvss-score", type=float, default=None, dest="cvss_score")
    p.add_argument("--cvss-vector", default=None, dest="cvss_vector")
    p.add_argument("--epss-score", type=float, default=None, dest="epss_score")
    p.add_argument("--epss-percentile", type=float, default=None, dest="epss_percentile")
    p.add_argument("--exploit", action="append", default=None, metavar="FLAG",
                   help="Repeatable: EXISTS, FIXABLE, MALWARE, MANDATE")
    p.add_argument("--affected-range", default=None, dest="affected_range")
    p.add_argument("--fix-version", default=None, dest="fix_version")
    p.add_argument("--fix-version-revised", default=None, dest="fix_version_revised")
    p.add_argument("--notes", default=None)
    p.add_argument("--source", action="append", default=[], metavar="JSON",
                   help="Repeatable: one JSON object per source (nvd, osv, github)")

    p = subs.add_parser("remediate", help="Record fix outcome for a finding")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")
    p.add_argument("--purl", required=True)
    p.add_argument("--cve", required=True, metavar="ID")
    p.add_argument("--status", required=True, choices=sorted(REMEDIATE_STATUSES))
    p.add_argument("--action", required=True, choices=sorted(REMEDIATE_ACTIONS))
    p.add_argument("--old-version", default=None, dest="old_version")
    p.add_argument("--new-version", default=None, dest="new_version")
    p.add_argument("--blocker", default=None)
    p.add_argument("--compensating-control", action="append", default=None,
                   dest="compensating_control", metavar="CONTROL")
    p.add_argument("--rescan-recommendation", default=None, dest="rescan_recommendation",
                   choices=["APPROVE", "WARN", "REJECT"])
    p.add_argument("--diff", default=None, metavar="JSON",
                   help="Behavior diff JSON from diff-behavior.py")
    p.add_argument("--diff-file", default=None, dest="diff_file", metavar="PATH",
                   help="Path to a JSON file produced by diff-behavior.py (alternative to --diff)")
    p.add_argument("--notes", default=None)
    p.add_argument("--summary", default=None,
                   help="One or two plain-English sentences for the report describing what was done and why")
    p.add_argument("--acceptance", default=None, metavar="JSON",
                   help='JSON object recording the risk acceptance statement and its audit trail: '
                        '{"statement":"...","audit":{"author":"...","timestamp":"...","reason":"..."}}')
    p.add_argument("--remediated-at", default=None, dest="remediated_at", metavar="ISO",
                   help="Preserve a re-applied record's original decision moment (restore paths); "
                        "omit for a fresh decision, which stamps now")

    p = subs.add_parser("revert", help="Revert a finding's accepted_risk overlay (clear the acceptance stamp) — render-only, no re-scan")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")
    p.add_argument("--purl", required=True)
    p.add_argument("--cve", required=True, metavar="ID")

    p = subs.add_parser("accept-governance", help="Accept a package's governance block (freshness gate, etc.) — render-only overlay, no re-scan")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")
    p.add_argument("--purl", required=True)
    p.add_argument("--statement", default=None, help="The acceptance statement (what risk is accepted)")
    p.add_argument("--author", default=None, help="Audit: who accepted it")
    p.add_argument("--reason", default=None, help="Audit: business justification")
    p.add_argument("--timestamp", default=None, help="Audit: ISO timestamp (defaults to now)")
    p.add_argument("--clear", action="store_true",
                   help="Revert: remove the acceptance overlay from the package's blocked governance entries")

    p = subs.add_parser("implement", help="Record overall implementation result")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--file", action="append", default=None, metavar="PATH:CHANGE",
                   help="Repeatable: changed file as path:description")
    p.add_argument("--suite", default=None, help="Test suite name (pytest, npm test, …)")
    p.add_argument("--passed", type=int, default=None)
    p.add_argument("--failed", type=int, default=None)
    p.add_argument("--test-notes", default=None, dest="test_notes")

    p = subs.add_parser("assess-batch", help="Write reachability assessments for multiple findings in one atomic write")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--data", default=None, metavar="JSON",
                   help="JSON array of {manifest_id, purl, cve, assessment:{state, justification, detail, call_sites}} objects")
    p.add_argument("--data-file", default=None, metavar="PATH", dest="data_file",
                   help="Path to a JSON file containing the array (alternative to --data)")

    p = subs.add_parser("triage-batch", help="Write triage data for multiple findings in one atomic write")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--data", default=None, metavar="JSON",
                   help="JSON array of {manifest_id, purl, cve, triage:{...}} objects")
    p.add_argument("--data-file", default=None, metavar="PATH", dest="data_file",
                   help="Path to a JSON file containing the array (alternative to --data)")

    p = subs.add_parser("remediate-batch", help="Write remediation data for multiple findings in one atomic write")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--data", default=None, metavar="JSON",
                   help="JSON array of {manifest_id, purl, cve, remediation:{...}} objects")
    p.add_argument("--data-file", default=None, metavar="PATH", dest="data_file",
                   help="Path to a JSON file containing the array (alternative to --data)")

    p = subs.add_parser("findings", help="List all findings in compact form")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", default=None, metavar="UUID", help="Filter to a specific manifest")
    p.add_argument("--untriaged", action="store_true", help="Only findings with no triage data yet")
    p.add_argument("--unresolved", action="store_true", help="Only findings with no remediation record yet")
    p.add_argument("--uninvestigated", action="store_true", help="Only findings with no investigation record yet")
    p.add_argument("--purl", default=None, metavar="PURL", help="Filter to a specific package (substring match)")

    p = subs.add_parser("finding", help="Show full detail for one finding")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")
    p.add_argument("--purl", required=True)
    p.add_argument("--cve", required=True, metavar="ID")

    p = subs.add_parser("export", help="Export plan as JSON (stdout or --output file)")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--output", default=None, metavar="PATH",
                   help="Write to file instead of stdout")

    p = subs.add_parser("indicators", help="Print behavioral indicators for a package")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--purl", required=True)

    p = subs.add_parser("drop-manifest", help="Remove all data for a manifest from the plan")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")

    p = subs.add_parser("acceptance", help="Print acceptance rules stored in the plan")
    p.add_argument("--plan", required=True, metavar="PATH")

    p = subs.add_parser("modeling", help="Print the project's threat model (prose) stored in the plan")
    p.add_argument("--plan", required=True, metavar="PATH")

    p = subs.add_parser("sync-profile",
                        help="Reload a profile's acceptance rules + threat model into the plan's cached "
                             "metadata (no re-apply, no scan) so later actions read the current rules")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--profile", required=True, metavar="PATH")

    p = subs.add_parser("set-version-options",
                        help="Store alternate-version explorer results for one package")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")
    p.add_argument("--purl", required=True)
    p.add_argument("--data", default=None, metavar="JSON",
                   help="version_options JSON object (candidates + resolves/introduces/residual)")
    p.add_argument("--op-risk", default=None, dest="op_risk", metavar="JSON",
                   help="op_risk JSON object (latest, behind, *_behind, days_behind)")

    p = subs.add_parser("set-version-options-batch",
                        help="Store version_options/op_risk for many packages in one atomic write")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--data", default=None, metavar="JSON",
                   help="JSON array of {manifest_id, purl, version_options?, op_risk?} objects")
    p.add_argument("--data-file", default=None, metavar="PATH", dest="data_file",
                   help="Path to a JSON file containing the array (alternative to --data)")

    p = subs.add_parser("version-options",
                        help="Print stored version_options/op_risk for packages")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--purl", default=None, metavar="PURL", help="Filter to a package (substring match)")

    p = subs.add_parser("triage-version",
                        help="Record a reachability verdict for a candidate (alternate) version's "
                             "finding -- for auto-triaging a candidate's genuinely-new CVE")
    p.add_argument("--plan", required=True, metavar="PATH")
    p.add_argument("--manifest", required=True, metavar="UUID")
    p.add_argument("--purl", required=True, help="the INSTALLED package purl (owns the version_options)")
    p.add_argument("--version", required=True, help="the candidate version being triaged")
    p.add_argument("--cve", required=True, metavar="ID")
    p.add_argument("--state", required=True, choices=("exploitable", "not_affected", "in_triage"))
    p.add_argument("--justification", default=None)
    p.add_argument("--verdict", default=None)
    p.add_argument("--detail", default=None)
    p.add_argument("--confidence", default=None, choices=("heuristic", "taint_confirmed"))

    subs.add_parser("locate", help="Print absolute paths of all companion scripts as JSON")

    args = parser.parse_args()
    dispatch = {
        "create":           cmd_create,
        "refresh-package":  cmd_refresh_package,
        "tasks":            cmd_tasks,
        "stages":           cmd_stages,
        "working-on":       cmd_working_on,
        "assess":           cmd_assess,
        "assess-batch":     cmd_assess_batch,
        "investigate":      cmd_investigate,
        "triage-lookup":    cmd_triage_lookup,
        "component-check":  cmd_component_check,
        "actionability":    cmd_actionability,
        "set-target":       cmd_set_target,
        "target-flags":     cmd_target_flags,
        "triage":           cmd_triage,
        "triage-batch":     cmd_triage_batch,
        "remediate":        cmd_remediate,
        "remediate-batch":  cmd_remediate_batch,
        "revert":           cmd_revert,
        "accept-governance": cmd_accept_governance,
        "implement":        cmd_implement,
        "findings":         cmd_findings,
        "finding":          cmd_finding,
        "export":           cmd_export,
        "indicators":       cmd_indicators,
        "drop-manifest":    cmd_drop_manifest,
        "acceptance":       cmd_acceptance,
        "modeling":         cmd_modeling,
        "sync-profile":     cmd_sync_profile,
        "set-version-options":       cmd_set_version_options,
        "set-version-options-batch": cmd_set_version_options_batch,
        "version-options":           cmd_version_options,
        "triage-version":            cmd_triage_version,
        "locate":           cmd_locate,
    }
    sys.exit(dispatch[args.subcommand](args) or 0)


if __name__ == "__main__":
    main()
