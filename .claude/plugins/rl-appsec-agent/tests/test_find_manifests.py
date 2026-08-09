"""Tests for find-manifests.py — deterministic manifest/lock-file discovery + preference."""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
_SCRIPT = SCRIPTS_DIR / "find-manifests.py"


def _load(name, modname):
    spec = importlib.util.spec_from_file_location(modname, SCRIPTS_DIR / name)
    mod = importlib.util.module_from_spec(spec)
    with patch("sys.stdout"), patch("sys.stderr"):
        spec.loader.exec_module(mod)
    return mod


_dm = _load("find-manifests.py", "_find_manifests")


def _touch(dirpath: Path, *names):
    dirpath.mkdir(parents=True, exist_ok=True)
    for n in names:
        (dirpath / n).write_text("", encoding="utf-8")


def _cli(*args):
    r = subprocess.run(
        [sys.executable, str(_SCRIPT), *[str(a) for a in args]],
        capture_output=True, text=True, encoding="utf-8",
    )
    return r


# ---------------------------------------------------------------------------
# preference: a lock file wins over its source manifest
# ---------------------------------------------------------------------------

class TestLockPreference:
    def test_pypi_poetry_lock_preferred_over_pyproject(self, tmp_path):
        _touch(tmp_path, "pyproject.toml", "poetry.lock", "requirements.txt")
        entries = _dm.discover(tmp_path)
        assert len(entries) == 1
        e = entries[0]
        assert e["ecosystem"] == "pypi"
        assert Path(e["scan_target"]).name == "poetry.lock"
        assert e["kind"] == "lock"
        assert Path(e["source_manifest"]).name == "pyproject.toml"
        assert e["lock_regen"] == "poetry lock"
        assert e["recommended_scope"] == "release,transitive"
        assert set(e["supersedes"]) == {"pyproject.toml", "requirements.txt"}

    def test_pypi_uv_lock_regen(self, tmp_path):
        _touch(tmp_path, "pyproject.toml", "uv.lock")
        e = _dm.discover(tmp_path)[0]
        assert Path(e["scan_target"]).name == "uv.lock"
        assert e["lock_regen"] == "uv lock"

    def test_npm_package_lock_preferred(self, tmp_path):
        _touch(tmp_path, "package.json", "package-lock.json")
        e = _dm.discover(tmp_path)[0]
        assert e["ecosystem"] == "npm"
        assert Path(e["scan_target"]).name == "package-lock.json"
        assert e["lock_regen"] == "npm install --package-lock-only"
        assert e["supersedes"] == ["package.json"]

    def test_npm_pnpm_lock_preferred(self, tmp_path):
        _touch(tmp_path, "package.json", "pnpm-lock.yaml")
        e = _dm.discover(tmp_path)[0]
        assert Path(e["scan_target"]).name == "pnpm-lock.yaml"
        assert e["lock_regen"] == "pnpm install --lockfile-only"

    def test_gem_lock_preferred_over_gemfile(self, tmp_path):
        _touch(tmp_path, "Gemfile", "Gemfile.lock")
        e = _dm.discover(tmp_path)[0]
        assert e["ecosystem"] == "gem"
        assert Path(e["scan_target"]).name == "Gemfile.lock"
        assert Path(e["source_manifest"]).name == "Gemfile"
        assert e["lock_regen"] == "bundle lock --update {name}"


# ---------------------------------------------------------------------------
# fallback: no lock -> highest-priority source manifest, transitive NOT covered
# ---------------------------------------------------------------------------

class TestManifestFallback:
    def test_no_lock_falls_back_to_manifest(self, tmp_path):
        _touch(tmp_path, "pyproject.toml", "setup.cfg", "requirements.txt")
        e = _dm.discover(tmp_path)[0]
        assert e["kind"] == "manifest"
        assert Path(e["scan_target"]).name == "pyproject.toml"   # highest priority
        assert e["source_manifest"] == e["scan_target"]
        assert e["lock_regen"] is None
        assert e["recommended_scope"] == "release"
        assert set(e["supersedes"]) == {"setup.cfg", "requirements.txt"}

    def test_requirements_only(self, tmp_path):
        _touch(tmp_path, "requirements.txt")
        e = _dm.discover(tmp_path)[0]
        assert Path(e["scan_target"]).name == "requirements.txt"
        assert e["kind"] == "manifest"

    def test_gemspec_glob_manifest(self, tmp_path):
        _touch(tmp_path, "mygem.gemspec")
        e = _dm.discover(tmp_path)[0]
        assert e["ecosystem"] == "gem"
        assert Path(e["scan_target"]).name == "mygem.gemspec"
        assert e["kind"] == "manifest"

    def test_lock_without_source_manifest(self, tmp_path):
        # A lock present but its source manifest absent -> still scan the lock, source is null.
        _touch(tmp_path, "poetry.lock")
        e = _dm.discover(tmp_path)[0]
        assert Path(e["scan_target"]).name == "poetry.lock"
        assert e["source_manifest"] is None


# ---------------------------------------------------------------------------
# monorepo: multiple roots and ecosystems
# ---------------------------------------------------------------------------

class TestMonorepo:
    def test_multiple_roots_and_ecosystems(self, tmp_path):
        _touch(tmp_path, "package.json", "package-lock.json")          # npm at root
        _touch(tmp_path / "api", "pyproject.toml", "poetry.lock")      # pypi in api/
        _touch(tmp_path / "web", "Gemfile", "Gemfile.lock")           # gem in web/
        entries = _dm.discover(tmp_path)
        got = {(e["ecosystem"], Path(e["scan_target"]).name) for e in entries}
        assert got == {
            ("npm", "package-lock.json"),
            ("pypi", "poetry.lock"),
            ("gem", "Gemfile.lock"),
        }

    def test_prunes_vendor_dirs(self, tmp_path):
        _touch(tmp_path, "package.json", "package-lock.json")
        # a nested node_modules must NOT be discovered
        _touch(tmp_path / "node_modules" / "left-pad", "package.json")
        _touch(tmp_path / ".venv" / "x", "pyproject.toml")
        entries = _dm.discover(tmp_path)
        assert len(entries) == 1
        assert entries[0]["ecosystem"] == "npm"


# ---------------------------------------------------------------------------
# unsupported-only / empty
# ---------------------------------------------------------------------------

class TestUnsupported:
    def test_unsupported_files_ignored(self, tmp_path):
        # yarn.lock (dev), Pipfile, pom.xml, packages.config are not QA-released -> nothing found
        _touch(tmp_path, "yarn.lock", "Pipfile", "Pipfile.lock", "pom.xml", "packages.config")
        assert _dm.discover(tmp_path) == []

    def test_empty_dir(self, tmp_path):
        assert _dm.discover(tmp_path) == []


# ---------------------------------------------------------------------------
# source-of reverse map
# ---------------------------------------------------------------------------

class TestSourceOf:
    def test_source_of_poetry(self, tmp_path):
        _touch(tmp_path, "pyproject.toml", "poetry.lock")
        r = _dm.source_of(tmp_path / "poetry.lock")
        assert r["ecosystem"] == "pypi"
        assert Path(r["source_manifest"]).name == "pyproject.toml"
        assert r["source_manifest_name"] == "pyproject.toml"
        assert r["lock_regen"] == "poetry lock"

    def test_source_of_missing_source(self, tmp_path):
        _touch(tmp_path, "package-lock.json")   # no package.json beside it
        r = _dm.source_of(tmp_path / "package-lock.json")
        assert r["source_manifest"] is None
        assert r["source_manifest_name"] == "package.json"
        assert r["lock_regen"] == "npm install --package-lock-only"

    def test_source_of_unknown_returns_none(self, tmp_path):
        assert _dm.source_of(tmp_path / "requirements.txt") is None


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

class TestCLI:
    def test_discover_cli(self, tmp_path):
        _touch(tmp_path, "pyproject.toml", "poetry.lock")
        r = _cli("discover", "--project", tmp_path)
        assert r.returncode == 0, r.stderr
        data = json.loads(r.stdout)
        assert data[0]["kind"] == "lock"

    def test_discover_cli_missing_dir(self, tmp_path):
        r = _cli("discover", "--project", tmp_path / "nope")
        assert r.returncode == 2

    def test_source_of_cli(self, tmp_path):
        _touch(tmp_path, "pyproject.toml", "poetry.lock")
        r = _cli("source-of", "--lock", tmp_path / "poetry.lock")
        assert r.returncode == 0, r.stderr
        assert json.loads(r.stdout)["lock_regen"] == "poetry lock"

    def test_source_of_cli_unknown(self, tmp_path):
        r = _cli("source-of", "--lock", tmp_path / "requirements.txt")
        assert r.returncode == 3
        assert json.loads(r.stdout)["ok"] is False


# ---------------------------------------------------------------------------
# artifact target detection
# ---------------------------------------------------------------------------

def _wheel(root, venv=".venv", py="python3.11", dist="foo-1.0", tag="cp311-cp311-musllinux_1_2_aarch64"):
    d = root / venv / "lib" / py / "site-packages" / f"{dist}.dist-info"
    d.mkdir(parents=True, exist_ok=True)
    (d / "WHEEL").write_text(f"Wheel-Version: 1.0\nTag: {tag}\n", encoding="utf-8")


class TestParseWheelTag:
    """Tags are read for os/arch/libc-FAMILY only. The ABI and the manylinux VERSION are discarded on
    purpose: --target-abi narrows destructively and a :version floor means 'accept tags >= it'."""

    def test_musllinux_aarch64(self):
        assert _dm._parse_wheel_tag("cp311-cp311-musllinux_1_2_aarch64") == {
            "python": "3.11", "os": "linux", "arch": "arm64", "libc": "musl"}

    def test_manylinux_x86_64(self):
        assert _dm._parse_wheel_tag("cp312-cp312-manylinux_2_17_x86_64") == {
            "python": "3.12", "os": "linux", "arch": "x86_64", "libc": "glibc"}

    def test_pure_python_tag_establishes_nothing_platform(self):
        assert _dm._parse_wheel_tag("py3-none-any") == {}

    def test_windows_and_macos(self):
        assert _dm._parse_wheel_tag("cp312-cp312-win_amd64") == {
            "python": "3.12", "os": "windows", "arch": "x86_64"}
        assert _dm._parse_wheel_tag("cp312-cp312-macosx_11_0_arm64") == {
            "python": "3.12", "os": "macos", "arch": "arm64"}

    def test_non_cpython_recorded_cpython_implied(self):
        assert _dm._parse_wheel_tag("pp39-pypy39_pp73-linux_x86_64").get("implementation") == "pp"
        assert "implementation" not in _dm._parse_wheel_tag("cp312-cp312-manylinux_2_17_x86_64")

    def test_no_abi_or_manylinux_version_leaks(self):
        out = _dm._parse_wheel_tag("cp312-abi3-manylinux_2_17_x86_64")
        assert "abi" not in out and out["libc"] == "glibc"


class TestFloorVersion:
    def test_lower_bound_wins_over_order(self):
        # "<4.0,>=3.9" must not be misread as 4.0
        assert _dm._floor_version("<4.0,>=3.9") == "3.9"

    def test_caret_and_tilde(self):
        assert _dm._floor_version("^3.11") == "3.11"
        assert _dm._floor_version("~=3.10") == "3.10"

    def test_plain_range(self):
        assert _dm._floor_version(">=3.9,<4.0") == "3.9"

    def test_empty(self):
        assert _dm._floor_version("") is None


class TestDetectTarget:
    def test_always_complete_even_on_an_empty_project(self, tmp_path):
        # A partial target would silently select the HOST platform anyway, so detection always
        # returns python+os+arch and says so via source=fallback.
        t = _dm.detect_target(tmp_path)
        assert t["python"] and t["os"] and t["arch"]
        assert t["source"] == "fallback"

    def test_installed_wheel_is_ground_truth(self, tmp_path):
        _wheel(tmp_path)
        (tmp_path / "pyproject.toml").write_text('requires-python = ">=3.8"\n', encoding="utf-8")
        t = _dm.detect_target(tmp_path)
        # the WHEEL tag outranks requires-python, and establishes the whole platform
        assert (t["python"], t["os"], t["arch"], t["libc"]) == ("3.11", "linux", "arm64", "musl")
        assert t["source"] == "detected"

    def test_alpine_dockerfile_gives_musl(self, tmp_path):
        (tmp_path / "Dockerfile").write_text("FROM python:3.11-alpine\n", encoding="utf-8")
        t = _dm.detect_target(tmp_path)
        assert (t["python"], t["os"], t["libc"]) == ("3.11", "linux", "musl")

    def test_multistage_dockerfile_uses_the_runtime_stage(self, tmp_path):
        (tmp_path / "Dockerfile").write_text(
            "FROM python:3.12-slim AS build\nRUN pip install .\nFROM python:3.11-alpine\n",
            encoding="utf-8")
        t = _dm.detect_target(tmp_path)
        assert t["python"] == "3.11" and t["libc"] == "musl"   # the stage that ships, not the builder

    def test_dockerfile_platform_gives_arch(self, tmp_path):
        (tmp_path / "Dockerfile").write_text(
            "FROM --platform=linux/arm64 python:3.12-slim\n", encoding="utf-8")
        t = _dm.detect_target(tmp_path)
        assert t["arch"] == "arm64" and t["source"] == "detected"

    def test_requires_python_floor(self, tmp_path):
        (tmp_path / "pyproject.toml").write_text('requires-python = ">=3.10,<4.0"\n', encoding="utf-8")
        assert _dm.detect_target(tmp_path)["python"] == "3.10"

    def test_python_version_file(self, tmp_path):
        (tmp_path / ".python-version").write_text("3.9.18\n", encoding="utf-8")
        assert _dm.detect_target(tmp_path)["python"] == "3.9"

    def test_ci_matrix_takes_the_lowest(self, tmp_path):
        wf = tmp_path / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "ci.yml").write_text('        python-version: ["3.12", "3.10", "3.11"]\n', encoding="utf-8")
        assert _dm.detect_target(tmp_path)["python"] == "3.10"

    def test_never_emits_abi_or_version_floors(self, tmp_path):
        # C4/C5: precision the sources DO offer is deliberately discarded.
        _wheel(tmp_path, tag="cp311-abi3-manylinux_2_28_x86_64")
        t = _dm.detect_target(tmp_path)
        assert "abi" not in t
        assert ":" not in t.get("libc", "") and ":" not in t["os"]

    def test_libc_only_on_linux(self, tmp_path):
        _wheel(tmp_path, tag="cp312-cp312-macosx_11_0_arm64")
        assert "libc" not in _dm.detect_target(tmp_path)

    def test_evidence_names_each_source_once(self, tmp_path):
        (tmp_path / "Dockerfile").write_text("FROM python:3.11-alpine\n", encoding="utf-8")
        ev = _dm.detect_target(tmp_path)["evidence"]
        assert ev.count("FROM python:3.11-alpine") == 1

    def test_output_is_accepted_by_plan_parse_target(self, tmp_path):
        # The contract that matters: whatever detection emits must survive plan.py's hard gate.
        import importlib.util
        spec = importlib.util.spec_from_file_location("_plan_for_target", SCRIPTS_DIR / "plan.py")
        plan_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(plan_mod)
        _wheel(tmp_path)
        assert plan_mod.parse_target(_dm.detect_target(tmp_path))["arch"] == "arm64"


class TestDiscoverCarriesTarget:
    def test_pypi_root_gets_a_target(self, tmp_path):
        (tmp_path / "pyproject.toml").write_text('requires-python = ">=3.11"\n', encoding="utf-8")
        entry = _dm.discover(tmp_path)[0]
        assert entry["ecosystem"] == "pypi"
        assert entry["recommended_target"]["python"] == "3.11"

    def test_non_pypi_root_is_explicit_null(self, tmp_path):
        # explicit null distinguishes "not applicable" from "not run" -- selection is PyPI-only
        (tmp_path / "package.json").write_text("{}", encoding="utf-8")
        entry = _dm.discover(tmp_path)[0]
        assert entry["ecosystem"] == "npm" and entry["recommended_target"] is None


class TestTagAndMatrixRegressions:
    """Both cases below were real bugs: `x86_64` contains an underscore, so "last token" arch
    parsing yielded `64`; and a list-valued python-version only had its FIRST entry read."""

    def test_x86_64_arch_survives_its_own_underscore(self):
        for tag, expect in (("cp312-cp312-manylinux_2_17_x86_64", "x86_64"),
                            ("cp312-cp312-manylinux2014_x86_64", "x86_64"),
                            ("cp312-cp312-macosx_10_9_x86_64", "x86_64"),
                            ("cp312-cp312-linux_x86_64", "x86_64")):
            assert _dm._parse_wheel_tag(tag)["arch"] == expect, tag

    def test_legacy_manylinux_is_glibc(self):
        assert _dm._parse_wheel_tag("cp312-cp312-manylinux2014_x86_64")["libc"] == "glibc"

    def test_block_style_ci_matrix(self, tmp_path):
        wf = tmp_path / ".github" / "workflows"
        wf.mkdir(parents=True)
        (wf / "ci.yml").write_text(
            "\n".join(["    strategy:", "      matrix:", "        python-version:",
                       '          - "3.12"', '          - "3.10"', '          - "3.11"']) + "\n",
            encoding="utf-8")
        assert _dm.detect_target(tmp_path)["python"] == "3.10"
