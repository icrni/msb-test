"""Tests for lookup-policy.py — Spectra Assure policy catalogue lookup."""

import json



# ===================================================================
# Lookup by policy ID
# ===================================================================

class TestLookupById:

    def test_known_sq_id_exits_0(self, run):
        r = run("lookup-policy.py", "SQ31101")
        assert r.returncode == 0

    def test_output_contains_policy_id(self, run):
        r = run("lookup-policy.py", "SQ31101")
        assert "SQ31101" in r.stdout

    def test_output_contains_category(self, run):
        r = run("lookup-policy.py", "SQ31101")
        assert "vulnerabilities" in r.stdout

    def test_output_contains_severity(self, run):
        r = run("lookup-policy.py", "SQ31101")
        assert "High" in r.stdout

    def test_output_contains_safe_level_label(self, run):
        r = run("lookup-policy.py", "SQ31101")
        assert "SAFE Level" in r.stdout

    def test_safe_level_value_shown(self, run):
        # SQ31101 has rl-level: 2
        r = run("lookup-policy.py", "SQ31101")
        assert "2" in r.stdout

    def test_blocker_shown(self, run):
        # Blocker is conveyed via the Outcome row (❌ FAIL for SQ31101)
        r = run("lookup-policy.py", "SQ31101")
        assert "FAIL" in r.stdout

    def test_remediation_steps_shown(self, run):
        r = run("lookup-policy.py", "SQ31101")
        assert "update" in r.stdout.lower() or "fix" in r.stdout.lower()

    def test_hardening_policy_lookup(self, run):
        # SQ14101: Windows hardening — mitigation incompatible packers, SAFE Level 5
        r = run("lookup-policy.py", "SQ14101")
        assert r.returncode == 0
        assert "SQ14101" in r.stdout
        assert "hardening" in r.stdout
        assert "5" in r.stdout  # SAFE Level

    def test_hunting_th_prefix(self, run):
        r = run("lookup-policy.py", "TH15101")
        assert r.returncode == 0
        assert "TH15101" in r.stdout
        assert "hunting" in r.stdout

    def test_case_insensitive_input(self, run):
        r_upper = run("lookup-policy.py", "SQ31101")
        r_lower = run("lookup-policy.py", "sq31101")
        assert r_lower.returncode == 0
        assert r_lower.stdout == r_upper.stdout

    def test_unknown_id_exits_1(self, run):
        r = run("lookup-policy.py", "SQ99999")
        assert r.returncode == 1

    def test_unknown_id_error_on_stderr(self, run):
        r = run("lookup-policy.py", "SQ99999")
        assert "SQ99999" in r.stderr or "not found" in r.stderr.lower()


# ===================================================================
# Lookup by ID — JSON output
# ===================================================================

class TestLookupByIdJson:

    def test_returns_valid_json(self, run_json):
        data, _ = run_json("lookup-policy.py", "SQ31101")
        assert isinstance(data, dict)

    def test_json_has_id_field(self, run_json):
        data, _ = run_json("lookup-policy.py", "SQ31101")
        assert data["id"] == "SQ31101"

    def test_json_has_category(self, run_json):
        data, _ = run_json("lookup-policy.py", "SQ31101")
        assert data["category"] == "vulnerabilities"

    def test_json_has_severity(self, run_json):
        data, _ = run_json("lookup-policy.py", "SQ31101")
        assert data["severity"] == "high"

    def test_json_has_blocker(self, run_json):
        data, _ = run_json("lookup-policy.py", "SQ31101")
        assert data["blocker"] == "fail"

    def test_json_has_safe_level(self, run_json):
        # safe_level maps to rl-level; SQ31101 has rl-level: 2
        data, _ = run_json("lookup-policy.py", "SQ31101")
        assert data["safe_level"] == 2

    def test_json_safe_level_null_for_no_level(self, run_json):
        # TH15101 has rl-level: null
        data, _ = run_json("lookup-policy.py", "TH15101")
        assert data["safe_level"] is None

    def test_json_has_steps(self, run_json):
        data, _ = run_json("lookup-policy.py", "SQ31101")
        assert isinstance(data["steps"], list)
        assert len(data["steps"]) > 0

    def test_json_steps_have_type_and_content(self, run_json):
        data, _ = run_json("lookup-policy.py", "SQ31101")
        for step in data["steps"]:
            assert "type" in step
            assert "content" in step

    def test_json_has_label_and_description(self, run_json):
        data, _ = run_json("lookup-policy.py", "SQ31101")
        assert data["label"]
        assert data["description"]

    def test_json_hardening_safe_level_5(self, run_json):
        data, _ = run_json("lookup-policy.py", "SQ14101")
        assert data["safe_level"] == 5
        assert data["category"] == "hardening"


# ===================================================================
# Search
# ===================================================================

class TestSearch:

    def test_keyword_match_returns_results(self, run):
        # "mandated" appears in SQ31101 assessment label
        r = run("lookup-policy.py", "--search", "mandated")
        assert r.returncode == 0

    def test_search_output_contains_policy_id(self, run):
        r = run("lookup-policy.py", "--search", "mandated")
        assert "SQ31101" in r.stdout

    def test_search_shows_count(self, run):
        r = run("lookup-policy.py", "--search", "mandated")
        assert "polic" in r.stdout.lower()  # "policy" or "policies"

    def test_search_case_insensitive(self, run_json):
        data_lower, _ = run_json("lookup-policy.py", "--search", "mandated")
        data_upper, _ = run_json("lookup-policy.py", "--search", "MANDATED")
        ids_lower = {item["id"] for item in data_lower}
        ids_upper = {item["id"] for item in data_upper}
        assert ids_lower == ids_upper

    def test_no_match_exits_1(self, run):
        r = run("lookup-policy.py", "--search", "zzzthiscannotmatch999xyz")
        assert r.returncode == 1

    def test_no_match_error_on_stderr(self, run):
        r = run("lookup-policy.py", "--search", "zzzthiscannotmatch999xyz")
        assert "not found" in r.stderr.lower() or "no policies" in r.stderr.lower()

    def test_broad_search_returns_multiple(self, run):
        r = run("lookup-policy.py", "--search", "malware")
        # Table rows contain policy IDs inside box-drawing cells
        matches = [line for line in r.stdout.splitlines() if "SQ" in line or "TH" in line]
        assert len(matches) > 1

    def test_search_json_returns_list(self, run_json):
        data, _ = run_json("lookup-policy.py", "--search", "mandated")
        assert isinstance(data, list)
        assert len(data) > 0

    def test_search_json_items_have_id(self, run_json):
        data, _ = run_json("lookup-policy.py", "--search", "mandated")
        assert all("id" in item for item in data)

    def test_search_json_sq31101_present(self, run_json):
        data, _ = run_json("lookup-policy.py", "--search", "mandated")
        ids = [item["id"] for item in data]
        assert "SQ31101" in ids


# ===================================================================
# Category listing
# ===================================================================

class TestCategory:

    def test_known_category_exits_0(self, run):
        r = run("lookup-policy.py", "--category", "vulnerabilities")
        assert r.returncode == 0

    def test_vulnerabilities_has_7_policies(self, run):
        r = run("lookup-policy.py", "--category", "vulnerabilities")
        assert "7 policies" in r.stdout

    def test_hardening_has_77_policies(self, run):
        r = run("lookup-policy.py", "--category", "hardening")
        assert "77 policies" in r.stdout

    def test_category_output_contains_policy_ids(self, run):
        r = run("lookup-policy.py", "--category", "vulnerabilities")
        assert "SQ31101" in r.stdout

    def test_category_ids_sorted(self, run):
        r = run("lookup-policy.py", "--category", "vulnerabilities")
        lines = [line.strip() for line in r.stdout.splitlines() if line.strip().startswith("SQ")]
        ids = [line.split()[0] for line in lines]
        assert ids == sorted(ids)

    def test_category_shows_severity(self, run):
        r = run("lookup-policy.py", "--category", "vulnerabilities")
        assert "high" in r.stdout

    def test_unknown_category_exits_1(self, run):
        r = run("lookup-policy.py", "--category", "nonexistentcategory")
        assert r.returncode == 1

    def test_unknown_category_lists_valid_categories(self, run):
        r = run("lookup-policy.py", "--category", "nonexistentcategory")
        assert "vulnerabilities" in r.stderr or "vulnerabilities" in r.stdout

    def test_category_json_returns_list(self, run_json):
        data, _ = run_json("lookup-policy.py", "--category", "vulnerabilities")
        assert isinstance(data, list)
        assert len(data) == 7

    def test_category_json_items_have_required_fields(self, run_json):
        data, _ = run_json("lookup-policy.py", "--category", "vulnerabilities")
        for item in data:
            assert "id" in item
            assert "category" in item
            assert "severity" in item
            assert "safe_level" in item

    def test_category_json_all_same_category(self, run_json):
        data, _ = run_json("lookup-policy.py", "--category", "vulnerabilities")
        assert all(item["category"] == "vulnerabilities" for item in data)

    def test_hardening_category_json_count(self, run_json):
        data, _ = run_json("lookup-policy.py", "--category", "hardening")
        assert len(data) == 77


# ===================================================================
# List all categories
# ===================================================================

class TestList:

    def test_list_exits_0(self, run):
        r = run("lookup-policy.py", "--list")
        assert r.returncode == 0

    def test_list_shows_all_main_categories(self, run):
        r = run("lookup-policy.py", "--list")
        for cat in ["vulnerabilities", "hardening", "threats", "secrets", "licenses"]:
            assert cat in r.stdout

    def test_list_shows_policy_counts(self, run):
        r = run("lookup-policy.py", "--list")
        assert "7" in r.stdout   # vulnerabilities
        assert "77" in r.stdout  # hardening

    def test_list_shows_ui_labels(self, run):
        r = run("lookup-policy.py", "--list")
        assert "Known Vulnerabilities" in r.stdout or "Vulnerabilities" in r.stdout

    def test_list_json_returns_list(self, run_json):
        data, _ = run_json("lookup-policy.py", "--list")
        assert isinstance(data, list)

    def test_list_json_has_required_fields(self, run_json):
        data, _ = run_json("lookup-policy.py", "--list")
        for item in data:
            assert "category" in item
            assert "count" in item
            assert "label" in item

    def test_list_json_all_counts_positive(self, run_json):
        data, _ = run_json("lookup-policy.py", "--list")
        assert all(item["count"] > 0 for item in data)

    def test_list_json_vulnerabilities_count(self, run_json):
        data, _ = run_json("lookup-policy.py", "--list")
        vuln = next(i for i in data if i["category"] == "vulnerabilities")
        assert vuln["count"] == 7

    def test_list_json_hardening_count(self, run_json):
        data, _ = run_json("lookup-policy.py", "--list")
        hardening = next(i for i in data if i["category"] == "hardening")
        assert hardening["count"] == 77


# ===================================================================
# SAFE Level field
# ===================================================================

class TestSAFELevel:

    def test_safe_level_label_present_in_terminal_output(self, run):
        r = run("lookup-policy.py", "SQ31101")
        assert "SAFE Level" in r.stdout

    def test_safe_level_not_called_rl_level(self, run):
        r = run("lookup-policy.py", "SQ31101")
        assert "rl-level" not in r.stdout
        assert "rl_level" not in r.stdout

    def test_safe_level_5_for_sq14101(self, run):
        r = run("lookup-policy.py", "SQ14101")
        assert "SAFE Level" in r.stdout and "5" in r.stdout

    def test_safe_level_2_for_sq31101(self, run):
        r = run("lookup-policy.py", "SQ31101")
        assert "SAFE Level" in r.stdout and "2" in r.stdout

    def test_safe_level_null_shown_for_th_policy(self, run):
        # TH15101 has rl-level: null — should show a dash, not crash
        r = run("lookup-policy.py", "TH15101")
        assert r.returncode == 0
        assert "SAFE Level" in r.stdout


# ===================================================================
# Error handling
# ===================================================================

class TestErrorHandling:

    def test_no_args_exits_nonzero(self, run):
        r = run("lookup-policy.py")
        assert r.returncode != 0

    def test_no_args_prints_usage(self, run):
        r = run("lookup-policy.py")
        assert "usage" in r.stdout.lower() or "usage" in r.stderr.lower()

    def test_unknown_id_exits_1_not_2(self, run):
        r = run("lookup-policy.py", "SQ00000")
        assert r.returncode == 1

    def test_empty_string_id_exits_nonzero(self, run):
        r = run("lookup-policy.py", "")
        assert r.returncode != 0

    def test_all_commands_produce_valid_json(self, run):
        cases = [
            ("lookup-policy.py", "SQ31101"),
            ("lookup-policy.py", "--search", "mandated"),
            ("lookup-policy.py", "--category", "vulnerabilities"),
            ("lookup-policy.py", "--list"),
            ("lookup-policy.py", "--ranges"),
            ("lookup-policy.py", "--ranges", "hardening"),
        ]
        for args in cases:
            r = run(*args, "--json")
            assert r.returncode == 0, f"Failed for args {args}: {r.stderr}"
            data = json.loads(r.stdout)
            assert data is not None


# ===================================================================
# Range listing (--ranges)
# ===================================================================

class TestRanges:

    def test_ranges_all_exits_0(self, run):
        r = run("lookup-policy.py", "--ranges")
        assert r.returncode == 0

    def test_ranges_all_shows_categories(self, run):
        r = run("lookup-policy.py", "--ranges")
        assert "hardening" in r.stdout
        assert "hunting" in r.stdout

    def test_ranges_category_filter_hardening(self, run):
        r = run("lookup-policy.py", "--ranges", "hardening")
        assert r.returncode == 0
        assert "windows" in r.stdout
        assert "linux" in r.stdout

    def test_ranges_hunting_shows_behaviors(self, run):
        r = run("lookup-policy.py", "--ranges", "hunting")
        assert "behaviors" in r.stdout
        assert "networking" in r.stdout

    def test_ranges_unknown_category_exits_1(self, run):
        r = run("lookup-policy.py", "--ranges", "nonexistentcategory")
        assert r.returncode == 1

    def test_ranges_json_returns_list(self, run_json):
        data, _ = run_json("lookup-policy.py", "--ranges")
        assert isinstance(data, list)
        assert len(data) > 0

    def test_ranges_json_has_required_fields(self, run_json):
        data, _ = run_json("lookup-policy.py", "--ranges")
        for item in data:
            assert "category" in item
            assert "label" in item
            assert "prefix" in item
            assert "first" in item
            assert "last" in item

    def test_ranges_json_hardening_has_windows_and_linux(self, run_json):
        data, _ = run_json("lookup-policy.py", "--ranges", "hardening")
        labels = [item["label"] for item in data]
        assert "windows" in labels
        assert "linux" in labels

    def test_ranges_json_hardening_windows_boundaries(self, run_json):
        data, _ = run_json("lookup-policy.py", "--ranges", "hardening")
        windows = next(item for item in data if item["label"] == "windows")
        assert windows["first"] == 14101
        assert windows["last"] == 14162
        assert windows["prefix"] == "SQ"

    def test_ranges_json_hunting_prefix_is_th(self, run_json):
        data, _ = run_json("lookup-policy.py", "--ranges", "hunting")
        assert all(item["prefix"] == "TH" for item in data)


# ===================================================================
# Range field in policy JSON output
# ===================================================================

class TestRangeInPolicyLookup:

    def test_json_has_range_field(self, run_json):
        data, _ = run_json("lookup-policy.py", "SQ14101")
        assert "range" in data

    def test_range_label_windows_for_sq14101(self, run_json):
        data, _ = run_json("lookup-policy.py", "SQ14101")
        assert data["range"] is not None
        assert data["range"]["label"] == "windows"

    def test_range_boundaries_for_sq14101(self, run_json):
        data, _ = run_json("lookup-policy.py", "SQ14101")
        r = data["range"]
        assert r["first"] == 14101
        assert r["last"] == 14162
        assert r["prefix"] == "SQ"

    def test_range_label_null_for_no_subrange(self, run_json):
        # SQ31101 is in vulnerabilities — range has id-label: null
        data, _ = run_json("lookup-policy.py", "SQ31101")
        assert data["range"] is not None
        assert data["range"]["label"] is None

    def test_range_category_correct_for_mid_range_code(self, run_json):
        # SQ14125 falls in the windows hardening range 14101–14162
        data, _ = run_json("lookup-policy.py", "SQ14125")
        assert data["range"]["category"] == "hardening"
        assert data["range"]["label"] == "windows"

    def test_range_label_behaviors_for_th15101(self, run_json):
        data, _ = run_json("lookup-policy.py", "TH15101")
        assert data["range"] is not None
        assert data["range"]["label"] == "behaviors"

    def test_range_present_in_search_json_results(self, run_json):
        data, _ = run_json("lookup-policy.py", "--search", "mandated")
        for item in data:
            assert "range" in item

    def test_range_present_in_category_json_results(self, run_json):
        data, _ = run_json("lookup-policy.py", "--category", "hardening")
        for item in data:
            assert "range" in item
            assert item["range"] is not None
