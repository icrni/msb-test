"""Tests for taint-check.py (opengrep taint-reachability check).

All tests run WITHOUT opengrep installed: the pure functions are exercised directly with fixture
JSON, and main() is driven through its single subprocess seam (run_opengrep), which is
monkeypatched to return canned CompletedProcess objects. Nothing here invokes a real opengrep.
"""

import importlib.util
import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"


def _load(name, modname):
    spec = importlib.util.spec_from_file_location(modname, SCRIPTS_DIR / name)
    mod = importlib.util.module_from_spec(spec)
    with patch("sys.stdout"), patch("sys.stderr"):   # both reconfigure at import
        spec.loader.exec_module(mod)
    return mod


_tc = _load("taint-check.py", "_taint_check")


class _FakeCP:
    """Stand-in for subprocess.CompletedProcess."""
    def __init__(self, returncode, stdout, stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def _canned(results):
    return json.dumps({"results": results, "errors": []})


# ---------------------------------------------------------------------------
# resolve_opengrep_bin
# ---------------------------------------------------------------------------

class TestResolveBin:
    def test_explicit_wins(self, monkeypatch):
        monkeypatch.setenv("RL_OPENGREP_BIN", "from-env")
        monkeypatch.setattr(_tc.shutil, "which", lambda n: "from-path")
        assert _tc.resolve_opengrep_bin("explicit") == "explicit"

    def test_env_over_path(self, monkeypatch):
        monkeypatch.setenv("RL_OPENGREP_BIN", "from-env")
        monkeypatch.setattr(_tc.shutil, "which", lambda n: "from-path")
        assert _tc.resolve_opengrep_bin(None) == "from-env"

    def test_path_fallback(self, monkeypatch):
        monkeypatch.delenv("RL_OPENGREP_BIN", raising=False)
        monkeypatch.setattr(_tc.shutil, "which", lambda n: "/usr/bin/opengrep")
        assert _tc.resolve_opengrep_bin(None) == "/usr/bin/opengrep"

    def test_none_when_absent(self, monkeypatch):
        monkeypatch.delenv("RL_OPENGREP_BIN", raising=False)
        monkeypatch.setattr(_tc.shutil, "which", lambda n: None)
        assert _tc.resolve_opengrep_bin(None) is None


# ---------------------------------------------------------------------------
# render_rule (against the real bundled templates)
# ---------------------------------------------------------------------------

class TestRenderRule:
    @pytest.mark.parametrize("lang", ["python", "javascript", "ruby"])
    @pytest.mark.parametrize("variant", ["with", "without"])
    def test_all_templates_have_sentinel_and_render(self, lang, variant):
        template = _tc._template_text(lang, variant)
        assert _tc._SINK_TOKEN in template
        out = _tc.render_rule(template, ["requests.get(...)"])
        assert _tc._SINK_TOKEN not in out
        assert "- pattern: 'requests.get(...)'" in out

    def test_multiple_sinks_each_get_a_line(self):
        template = _tc._template_text("python", "with")
        out = _tc.render_rule(template, ["a(...)", "b(...)"])
        assert "- pattern: 'a(...)'" in out
        assert "- pattern: 'b(...)'" in out

    def test_single_quote_escaped(self):
        template = _tc._template_text("python", "with")
        out = _tc.render_rule(template, ["foo('x')"])
        assert "- pattern: 'foo(''x'')'" in out

    def test_empty_sink_list_raises(self):
        template = _tc._template_text("python", "with")
        with pytest.raises(ValueError):
            _tc.render_rule(template, [])

    def test_missing_sentinel_raises(self):
        with pytest.raises(ValueError):
            _tc.render_rule("rules: []\n", ["x(...)"])

    def test_comment_mention_not_substituted(self):
        # A prose mention of the token in a comment must NOT be treated as the sentinel.
        template = "# see __RL_SINK_PLACEHOLDER__ below\n      - pattern: __RL_SINK_PLACEHOLDER__\n"
        out = _tc.render_rule(template, ["x(...)"])
        assert "# see __RL_SINK_PLACEHOLDER__ below" in out          # comment left intact
        assert out.count("- pattern: 'x(...)'") == 1                 # replaced exactly once


# ---------------------------------------------------------------------------
# parse_opengrep_json
# ---------------------------------------------------------------------------

class TestParseJson:
    def test_valid(self):
        assert _tc.parse_opengrep_json('{"results": [{"check_id": "x"}]}') == [{"check_id": "x"}]

    def test_empty_results(self):
        assert _tc.parse_opengrep_json('{"results": []}') == []

    def test_invalid_json_returns_none(self):
        assert _tc.parse_opengrep_json("not json at all") is None

    def test_missing_results_returns_none(self):
        assert _tc.parse_opengrep_json('{"errors": []}') is None

    def test_non_dict_returns_none(self):
        assert _tc.parse_opengrep_json("[]") is None


# ---------------------------------------------------------------------------
# split_by_rule
# ---------------------------------------------------------------------------

class TestSplitByRule:
    def test_partitions_by_suffix(self):
        results = [
            {"check_id": "some/path.rl-taint-with-sanitizers"},
            {"check_id": "other.rl-taint-without-sanitizers"},
            {"check_id": "unrelated-rule"},
        ]
        w, wo = _tc.split_by_rule(results)
        assert len(w) == 1 and w[0]["check_id"].endswith("with-sanitizers")
        assert len(wo) == 1 and wo[0]["check_id"].endswith("without-sanitizers")

    def test_without_not_swallowed_by_with(self):
        # 'without-sanitizers' must never be counted as a 'with-sanitizers' hit.
        w, wo = _tc.split_by_rule([{"check_id": "rl-taint-without-sanitizers"}])
        assert w == [] and len(wo) == 1


# ---------------------------------------------------------------------------
# call_sites_from
# ---------------------------------------------------------------------------

class TestCallSites:
    def test_dedup_sort_and_relativize(self):
        results = [
            {"path": "/proj/a.py", "start": {"line": 34}},
            {"path": "/proj/a.py", "start": {"line": 34}},   # dup
            {"path": "/proj/b.py", "start": {"line": 2}},
        ]
        assert _tc.call_sites_from(results, project_root="/proj") == ["a.py:34", "b.py:2"]

    def test_missing_location_skipped(self):
        assert _tc.call_sites_from([{"path": "a.py"}, {"start": {"line": 1}}]) == []


# ---------------------------------------------------------------------------
# dataflow_trace_to_taint_path
# ---------------------------------------------------------------------------

class TestDataflowTrace:
    def test_tuple_shape_source_step_sink(self):
        res = {"path": "scrapers/base.py", "start": {"line": 34}, "extra": {"dataflow_trace": {
            "taint_source": ["Call", [{"path": "scrapers/base.py", "start": {"line": 9}},
                                      'request.args.get("u")']],
            "intermediate_vars": [{"location": {"path": "scrapers/base.py", "start": {"line": 20}},
                                   "content": "url = build(u)"}],
            "taint_sink": ["Call", [{"path": "scrapers/base.py", "start": {"line": 34}},
                                    "requests.get(url)"]],
        }}}
        tp = _tc.dataflow_trace_to_taint_path(res, "requests.get(...)", project_root=".")
        assert [s["role"] for s in tp] == ["source", "step", "sink"]
        assert tp[0]["line"] == 9 and tp[0]["label"] == 'request.args.get("u")'
        assert tp[1]["line"] == 20
        assert tp[2]["line"] == 34 and tp[2]["label"] == "requests.get(url)"

    def test_dict_shape_source_sink(self):
        res = {"extra": {"dataflow_trace": {
            "taint_source": {"location": {"path": "a.py", "start": {"line": 3}}, "content": "req.query"},
            "taint_sink": {"location": {"path": "a.py", "start": {"line": 7}}, "content": "sink()"},
        }}}
        tp = _tc.dataflow_trace_to_taint_path(res, "sink()", project_root=".")
        assert [(s["role"], s["line"]) for s in tp] == [("source", 3), ("sink", 7)]

    def test_missing_trace_returns_empty(self):
        assert _tc.dataflow_trace_to_taint_path({"path": "a.py", "start": {"line": 1}}, "x") == []

    def test_sink_falls_back_to_result_location(self):
        # dataflow_trace present with a source but no explicit taint_sink -> use the result's own loc
        res = {"path": "a.py", "start": {"line": 50}, "extra": {"dataflow_trace": {
            "taint_source": {"location": {"path": "a.py", "start": {"line": 5}}, "content": "src"},
        }}}
        tp = _tc.dataflow_trace_to_taint_path(res, "the_sink", project_root=".")
        assert [s["role"] for s in tp] == ["source", "sink"]
        assert tp[1]["line"] == 50 and tp[1]["label"] == "the_sink"


# ---------------------------------------------------------------------------
# classify
# ---------------------------------------------------------------------------

class TestClassify:
    def test_with_hits_exploitable(self):
        assert _tc.classify(["x"], ["x"]) == ("exploitable", None, "taint_confirmed")

    def test_without_only_sanitized(self):
        assert _tc.classify([], ["x"]) == (
            "not_affected", "inline_mitigations_already_exist", "taint_confirmed")

    def test_neither_no_dataflow(self):
        # "Neither fired" is absence of evidence from an intraprocedural engine (cross-function
        # flows are invisible), NOT proof of no flow -- so it must carry the default heuristic
        # confidence, never taint_confirmed.
        assert _tc.classify([], []) == (
            "not_affected", "no_tainted_dataflow_to_sink", "heuristic")


# ---------------------------------------------------------------------------
# main() -- driven through the run_opengrep seam
# ---------------------------------------------------------------------------

class TestMain:
    def _run(self, monkeypatch, tmp_path, results=None, cp=None, raise_exc=None):
        def fake_run(cmd, timeout):
            if raise_exc is not None:
                raise raise_exc
            return cp if cp is not None else _FakeCP(0, _canned(results or []))
        monkeypatch.setattr(_tc, "run_opengrep", fake_run)
        argv = ["--project-root", str(tmp_path), "--language", "python",
                "--sink-pattern", "requests.get(...)", "--opengrep-bin", "fake-opengrep"]
        return _tc.main(argv)

    def _out(self, capsys):
        return json.loads(capsys.readouterr().out)

    def test_exploitable(self, monkeypatch, tmp_path, capsys):
        results = [
            {"check_id": "with-sanitizers.rl-taint-with-sanitizers",
             "path": str(tmp_path / "app.py"), "start": {"line": 34},
             "extra": {"dataflow_trace": {
                 "taint_source": {"location": {"path": str(tmp_path / "app.py"),
                                               "start": {"line": 9}}, "content": "request.args"},
                 "taint_sink": {"location": {"path": str(tmp_path / "app.py"),
                                             "start": {"line": 34}}, "content": "requests.get(u)"}}}},
            {"check_id": "x.rl-taint-without-sanitizers",
             "path": str(tmp_path / "app.py"), "start": {"line": 34}},
        ]
        rc = self._run(monkeypatch, tmp_path, results=results)
        out = self._out(capsys)
        assert rc == 0 and out["ok"] is True
        assert out["state"] == "exploitable" and out["justification"] is None
        assert out["confidence"] == "taint_confirmed"
        assert out["call_sites"] == ["app.py:34"]
        assert [s["role"] for s in out["taint_path"]] == ["source", "sink"]

    def test_sanitized(self, monkeypatch, tmp_path, capsys):
        # only the without-sanitizers variant fires -> tainted but sanitized
        results = [{"check_id": "x.rl-taint-without-sanitizers",
                    "path": str(tmp_path / "app.py"), "start": {"line": 34}}]
        rc = self._run(monkeypatch, tmp_path, results=results)
        out = self._out(capsys)
        assert rc == 0 and out["state"] == "not_affected"
        assert out["justification"] == "inline_mitigations_already_exist"
        assert out["confidence"] == "taint_confirmed"
        assert out["call_sites"] == ["app.py:34"]

    def test_no_tainted_dataflow(self, monkeypatch, tmp_path, capsys):
        rc = self._run(monkeypatch, tmp_path, results=[])
        out = self._out(capsys)
        assert rc == 0 and out["state"] == "not_affected"
        assert out["justification"] == "no_tainted_dataflow_to_sink"
        assert out["confidence"] == "heuristic"   # intraprocedural absence-of-evidence, not proof
        assert out["call_sites"] == []
        assert out["taint_path"] == []

    def test_binary_not_found(self, monkeypatch, tmp_path, capsys):
        monkeypatch.delenv("RL_OPENGREP_BIN", raising=False)
        monkeypatch.setattr(_tc.shutil, "which", lambda n: None)
        rc = _tc.main(["--project-root", str(tmp_path), "--language", "python",
                       "--sink-pattern", "x(...)"])
        out = self._out(capsys)
        assert rc == 3 and out["ok"] is False and out["reason"] == "binary_not_found"

    def test_timeout(self, monkeypatch, tmp_path, capsys):
        rc = self._run(monkeypatch, tmp_path,
                       raise_exc=subprocess.TimeoutExpired(cmd="opengrep", timeout=60))
        out = self._out(capsys)
        assert rc == 3 and out["reason"] == "timeout"

    def test_binary_not_runnable(self, monkeypatch, tmp_path, capsys):
        rc = self._run(monkeypatch, tmp_path, raise_exc=FileNotFoundError("no such file"))
        out = self._out(capsys)
        assert rc == 3 and out["reason"] == "binary_not_found"

    def test_bad_output_returncode_zero(self, monkeypatch, tmp_path, capsys):
        rc = self._run(monkeypatch, tmp_path, cp=_FakeCP(0, "this is not json"))
        out = self._out(capsys)
        assert rc == 3 and out["reason"] == "bad_output"

    def test_engine_error_nonzero(self, monkeypatch, tmp_path, capsys):
        rc = self._run(monkeypatch, tmp_path, cp=_FakeCP(2, "boom", stderr="fatal: crash"))
        out = self._out(capsys)
        assert rc == 3 and out["reason"] == "engine_error"

    def test_taint_mode_missing_sink_pattern_is_bad_usage(self, tmp_path, capsys):
        # --sink-pattern is no longer argparse-required (so --trace-callers can omit it), but taint
        # mode must still reject its absence rather than crash.
        rc = _tc.main(["--project-root", str(tmp_path), "--language", "python",
                       "--opengrep-bin", "fake"])
        out = self._out(capsys)
        assert rc == 2 and out["ok"] is False and out["reason"] == "bad_usage"


# ---------------------------------------------------------------------------
# --trace-callers structural mode (no opengrep)
# ---------------------------------------------------------------------------

class TestEnclosingFunction:
    def test_python_sink_in_body(self):
        lines = ["def handler(request):", "    x = request.args", "    return sink(x)"]
        enc = _tc.enclosing_function(lines, 3, "python")
        assert enc == {"func": "handler", "line": 1, "indent": 0}

    def test_python_nested_picks_inner(self):
        lines = ["def outer():", "    def inner():", "        sink()", "    inner()"]
        enc = _tc.enclosing_function(lines, 3, "python")
        assert enc["func"] == "inner"

    def test_def_line_itself_falls_back(self):
        lines = ["def foo():", "    pass"]
        assert _tc.enclosing_function(lines, 1, "python")["func"] == "foo"

    def test_out_of_range_returns_none(self):
        assert _tc.enclosing_function(["def a():"], 99, "python") is None

    def test_ruby_def(self):
        lines = ["class C", "  def show", "    sink()", "  end", "end"]
        assert _tc.enclosing_function(lines, 3, "ruby")["func"] == "show"

    def test_js_arrow_const(self):
        lines = ["const load = (req, res) => {", "  sink(req.query)", "}"]
        assert _tc.enclosing_function(lines, 2, "javascript")["func"] == "load"


class TestClassifyFunction:
    def test_flask_route_anonymous(self):
        lines = ["@app.route('/u')", "def view(u):", "    pass"]
        assert _tc.classify_function(lines, 2, "python") == {"kind": "http_route", "actor": "anonymous_web"}

    def test_auth_decorator_wins_over_route(self):
        lines = ["@app.route('/u')", "@login_required", "def view(u):", "    pass"]
        assert _tc.classify_function(lines, 3, "python")["actor"] == "authenticated_web"

    def test_admin_decorator_wins(self):
        lines = ["@app.route('/a')", "@login_required", "@admin_required", "def panel():", "    pass"]
        assert _tc.classify_function(lines, 4, "python")["actor"] == "admin_web"

    def test_django_request_view(self):
        lines = ["def index(request):", "    pass"]
        assert _tc.classify_function(lines, 1, "python")["actor"] == "anonymous_web"

    def test_click_cli(self):
        lines = ["@click.command()", "def run():", "    pass"]
        assert _tc.classify_function(lines, 2, "python") == {"kind": "cli", "actor": "operator_cli"}

    def test_celery_task(self):
        lines = ["@shared_task", "def crunch(x):", "    pass"]
        assert _tc.classify_function(lines, 2, "python")["actor"] == "background_job"

    def test_path_hint_controllers(self):
        lines = ["def show(id):", "    pass"]
        hit = _tc.classify_function(lines, 1, "python", path="app/controllers/user.py")
        assert hit["actor"] == "anonymous_web"

    def test_internal_function_is_none(self):
        lines = ["def helper(x):", "    return x + 1"]
        assert _tc.classify_function(lines, 1, "python", path="lib/util.py") is None


class TestFindCallers:
    def test_finds_plain_and_method_calls(self):
        files = {
            "a.py": ["def caller():", "    process(1)"],
            "b.py": ["def other():", "    self.process(2)"],
            "c.py": ["def process(x):", "    return x"],   # the def, must be skipped
        }
        sites = _tc.find_callers(files, "process")
        assert ("a.py", 2) in sites and ("b.py", 2) in sites
        assert ("c.py", 1) not in sites

    def test_anonymous_returns_empty(self):
        assert _tc.find_callers({"a.py": ["<anonymous>("]}, "<anonymous>") == []


class TestTraceCallers:
    def test_cross_function_reaches_anonymous_route(self):
        # sink lives in a helper two hops below a Flask route -> the flow opengrep taint can't see.
        files = {
            "api/views.py": [
                "@app.route('/upload')",       # 1
                "def upload():",               # 2
                "    data = request.files",    # 3
                "    return process(data)",    # 4
            ],
            "svc/img.py": [
                "def process(data):",          # 1
                "    return _render(data)",    # 2
            ],
            "svc/render.py": [
                "def _render(data):",          # 1
                "    return yaml.load(data)",  # 2  <- sink
            ],
        }
        res = _tc.trace_callers(files, [("svc/render.py", 2)], "python", max_depth=3)
        assert res["reached_entry"] is True
        assert res["entry_points"][0]["actor"] == "anonymous_web"
        assert res["entry_points"][0]["func"] == "upload"
        # chain runs entry -> ... -> sink
        chain_funcs = [c["func"] for c in res["caller_chains"][0]]
        assert chain_funcs[0] == "upload" and chain_funcs[-1] == "_render"

    def test_no_entry_point_reached(self):
        files = {
            "lib/a.py": ["def helper():", "    return core()"],
            "lib/core.py": ["def core():", "    return yaml.load(x)"],
        }
        res = _tc.trace_callers(files, [("lib/core.py", 2)], "python", max_depth=3)
        assert res["reached_entry"] is False
        assert res["entry_points"] == []

    def test_depth_limit_respected(self):
        # route is 2 hops up but max_depth=1 stops before reaching it.
        files = {
            "views.py": ["@app.route('/x')", "def v():", "    return mid()"],
            "mid.py": ["def mid():", "    return low()"],
            "low.py": ["def low():", "    return yaml.load(x)"],
        }
        res = _tc.trace_callers(files, [("low.py", 2)], "python", max_depth=1)
        assert res["reached_entry"] is False

    def test_most_untrusted_entry_first(self):
        files = {
            "web.py": ["@app.route('/x')", "def pub():", "    return shared()"],
            "cli.py": ["@click.command()", "def run():", "    return shared()"],
            "svc.py": ["def shared():", "    return sink(x)"],
        }
        res = _tc.trace_callers(files, [("svc.py", 2)], "python", max_depth=2)
        actors = [e["actor"] for e in res["entry_points"]]
        assert actors[0] == "anonymous_web"        # ranked ahead of operator_cli
        assert set(actors) == {"anonymous_web", "operator_cli"}

    def test_sink_site_missing_file_skipped(self):
        res = _tc.trace_callers({}, [("gone.py", 3)], "python")
        assert res["reached_entry"] is False


class TestTraceCallersMain:
    def _tree(self, tmp_path, files):
        for rel, text in files.items():
            p = tmp_path / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")

    def _out(self, capsys):
        return json.loads(capsys.readouterr().out)

    def test_end_to_end_reaches_route(self, tmp_path, capsys):
        self._tree(tmp_path, {
            "api/views.py": "@app.route('/u')\ndef upload():\n    d = request.files\n    return work(d)\n",
            "svc/work.py": "def work(d):\n    return yaml.load(d)\n",
        })
        rc = _tc.main(["--project-root", str(tmp_path), "--language", "python",
                       "--trace-callers", "--sink-site", "svc/work.py:2", "--max-depth", "3"])
        out = self._out(capsys)
        assert rc == 0 and out["ok"] is True and out["mode"] == "trace-callers"
        assert out["reached_entry"] is True
        assert out["entry_points"][0]["actor"] == "anonymous_web"

    def test_prunes_test_dirs(self, tmp_path, capsys):
        # a caller that lives under tests/ must NOT count as reachability.
        self._tree(tmp_path, {
            "svc/work.py": "def work(d):\n    return yaml.load(d)\n",
            "tests/test_work.py": "@app.route('/u')\ndef fake():\n    return work(1)\n",
        })
        rc = _tc.main(["--project-root", str(tmp_path), "--language", "python",
                       "--trace-callers", "--sink-site", "svc/work.py:2"])
        out = self._out(capsys)
        assert rc == 0 and out["reached_entry"] is False

    def test_missing_sink_site_bad_usage(self, tmp_path, capsys):
        rc = _tc.main(["--project-root", str(tmp_path), "--language", "python", "--trace-callers"])
        out = self._out(capsys)
        assert rc == 2 and out["ok"] is False and out["reason"] == "bad_usage"

    def test_malformed_sink_site_bad_usage(self, tmp_path, capsys):
        rc = _tc.main(["--project-root", str(tmp_path), "--language", "python",
                       "--trace-callers", "--sink-site", "no-line-number"])
        out = self._out(capsys)
        assert rc == 2 and out["reason"] == "bad_usage"
