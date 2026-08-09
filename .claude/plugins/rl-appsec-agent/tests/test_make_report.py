"""Tests for make-report.py — remediation plan HTML report generator."""

import importlib.util as _ilu
import json
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
SCRIPT = str(SCRIPTS_DIR / "make-report.py")


# ---------------------------------------------------------------------------
# Minimal plan fixture
# ---------------------------------------------------------------------------

_PLAN = {
    "analysis": {
        "report": {
            "project": "/work/my-project",
            "manifests": [
                {
                    "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                    "file": "requirements.txt",
                    "report": "pypi.rl-protect.report.json",
                    "assessed_at": "2026-05-09T10:00:00+02:00",
                }
            ],
            "triaged_at":    "2026-05-09T11:00:00+02:00",
            "remediated_at": None,
        },
        "implementation": None,
        "packages": [
            {
                "purl":            "pkg:pypi/requests@2.33.1",
                "manifest_id":     "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "recommendation":  "WARN",
                "effective_status": "WARN",
                "license":         "Permissive (Apache-2.0)",
                "published":       "2025-01-01T00:00:00+00:00",
                "report_url":      "https://secure.software/example",
                "dependencies":    [],
                "governance":      [],
                "classifications": [],
                "overrides":       [],
                "policy_violations": {
                    "SQ31104": {
                        "status":      "fail",
                        "description": "Detected presence of critical severity vulnerabilities.",
                        "violations":  1,
                        "override":    None,
                    }
                },
                "findings": [
                    {
                        "id":       "CVE-2024-39689",
                        "type":     "vulnerability",
                        "priority": 2,
                        "label":    "Certifi removes GLOBALTRUST root CA certificates.",
                        "assessment": {
                            "status": "warning",
                            "cvss":   {"version": 3, "score": 7.5, "vector": None},
                            "exploit": ["UNPROVEN"],
                            "reachability": {
                                "state":         "exploitable",
                                "justification": None,
                                "detail":        "requests used in scrapers/base.py",
                                "call_sites":    ["scrapers/base.py:26"],
                            },
                            "recommendation": None,
                            "notes": "",
                        },
                        "triage": {
                            "verdict":             "CONFIRMED",
                            "severity_adjustment": "UNCHANGED",
                            "notes":               "requests is actively used; certifi CA removal is a runtime risk.",
                            "triaged_at":          "2026-05-09T11:00:00+02:00",
                            "sources":             [],
                        },
                        "remediation":  None,
                        "investigation": None,
                    }
                ],
            },
            {
                "purl":            "pkg:npm/ua-parser-js@0.7.29",
                "manifest_id":     "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "recommendation":  "REJECT",
                "effective_status": "REJECT",
                "license":         "MIT",
                "published":       "2021-10-22T00:00:00+00:00",
                "report_url":      "",
                "dependencies":    [],
                "governance":      [],
                "policy_violations": {},
                "classifications": [
                    {"result": "Script-Shell.Downloader.SupplyChain",
                     "status": "Malicious",
                     "hashes": {"sha256": "abc123"}},
                ],
                "overrides": [],
                "findings": [
                    {
                        "id":       "SQ30109",
                        "type":     "threats",
                        "priority": 0,
                        "label":    "Analyst-vetted malware found.",
                        "assessment": {
                            "status": "fail",
                            "cvss":   None,
                            "exploit": [],
                            "reachability": None,
                            "recommendation": None,
                            "notes": "",
                        },
                        "triage": {
                            "verdict":             "CONFIRMED_MALWARE",
                            "severity_adjustment": "UNCHANGED",
                            "notes":               "",
                            "triaged_at":          "2026-05-09T11:00:00+02:00",
                        },
                        "remediation": None,
                        "investigation": {
                            "investigated_at": "2026-05-09T11:30:00+02:00",
                            "infected_files":  ["vendor/evil.whl"],
                            "call_sites":      ["src/install.py:12"],
                            "indicators":      ["malware_download", "network_communication", "persistence"],
                            "exposure":        "At npm install time, shell scripts download a crypto-miner from hardcoded IPs.",
                            "notes":           "no clean version for diff",
                        },
                    }
                ],
            },
        ],
    }
}

@pytest.fixture
def plan_file(tmp_path):
    p = tmp_path / "rl-protect.remediation-plan.json"
    p.write_text(json.dumps(_PLAN), encoding="utf-8")
    return p


def _run(plan_file, *extra_args):
    return subprocess.run(
        [sys.executable, SCRIPT, "--plan", str(plan_file), *extra_args],
        capture_output=True, text=True, encoding="utf-8",
    )


# ---------------------------------------------------------------------------
# HTML structure
# ---------------------------------------------------------------------------

class TestHtmlStructure:
    def test_valid_html_doctype(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert r.stdout.startswith("<!DOCTYPE html>")

    def test_html_tag_present(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert '<html lang="en"' in r.stdout

    def test_theme_toggle_present(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert "toggleTheme" in r.stdout

    def test_prepaint_theme_script_before_body(self, plan_file):
        # FOUC guard: the theme must be set on <html> by a blocking script in <head> (before <body>),
        # so the FIRST paint is already the right theme. Without it the page paints the hardcoded
        # light default and the bottom-of-page JS flips it to dark on load — one light frame (a blink).
        html = _run(plan_file, "--no-error-code").stdout
        head = html.split("<body", 1)[0]
        assert "h.dataset.theme=t" in head                     # applies the theme pre-paint
        assert 'sessionStorage.getItem("theme")' in head       # mirrors the toggle's stored pref
        assert "prefers-color-scheme:dark" in head             # OS fallback, same as the bottom JS

    def test_sortable_tables_script_present(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert "makeSortable" in r.stdout

    def test_cve_expand_script_present(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert "cve-detail-row" in r.stdout

    def test_bridge_uses_same_origin_when_served(self, plan_file):
        # served by the bridge over http(s) -> same-origin calls (no PNA prompt);
        # opened from file:// -> fall back to the loopback bridge address.
        r = _run(plan_file, "--no-error-code")
        assert "location.origin" in r.stdout
        assert "http://127.0.0.1:" in r.stdout

    def test_bridge_port_default_and_override(self, plan_file):
        # --bridge-port bakes window.RL_BRIDGE_PORT so each project's report can target
        # its own bridge (multiple reports open at once). Default stays 7357.
        assert "window.RL_BRIDGE_PORT=7357" in _run(plan_file, "--no-error-code").stdout
        assert "window.RL_BRIDGE_PORT=7361" in _run(
            plan_file, "--no-error-code", "--bridge-port", "7361").stdout

    def test_profile_ask_ships_draft_snapshot(self, plan_file):
        # the profile editor's Ask-an-AI sends the live (unsaved) form state so the
        # AI builds on the draft, not the saved file.
        r = _run(plan_file, "--no-error-code")
        assert "profileSnapshot" in r.stdout

    def test_no_emoji_glyphs_in_output(self, plan_file):
        # UI glyphs are inline Material SVGs now — no emoji/symbol pictographs in the
        # generated report (CSS + JS strings are always emitted, so this also guards the
        # dep-tree/theme/legend/sort-arrow conversions). Two exceptions are kept as emoji
        # by preference: 📦 package, 🔗 link, and 🚀 (the planning-mode launcher). Otherwise
        # only plain typography (dashes, ellipsis, curly quotes) is allowed above U+2000.
        r = _run(plan_file, "--no-error-code")
        allow = set("–—‘’“”…📦🔗🚀")
        offenders = sorted({ch for ch in r.stdout if ord(ch) > 0x2000 and ch not in allow})
        assert not offenders, "emoji/symbol glyphs leaked into output: " + " ".join(
            f"U+{ord(c):04X}" for c in offenders)

    def test_kind_specific_action_menu(self, plan_file):
        # the kebab menu is kind-specific (menuSpec in the JS): policy/safe offer Suppress
        # instead of triage; governance/safe-clean collapse to accept+ask; malware drops
        # accept. The suppress tiers + the gate attribute the JS reads ship in the output.
        out = _run(plan_file, "--no-error-code").stdout
        assert "function menuSpec" in out
        # UI label is a single "Downgrade" (action id stays 'suppress', always -> pass).
        # The profile override model is binary, so there is no 'warning' tier.
        assert "'Downgrade'" in out
        assert "Downgrade to Warning" not in out
        assert "[TRI,FIX,ASK]" in out      # malware (triage/fix/ask, no accept)
        assert "[ACC,ASK]" in out          # governance / clean safe (accept + ask only)
        assert "data-rl-gate=" in out      # kebab carries the current gate tier
        # plan bar understands suppress: icon, verb, and the `to` tier on the POST
        assert "suppress:window.RL_ICO.suppress" in out
        assert "to:t.to||''" in out

    def test_revert_menu_wiring(self, plan_file):
        # "Revert changes" is appended by menuSpec when the kebab carries data-rl-reverted,
        # and the plan bar understands the revert task (icon/verb + reverted hint on the POST).
        out = _run(plan_file, "--no-error-code").stdout
        assert "'Revert changes'" in out
        assert "d.reverted" in out                 # menuSpec gates on it
        assert "data-rl-reverted" in out           # dataOf reads it
        assert "revert:window.RL_ICO.revert" in out
        assert "reverted:t.reverted||''" in out     # POST carries the hint
        # reverting a downgrade re-scans, like a suppress
        assert "t.action==='revert'&&t.reverted==='suppress'" in out

    def test_profile_save_stages_reapply(self, plan_file):
        # A gear-editor save stages a "Reapply profile" task into the plan bar (not an immediate
        # re-scan): the bar exposes window.rlStageReapply, the editor's save calls it with an
        # overrides-changed flag, and a reapply whose save changed overrides re-scans on Execute.
        out = _run(plan_file, "--no-error-code").stdout
        assert "window.rlStageReapply=" in out          # bar exposes the staging hook
        assert "function stageReapply(" in out
        assert "window.rlStageReapply(ovChanged" in out  # editor save stages with the diff flag
        assert "reapply:window.RL_ICO.refresh" in out    # task icon
        assert "t.action==='reapply'&&(t.rescan||t.retriage)" in out  # reapply re-scans (overrides) or re-triages (threat model)
        assert "function ovSig(" in out                   # overrides diff helper in the editor
        # the staged task keeps the profile path in a dedicated profilePath field, POSTed as the
        # wire `note`; the Execute POST also carries rescan/retriage so bridge.py stamps them onto
        # the queued action (the drainer reads them off the record instead of re-deriving)
        assert "profilePath:path||''" in out
        assert "note:t.profilePath||t.note||'',rescan:!!t.rescan,retriage:!!t.retriage,batch:batch" in out

    def test_modal_scroll_lock_present(self, plan_file):
        # A live full-viewport modal must freeze the page behind it (no scroll chaining): CSS
        # locks overflow on <html>, and an observer toggles the class when any overlay is open.
        out = _run(plan_file, "--no-error-code").stdout
        assert "html.rl-scroll-lock,html.rl-scroll-lock body{overflow:hidden!important}" in out
        assert "classList.toggle('rl-scroll-lock'" in out              # observer toggles the lock
        assert ".pf-back, .rl-amodal-bk, .dt-modal.open, .rl-chat-backdrop, .rl-bar.rl-bar-max" in out  # covered overlays
        assert "new MutationObserver(sync)" in out
        # Chat maximize must not double-count a stable scrollbar gutter. Older browsers still
        # get measured padding compensation when scrollbar-gutter is unsupported.
        assert "var before=de.clientWidth;" in out
        assert "CSS.supports('scrollbar-gutter: stable')" in out
        assert "if(!hasStableGutter){ var gained=de.clientWidth-before;" in out
        assert "var gained=de.clientWidth-before;" in out
        assert "if(gained>0) de.style.paddingRight=(basePR+gained)+'px';" in out
        assert "var sw=window.innerWidth-de.clientWidth;" not in out

    def test_codefix_button_wiring_present(self, plan_file):
        # The reachability call-site cards offer an AI code-hardening button that POSTs a `codefix`
        # action and reveals an Original/Fixed toggle populated from the answer. Wiring is always in
        # the JS/CSS (the baked button only renders for exploitable CVEs with source).
        out = _run(plan_file, "--no-error-code").stdout
        assert "action:'codefix',kind:'codefix'" in out            # the POST
        assert "function reachFixStart(" in out and "function reachFixPoll(" in out
        assert "function reachFixRender(" in out                    # extracts the fenced code -> Fixed panel
        # the poller renders on an ANSWER (bridge.py answer -> status 'answered'), not only 'done'
        assert "if(a.answer){ reachFixRender(card, a.answer); }" in out
        # the give-up clock counts SILENT polls only: a fresh bridge.py `progress` line resets it,
        # so a processor that keeps reporting activity is never falsely timed out, while one that
        # never posts progress keeps the original fixed five-minute timeout
        assert "st.textContent=a.progress; tries=0;" in out
        assert "data-fix-view" in out                              # Original/Fixed toggle
        # actions live in a header kebab: Copy path / Fix with AI / Copy fixed code
        assert ".reach-kebab-item{" in out                         # kebab menu item style
        assert "body:not(.rl-online) .reach-kfix" in out           # Fix with AI needs the bridge
        assert "e.target.closest('.reach-kebab')" in out           # kebab open/close handler
        assert "card&&card.getAttribute('data-fixcode')" in out    # copy fixed code
        # the toggle reuses the report's sliding-thumb pill (.age-seg), same as Staleness/Security
        assert ".reach-fix-toggle{" in out                                 # toggle container style
        assert "card.querySelector('.reach-fix-toggle .age-seg')" in out   # thumb driven via data-active
        # the status/progress bar is hidden at rest (only shown while the LLM is working)
        assert ".reach-fix-status[hidden]{display:none}" in out
        # explanation renders as Markdown; a fenced block = a real fix, no fence = advisory
        assert "window.rlMdToHtml? window.rlMdToHtml(ex.expl" in out
        assert "return {code:'', expl:md.trim()};" in out          # no fence -> advisory (no toggle/copy)
        assert ".reach-fix-panel{padding:" in out                  # explanation/code inset (margins)
        assert ".reach-fix-toggle .age-seg-btn{padding:" in out    # smaller pill than the chart control
        # the AI response is a collapsible bar under the header (progress-tracker slot) with a chevron
        assert "e.target.closest('.reach-fix-note-toggle')" in out
        assert ".reach-fix-note.collapsed .reach-fix-note-body{display:none}" in out
        # an rl-pkg link in the response closes the evidence modal first so the target card is visible
        assert "j.closest('.rl-amodal-bk')" in out
        # every in-page jump reveals a filter-hidden target: shared helper (switches to "All packages")
        # + the anchor-link handler (the "via" links) + the deptree jump all route through it
        assert "window.rlRevealAndScroll=function" in out
        assert "card.hidden||el.offsetParent===null" in out and 'data-assess="__all__"' in out
        assert "e.target.closest('a[href^=\"#\"]')" in out
        assert "if(window.rlRevealAndScroll) window.rlRevealAndScroll(el)" in out
        # a card-anchor click is ALWAYS intercepted (smooth scroll + flash), even when the card is
        # visible -- native anchor nav was an instant, glowless jump inconsistent with every other path
        assert "if(card||t.hidden||t.offsetParent===null){ e.preventDefault(); window.rlRevealAndScroll(t); }" in out
        # BOTH reveal helpers release the diff's changed-only scope too (the THIRD reducer): an
        # unchanged sibling card stays hidden after the assessment + manifest releases, so a
        # drift-row jump inside a diff landed the reader on the summary table (user 2026-08-05).
        # The release is the REAL Show-all control, toggle-guarded on the scope being on.
        assert out.count("if(sa&&window.__diffScope&&window.__diffScope.on) sa.click();") == 2

    def test_codefix_persists_across_modal_reopen(self, plan_file):
        # The evidence modal is rebuilt from a static <template> on every open, so a generated fix must
        # be stored outside that throwaway DOM (localStorage) and rehydrated when the modal reopens.
        out = _run(plan_file, "--no-error-code").stdout
        # store keyed by CVE + call site (localStorage key project-scoped via RL_SK)
        assert "var CODEFIX=lsGet(RL_SK('rl_codefix'),{});" in out
        assert "function codefixKey(cve,site){" in out
        assert "function saveCodefix(cve,site,md){" in out and "lsSet(RL_SK('rl_codefix'),CODEFIX);" in out
        # reachFixRender persists on every paint (fresh answer, chat regen, or rehydrate)
        assert "saveCodefix(card.getAttribute('data-cve'), card.getAttribute('data-site'), md);" in out
        # the modal builder repaints every fix-capable card from the store
        assert "getCodefix(card.getAttribute('data-cve'),card.getAttribute('data-site'))" in out
        assert "if(saved) reachFixRender(card, saved);" in out

    def test_codefix_iterate_chat_wiring_present(self, plan_file):
        # "Regenerate / feedback" opens a per-call-site chat thread seeded by the one-shot answer; the
        # user's feedback turns regenerate the fix and repaint the card in place.
        out = _run(plan_file, "--no-error-code").stdout
        # the one-shot POST carries a deterministic thread so its answer seeds the iterate chat
        assert "function codefixThread(cve,site,purl){" in out
        assert "thread:codefixThread(cve,site,purl)" in out
        # entityKey folds the call site so two sites of one CVE stay distinct threads
        assert "if((e.kind)==='codefix') b+='|'+(e.note||'');" in out
        # the Regenerate kebab item is server-rendered only for exploitable-with-source cards (like
        # "Fix with AI" itself), so assert its JS handler + reveal, which are always present
        assert "else if(act==='regen'){ openCodefixChat(card); }" in out
        assert "var regen=card.querySelector('.reach-kregen'); if(regen) regen.hidden=false;" in out
        # opening the chat + syncing a chat answer back onto the live evidence card
        assert "function openCodefixChat(card){" in out
        assert "kind:'codefix',target:card.getAttribute('data-cve')||''" in out
        assert "function codefixSync(cve, site, md){" in out
        assert "if(c.d0&&c.d0.kind==='codefix') codefixSync(c.d0.target||'', c.d0.note||'', m.answer);" in out
        # codefix chats get their own quick-feedback chips and a distinct window title
        assert "codefix:['Use a different library or approach.'" in out
        assert "d0.kind==='codefix'?'Fix \\u00b7 '+esc(o.subject)" in out
        # clicking Regenerate closes the evidence modal (capturing its evidence id first)
        assert "var bk=card.closest('.rl-amodal-bk'); if(bk) bk.remove();" in out
        assert "if(evid) modal.setAttribute('data-evid', evid);" in out
        # the chat header's call-site is a link back to that CVE's evidence, routed through reachOpenFrom
        assert 'class="rl-reach-jump" data-evid="' in out
        assert "e.target.closest('.rl-reach-jump')" in out

    def test_codefix_code_blocks_have_gutter_copy_and_colour(self, plan_file):
        # Markdown code blocks (chat bubbles / Q&A / reachability responses) render as a themed card:
        # a Copy button on top, a line-number gutter, and light syntax colouring.
        out = _run(plan_file, "--no-error-code").stdout
        assert "function codeBlock(c){" in out and "function hlCodeLine(s){" in out
        assert "blocks.push(codeBlock(c));" in out                 # mdToHtml routes fences through it
        assert 'class="rl-code-copy"' in out and "data-code=" in out   # copy button carries the raw code
        assert "e.target.closest('.rl-code-copy')" in out          # copy handler
        assert ".rl-cl::before{content:counter(ln)" in out          # line-number gutter via CSS counter
        assert ".rl-code .tk-k{" in out and ".rl-code .tk-s{" in out and ".rl-code .tk-c{" in out  # token colours
        # a lone language-tag line is stripped, not rendered as code
        assert "python|py|js|javascript" in out
        # codeBlock is the CHAT path; the evidence card's Fixed tab instead renders in the SAME
        # report-native .reach-code source style as the Original tab (so Original/Fixed are a clean A/B,
        # not a dark card next to real source)
        assert "blocks.push(codeBlock(c));" in out                                       # chat uses codeBlock
        assert '+\'<code class="reach-src">\'+(reachFixEsc(l)||\'&nbsp;\')' in out        # Fixed = reach-code rows
        assert "var fixed=card.querySelector('.reach-fix-fixed'); if(fixed) fixed.innerHTML=rows;" in out
        # once a fix exists "Fix with AI" is hidden so only "Regenerate" remains
        assert "var kfix=card.querySelector('.reach-kfix'); if(kfix) kfix.hidden=true;" in out
        # the AI-response bar explains the fix, so it follows the Fixed tab (hidden on Original); an
        # advisory/error with no code fix keeps its prose always visible (data-fixnote unset)
        assert "card.setAttribute('data-fixnote', ex.expl?'1':'0');" in out
        assert "if(note && card.getAttribute('data-fixnote')==='1') note.hidden=!fixed;" in out

    def test_scroll_preserved_across_reload(self, plan_file):
        # A reload must not leave the browser's deferred scroll-restore to fire on the first click
        # (which snaps the page). We take manual control: save position on unload, restore after
        # layout settles, and drop any stale #anchor on the refresh-button reload.
        out = _run(plan_file, "--no-error-code").stdout
        assert "history.scrollRestoration='manual'" in out
        assert "sessionStorage.setItem(KEY, String(window.pageYOffset" in out   # save on unload
        assert "window.scrollTo(0,y)" in out                                     # restore after load
        assert "history.replaceState(null,'',location.pathname+location.search)" in out  # drop stale hash on refresh
        assert "overflow-anchor:none" in out                                     # expand a row -> no anchor-jump

    def test_profile_editor_has_threat_model_tab(self, plan_file):
        # The gear editor exposes a Threat-model tab: 4 preset cards seeding an editable prose
        # textarea bound to configuration.policy.modeling, and a save diffs it to stage a re-triage.
        out = _run(plan_file, "--no-error-code").stdout
        assert "['model','Threat model',renderModel]" in out   # tab registered
        assert "var TM_PRESETS=[" in out                       # the 4 preset prose blocks
        assert out.count("data-tm=") >= 0 and "data-tm=" in out  # preset cards carry a key
        assert "configuration.policy.modeling" in out          # textarea bound to the key
        assert "mdlChanged" in out                             # save diffs the model -> re-triage flag
        assert "window.rlStageReapply(ovChanged||assessChanged||presetPicked, profPath||'', mdlChanged)" in out

    def test_profile_editor_has_preset_picker(self, plan_file):
        # When a project has no profile, the create-mode editor offers the 3 predefined rl-protect
        # profiles (fetched from the bridge) as "Start from a preset"; picking one forces a re-scan.
        out = _run(plan_file, "--no-error-code").stdout
        assert "/profile-presets" in out          # fetches the embedded presets from the bridge
        assert "function fetchPresets(" in out
        assert "function usePreset(" in out
        assert "pf-preset" in out                 # the preset card class + click handler
        assert "presetPicked" in out              # a preset forces the save-time re-scan

    def test_version_drift_lists_other_versions_and_cross_links(self, tmp_path):
        # The same package at two versions (version drift) -> each card's switcher lists the OTHER
        # version as an "Other" row that jumps to the sibling card.
        plan = json.loads(json.dumps(_PLAN))
        pkgs = plan["analysis"]["packages"]
        base = next(p for p in pkgs if p["purl"].startswith("pkg:pypi/requests@"))
        twin = json.loads(json.dumps(base))
        twin["purl"] = "pkg:pypi/requests@2.31.0"     # a second coexisting version
        twin["effective_status"] = "APPROVE"
        twin["findings"] = []
        pkgs.append(twin)
        pf = tmp_path / "drift-plan.json"
        pf.write_text(json.dumps(plan), encoding="utf-8")
        out = _run(pf, "--no-error-code").stdout
        assert "pkg-vsel-other" in out                 # an "Other" (drift) row rendered
        assert "vo-tag-drift" in out                   # tagged as version drift
        # both requests cards cross-link to the other version's card anchor, which exists as an id
        for anchor in ("pkg-pypi-requests-2-33-1--aaaaaaaa", "pkg-pypi-requests-2-31-0--aaaaaaaa"):
            assert f'data-jump-anchor="{anchor}"' in out
            assert f'id="{anchor}"' in out

    def test_profile_disabled_assessment_category_shows_disabled_card(self, tmp_path):
        # A category the profile turned off (assessments.<cat>.ignored) was never scanned -> its SAFE
        # card must read "disabled" (neutral/grey), not silently clean, so the user sees the gap.
        plan = json.loads(json.dumps(_PLAN))
        plan["analysis"]["profile"] = {
            "name": "Custom profile",
            "path": ".rl-protect/rl-profile.json",
            "content": {"configuration": {"policy": {"assessments": {
                "secrets":         {"ignored": True},
                "malware":         {"ignored": True},
                "vulnerabilities": {"ignored": False},
            }}}},
        }
        pf = tmp_path / "disabled-plan.json"
        pf.write_text(json.dumps(plan), encoding="utf-8")
        out = _run(pf, "--no-error-code").stdout
        assert "safe-card-disabled" in out
        assert "Assessment disabled by the profile" in out
        # keyed on the label text (the class name also appears in the stylesheet): secrets + malware
        assert out.count("Assessment disabled by the profile") >= 2

    def test_disabling_a_category_flags_a_rescan(self, plan_file):
        # Turning an assessment category off (assessments.<cat>.ignored) changes what the scanner
        # emits, so a profile save must flag the Reapply for a re-scan -- same as an overrides change.
        out = _run(plan_file, "--no-error-code").stdout
        assert "function assessSig(" in out                                   # the disabled-cats signature
        assert "assessChanged=assessSig(getPath(prof,'configuration.policy.assessments'))" in out
        assert "ovChanged||assessChanged||presetPicked" in out                 # folded into the re-scan flag

    def test_no_disabled_card_when_profile_enables_all(self, tmp_path):
        # A profile that disables nothing must not produce any "disabled" cards.
        plan = json.loads(json.dumps(_PLAN))
        plan["analysis"]["profile"] = {"content": {"configuration": {"policy": {"assessments": {
            "secrets": {"ignored": False}, "malware": {"ignored": False}}}}}}
        pf = tmp_path / "enabled-plan.json"
        pf.write_text(json.dumps(plan), encoding="utf-8")
        out = _run(pf, "--no-error-code").stdout
        assert "Assessment disabled by the profile" not in out   # no disabled cards rendered

    def test_drag_box_behind_text_keeps_text_selectable(self, plan_file):
        # The whole header is the drag "box", but the draggable element is a surface BEHIND the
        # text; the content layer is pointer-events:none (empty areas fall through to drag) while
        # text/links re-enable pointer events -> the card drags AND its text stays selectable.
        out = _run(plan_file, "--no-error-code").stdout
        assert 'class="pkg-drag-surface" draggable="true"' in out   # draggable surface, behind
        assert "pkg-drag-content" in out                            # foreground text layer
        assert 'pkg-drag-zone" draggable="true"' not in out         # the zone itself isn't draggable
        assert ".closest('.pkg-drag-surface')" in out              # dragstart keys off the surface
        # content layer passes empty-area events through to the surface; text/links opt back in
        content_css = re.search(r"\.pkg-drag-content\{[^}]*\}", out).group(0)
        assert "pointer-events:none" in content_css
        assert "user-select:text" in content_css
        assert ".pkg-drag-content code" in out and "pointer-events:auto" in out

    def test_purl_tooltip_is_copyable(self, plan_file):
        # The purl tooltip is interactive (hover-persist) and carries a copy-full-purl button,
        # so the user can copy the complete purl (incl. ?artifact) instead of racing a vanishing tip.
        out = _run(plan_file, "--no-error-code").stdout
        assert "override-tip-interactive" in out          # tooltip accepts pointer events
        assert "function scheduleHide(" in out            # hover-intent (delayed hide)
        assert 'class="purl-copy"' in out                 # the copy button markup
        assert "tip.dataset.copy=purl" in out             # copies the full purl, artifact included
        assert "window.RL_ICO.copy" in out                # material copy icon
        # visible success feedback: a "Copied!" label + the button swaps to a green check
        assert 'class="purl-copied"' in out
        assert "lbl.hidden=false" in out
        assert "b.innerHTML=window.RL_ICO.check" in out

    def test_accepted_finding_menu_drops_accept_and_downgrade(self, plan_file):
        # An already-accepted finding is closed: re-Accept and Downgrade are pointless on it, so
        # menuSpec strips both when the kebab carries an acceptance (reverted = accept/governance).
        out = _run(plan_file, "--no-error-code").stdout
        assert "d.reverted==='accept'||d.reverted==='governance'" in out
        assert "it[0]!=='accept'&&it[0]!=='suppress'" in out

    def test_executing_plan_rejects_staging_with_feedback(self, plan_file):
        # While a plan executes the plan is frozen; staging/dropping must be rejected WITH a toast
        # (not a silent no-op). stageTasks/stageReapply go through planLocked(), which toasts.
        out = _run(plan_file, "--no-error-code").stdout
        assert "function planLocked(" in out
        assert "track.batch&&track.executing" in out      # locked only while a batch is executing
        assert "Plan is running" in out                   # the user-facing message
        assert "if(planLocked())return;" in out           # stageTasks/stageReapply consult it

    def test_chat_history_button(self, plan_file):
        # a history button next to the Claude pill reopens past conversations from /threads
        out = _run(plan_file, "--no-error-code").stdout
        assert 'id="rl-bridge-hist"' in out
        assert "openHistory(histBtn)" in out
        assert "function reopenThread(" in out
        assert "BASE+'/threads'" in out
        assert "rl-hist-pop" in out                 # the popover
        assert "max-height:60vh;overflow:auto" in out  # scrollable when there are many chats
        # delete a past conversation from the history list
        assert "rl-hist-del" in out
        assert "function deleteThread(" in out
        assert "op:'delete-thread'" in out

    def test_risk_hero_ask_button(self, plan_file):
        # the risk-summary banner carries an "Ask an AI" button that opens a project-level chat
        out = _run(plan_file, "--no-error-code").stdout
        assert 'id="rl-risk-ask"' in out
        assert "Ask an AI" in out
        assert "Overall project risk" in out      # opens a reusable general/project chat
        assert ".rl-risk-ask{margin-left:auto" in out  # pinned to the right of the banner

    def test_chat_plus_is_simple_plus(self, plan_file):
        # the new-chat button uses a plain + glyph, not the chat-bubble-with-plus
        out = _run(plan_file, "--no-error-code").stdout
        assert "M19 13h-6v6h-2v-6H5v-2h6V5h2v6h6z" in out   # material 'add' plus
        assert 'id="rl-bridge-plus"' in out

    def test_chat_markdown_headers(self, plan_file):
        # chat answers now render markdown headers (## ...) instead of literal hashes
        out = _run(plan_file, "--no-error-code").stdout
        assert "(#{1,6})" in out          # header detection in mdToHtml
        assert "rl-md-h" in out           # rendered heading class + CSS

    def test_bridge_token_embedded_and_sent(self, plan_file):
        # security: the report embeds the per-session capability token and sends it on every
        # bridge call (so a cross-origin/CSRF page, which can't read the report, can't forge one).
        out = _run(plan_file, "--no-error-code").stdout
        assert re.search(r'window\.RL_BRIDGE_TOKEN="[A-Za-z0-9_-]{20,}"', out)  # real token, embedded
        assert "window.RL_HDR=function" in out                  # shared header helper
        assert "X-RL-Bridge-Token" in out
        assert "method:'POST',headers:window.RL_HDR(true)" in out   # POSTs carry token + json
        assert "headers:window.RL_HDR(false)" in out                # gated GETs carry token
        # the public liveness probe stays a simple request (no token header) for autodetect
        assert "/ping',{signal:c.signal,cache:'no-store'}" in out

    def test_batch_rescan_indicator(self, plan_file):
        # the plan bar tracks the batch-level re-scan separately (a distinct indicator by Stop)
        out = _run(plan_file, "--no-error-code").stdout
        assert "rl-bar-rescan" in out
        assert "track.rescan" in out          # pollTrack extracts it
        assert "a.action==='rescan'" in out   # separated from the task rows
        # the spinner must NOT be rebuilt/re-shown every poll (that restarts its CSS animation):
        # build innerHTML once, then update only the label/title in place.
        assert "if(rescanEl.hidden||!rescanEl.firstChild){" in out
        assert "if(rescanEl) rescanEl.hidden=true;" not in out  # no blanket per-render hide
        assert "_lblEl.textContent=_lbl" in out
        # the indicator is the single re-scan signal -> the count/subtitle must not repeat it
        assert "re-scan running" not in out
        assert "Re-scanning plan" not in out

    def test_task_summary_expandable(self, plan_file):
        # the collapsed status line + the detail table's question labels are generated by code
        # (per action); the agent's note carries only the answers, one per line.
        out = _run(plan_file, "--no-error-code").stdout
        assert 'class="rl-task-detail" hidden' in out          # the per-row summary panel (row template)
        assert ".rl-task-detail{" in out
        assert "rl-task-exp" in out and "Show details" in out  # disclosure chevron + affordance
        assert "var settled=(raw==='done'||raw==='failed'||raw==='cancelled'||raw==='notapplicable')" in out  # only settled rows
        assert "row.classList.toggle('rl-task-expanded')" in out                       # toggle handler
        assert "(wasExp?' rl-task-expanded':'')" in out        # expanded state survives poll updates
        # programmatic: status line = summaryLine(t); per-action question labels = SUMMARY_QS
        assert "function summaryLine(t)" in out and "var SUMMARY_QS=" in out and "var SUMMARY_VERB=" in out
        # reapply's status line is the verb alone -- appending its generic label would double up
        # as "Reapplied profile Reapply profile" (regression guard).
        assert "if(t.action==='reapply') return verb;" in out
        assert "accept:  ['What was accepted?','Why is it acceptable?','Recorded where?']" in out
        assert "function summaryTable(t)" in out                # builds the Q&A table
        assert "function summaryAnswers(t)" in out              # answers = one per note line
        assert "det.innerHTML=summaryTable(t)" in out           # panel = just the Q&A table (no per-row max btn)
        # the rendered table: question (accent label) | answer, one row per question
        assert "<table class=\"rl-qa-table\">" in out and ".rl-qa-table th{" in out
        # maximize is on the PANEL (one control), in the list HEADER (top-right, beside Clear all/Status)
        assert "rl-detail-max" not in out                       # no per-row maximize button
        assert "+last+expBtn+minBtn+maxBtn+'</div>'" in out     # window-controls appended to the header, far right
        assert 'class="rl-bar-maxbtn"' in out and "function setBarMax(on)" in out
        # a minimize button (maximized only) drops to the docked bar with the list collapsed (bar only)
        assert "rl-bar-minbtn" in out and "Minimize to bar" in out
        assert "barOpen=false; setBarMax(false); return; }  // minimize" in out
        # maximizing preserves existing expand state -- it no longer force-expands every row
        assert "expand every settled row" not in out
        assert "Maximizing no longer force-expands rows" in out
        # an Expand all / Collapse all button (maximized view only) toggles every Q&A panel
        assert 'class="rl-bar-expall"' in out and "function toggleAllRows()" in out
        assert "toggleAllRows(); return; }" in out                                      # wired into the list click handler
        assert ".rl-bar-expall{display:none;}" in out and ".rl-bar.rl-bar-max .rl-bar-expall{" in out  # shown only maximized
        # label derives from LIVE row state (fixes stale label after restore-collapse + re-maximize)
        assert "function syncExpAllLabel()" in out
        assert "btn.textContent=(anyExpandable&&allExpanded)?'Collapse all':'Expand all';" in out
        assert "syncExpAllLabel();   // keep the header button label in step" in out     # synced on enter-maximized
        assert ".rl-bar.rl-bar-max{" in out and ".rl-bar-maxbk{" in out and "html.rl-dmodal-open{overflow:hidden;}" in out
        # Finding hugs content (fixed basis), Status grows and starts right after it — SAME in both views
        assert ".rl-col-id{flex:0 1 300px;min-width:0;}" in out
        assert ".rl-bar:not(.rl-bar-tracking) .rl-col-id{flex:1 1 0;}" in out          # stage mode: controls/x far right
        assert ".rl-bar.rl-bar-max .rl-col-status{flex" not in out                     # no maximized-only column override
        assert ".rl-bar.rl-bar-max .rl-bar-list{display:block;max-height:none;flex:1 1 auto;overflow:auto;padding:0 22px 8px;}" in out  # header pins flush
        assert ".rl-bar-listhd{position:sticky;top:0;z-index:3;" in out                 # header above scrolled rows
        assert ".rl-bar-listhd{flex-wrap:nowrap;}" in out                              # header never wraps
        # restore/minimize collapses any expanded rows back to the compact docked view
        assert "minimized/restored: collapse every expanded row" in out
        # the collapse toggle is INERT when maximized (no-op + chevron hidden), not buggy
        assert "function(){ if(barMax) return; barOpen=!barOpen; renderBar(); }" in out
        assert "if(barMax||e.target.closest('button')" in out                          # bar surface won't toggle either
        assert ".rl-bar.rl-bar-max .rl-bar-toggle .rl-ico{display:none;}" in out        # chevron hidden when maximized
        # the panel lives INSIDE the status column; the one-line status sits in .rl-st-line
        assert 'class="rl-st-line"' in out
        assert ".rl-col-status{flex:1 1 0;min-width:200px;display:flex;flex-direction:column" in out
        assert ".rl-st-line{display:flex" in out

    def test_task_rows_show_base_purl(self, plan_file):
        # finding + status + drag ghost all show the purl WITHOUT the ?artifact qualifier (consistent)
        out = _run(plan_file, "--no-error-code").stdout
        assert "var base=(t.purl||'').split('?')[0];  // purl WITHOUT" in out           # findingHTML strips qualifier
        assert "var lbl=(t.purl||'').split('?')[0]||t.label||t.target||''" in out        # summaryLine = same base purl
        assert "esc((dragData.purl||'').split('?')[0]||dragData.label)" in out           # drag ghost too

    def test_stall_threshold_generous(self, plan_file):
        # agent phases run minutes between progress posts; the stall timer must not trip at 90s
        out = _run(plan_file, "--no-error-code").stdout
        assert "var STALL_MS=300000" in out
        # re-scan phases are known-long and announce themselves in progress text -> never stall
        assert "RESCAN_RE" in out and "re-?scan|triag|rebuild" in out

    def test_report_update_refresh_nudge(self, plan_file):
        # the report watches /ping report_version and reveals a pulsating refresh circle
        # (next to the Claude pill) when it changes
        out = _run(plan_file, "--no-error-code").stdout
        assert "reportVersionSeen" in out
        assert "j.report_version" in out
        assert 'id="rl-refresh"' in out
        assert "rl-pulse" in out          # the pulsating animation
        assert "rl-reload" not in out     # old banner removed


# ---------------------------------------------------------------------------
# Template: concise
# ---------------------------------------------------------------------------

class TestSummary:
    def test_exits_0_with_no_error_code(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert r.returncode == 0, r.stderr

    def test_exits_1_when_unresolved(self, plan_file):
        r = _run(plan_file, )
        assert r.returncode == 1

    def test_has_title(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert "Supply Chain Security Report" in r.stdout
        assert "my-project" in r.stdout

    def test_has_summary_section(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert 'id="summary"' in r.stdout

    def test_has_packages_section(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert 'id="packages"' in r.stdout
        assert "requests@2.33.1" in r.stdout
        assert "ua-parser-js@0.7.29" in r.stdout

    def test_malware_section_present(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert "Malware" in r.stdout
        assert "crypto-miner" in r.stdout

    def test_pipeline_shows_pending_remediation(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert "Pending" in r.stdout

    def test_chat_subline_purl_links_to_card(self, plan_file):
        # the purl shown at the top of an "Ask an AI" chat window links to the package card (rl-jump)
        out = _run(plan_file, "--no-error-code").stdout
        assert "/^pkg:/.test(o.subline)" in out                 # only link it when it's a purl
        assert 'class="rl-jump" data-purl="\'+esc(o.subline)' in out
        assert ".rl-chat-sub a.rl-jump{" in out                 # styled as a link

    def test_preview_checkboxes_use_indeterminate_state(self, plan_file):
        # read-only preview CVE checkboxes are set to the native indeterminate (dash) state via JS
        out = _run(plan_file, "--no-error-code").stdout
        assert "c.indeterminate=true" in out
        assert ".pkg-vpanel-preview .rl-cve-check, .pkg-vpanel-preview .rl-cve-all" in out

    def test_malware_upgrade_uses_modal_not_native_confirm(self, plan_file):
        # dragging/applying a malware/tampering version pops a styled modal, not window.confirm()
        out = _run(plan_file, "--no-error-code").stdout
        assert "function dangerModal(" in out
        assert "dangerModal(ver, go)" in out and "dangerModal(d.upgrade, goUp)" in out
        assert ".rl-amodal-danger-btn{" in out             # red confirm button styling
        assert "Upgrade anyway?')" not in out              # no native confirm() in the upgrade path

    def test_full_report_link_opens_new_tab_and_is_retargetable(self, plan_file):
        # the _PLAN fixture carries report_url -> Full report renders, opens in a new tab, and is
        # tagged pkg-fullreport so vselPick can repoint it at the selected version
        out = _run(plan_file, "--no-error-code").stdout
        assert 'class="pkg-link pkg-fullreport"' in out
        assert 'target="_blank"' in out and 'rel="noopener"' in out
        assert "card.querySelector('.pkg-fullreport')" in out   # vselPick swaps its href on select

    def test_pipeline_step_kebab(self, plan_file):
        # far-right kebab on the pipeline strip launches a single step via its AI agent
        out = _run(plan_file, "--no-error-code").stdout
        # NOT class rl-kebab (that would trigger the finding-kebab handler / wrong menu)
        assert 'class="pl-kebab"' in out and "rl-kebab pl-kebab" not in out
        assert 'class="pl-menu"' in out
        # 6 steps: the fixture has malware findings, so "Investigate malware" is offered too
        # (it is gated on malware presence and sits just before Run remediation).
        assert out.count('class="pl-step"') == 6
        for step in ("assess", "explore", "triage", "triage-all", "investigate", "remediate"):
            assert f'data-step="{step}"' in out
        assert ">Investigate malware<" in out
        assert out.index('data-step="investigate"') < out.index('data-step="remediate"')
        assert 'data-step="explore"' in out and ">Find upgrade versions<" in out
        assert "action:'run-stage'" in out and "function runStage(" in out
        # per-package: the version kebab offers find-versions when a package is unexplored
        assert "['find-versions','Find upgrade versions'" in out

    def test_investigate_malware_hidden_without_malware(self, tmp_path):
        # "Investigate malware" is gated on malware presence: strip the threats/malware findings
        # and the item disappears (5 steps), while the other pipeline steps are unaffected.
        plan = json.loads(json.dumps(_PLAN))
        for pkg in plan.get("analysis", {}).get("packages", []):
            pkg["findings"] = [f for f in pkg.get("findings", []) if f.get("type") not in ("threats", "malware")]
        p = tmp_path / "no-malware.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        out = _run(p, "--no-error-code").stdout
        assert 'data-step="investigate"' not in out
        assert out.count('class="pl-step"') == 5
        assert 'data-step="remediate"' in out

    def test_pipeline_progress_ribbon(self, plan_file):
        # a launched kebab step tracks live progress in a full-width ribbon under the stage chips
        out = _run(plan_file, "--no-error-code").stdout
        # ribbon markup (hidden until a step launches) with the live-progress slots
        assert 'class="pl-run"' in out and 'id="pl-run"' in out and "hidden" in out
        # [hidden] guard: .pl-run's display:flex would otherwise override the attribute and leave
        # the ribbon (spinner and all) visible while the report is doing nothing
        assert ".pl-run[hidden]{display:none}" in out
        # reuse the standard rl-spin busy indicator (consistent with the rest of the report); no bar,
        # and no redundant second animation
        assert "pl-run-bar" not in out and "pl-run-spin" not in out
        assert 'class="rl-spin" aria-hidden="true"></span><span class="pl-run-title"' in out
        for el in ("pl-run-title", "pl-run-time", "pl-run-phase"):
            assert f'id="{el}"' in out

    def test_pipeline_live_stage_counts(self, plan_file):
        # the Triaged/Remediated chips carry stable hooks so the ribbon's /stages poll can tick them
        out = _run(plan_file, "--no-error-code").stdout
        assert 'id="stage-val-triaged"' in out and 'id="stage-val-remediated"' in out
        assert 'data-stage="triaged"' in out and 'data-stage="remediated"' in out
        # JS polls /stages and updates the chips in place with PACKAGE counts, with the monotonic
        # guard against a rebuild making the count look like it regressed
        assert "function plStagesTick(" in out and "BASE+'/stages'" in out
        assert "j.pkg_total" in out and "j.pkg_triaged" in out and "j.pkg_closed" in out
        assert "Math.max(plStage.triaged" in out and "Math.max(plStage.closed" in out
        assert "if(total<=0) return;" in out           # ignore a transient mid-rebuild wipe
        # only verdict-committing steps tick the chips; assess (re-scan) / explore (version scan) don't
        assert "step==='triage'||step==='triage-all'||step==='remediate'" in out
        # the ribbon shows which package the agent is on now (derived from /stages `current`),
        # with the purl DISPLAY-decoded (@scope) via RL_purlDisp
        assert "plRun.current = j.current" in out and "'Working on '+window.RL_purlDisp(plRun.current)" in out
        # display-decoder: percent-decodes the purl base (@scope) for display, keeps ?artifact= raw
        assert "window.RL_purlDisp=function" in out and "decodeURIComponent(b)" in out
        # a 'triage important' run scopes `current` to priority 0/1 packages (so it doesn't stick on
        # a priority 2/3 package the run skips); triage-all / remediate track all pending packages
        assert "plRun.scope=(step==='triage')?'important':''" in out
        assert "'?scope='+plRun.scope" in out

    def test_pipeline_stop_button(self, plan_file):
        # ribbon Stop button — cooperative stop for a package-iterative run-stage
        out = _run(plan_file, "--no-error-code").stdout
        assert 'id="pl-run-stop"' in out and 'class="pl-run-stop"' in out
        # posts /control stop-run (bridge writes the stop-signal the agent polls); no hard kill
        assert "function plSendStop(" in out and "op:'stop-run'" in out
        # only shown for the package-iterative steps (triage / remediate), not assess / explore
        assert "step==='triage'||step==='triage-all'||step==='remediate'" in out
        # elapsed time now sits next to the title with a middot, not floated far-right
        assert 'class="pl-run-dot"' in out and "&middot;" in out
        # once Stop is pressed the phase freezes at 'Stopping...' — the /stages poll must NOT blink
        # it back to 'Working on <pkg>'
        assert "plRun.stopping=true" in out
        assert "plRun.current && !plRun.stopping" in out
        # JS: runStage now captures the action id, starts the tracker, and polls /actions for progress
        assert "function plRunStart(" in out and "function plRunStop(" in out
        assert "plRunStart(step,label,j.id)" in out
        assert "pl-run-phase" in out and "a.progress" in out   # renders the drainer's progress line
        # the ribbon re-attaches to an in-flight run-stage after a page reload (restores title +
        # real elapsed time from the action's ts), so a reload doesn't silently drop it
        assert "function plRunAttach(" in out and "plRunAttach();" in out
        assert "x.action==='run-stage'&&x.status==='pending'" in out
        assert "Date.parse(a.ts)" in out

    def test_dashboard_metric_tiles_present(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert "metric-tile" in r.stdout


# ---------------------------------------------------------------------------
# Template: expanded
# ---------------------------------------------------------------------------

class TestDetailed:
    def test_exits_0_with_no_error_code(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert r.returncode == 0, r.stderr

    def test_cve_section_present(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert "CVE-2024-39689" in r.stdout

    def test_risk_shown(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        # CVE-2024-39689 is CONFIRMED + exploitable → shows EXPLOITABLE
        assert "EXPLOITABLE" in r.stdout

    def test_call_sites_shown(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert "scrapers/base.py:26" in r.stdout

    def test_investigation_block_shown(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert "crypto-miner" in r.stdout
        assert "Malware download" in r.stdout

    def test_infected_files_shown(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert "vendor/evil.whl" in r.stdout
        assert "Infected files" in r.stdout

    def test_call_sites_shown_in_investigation(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert "src/install.py:12" in r.stdout
        assert "Call sites" in r.stdout

    def test_malware_callout_not_dimmed_when_only_triaged(self, plan_file):
        # Strikethrough/dimming should NOT fire just because the investigator
        # confirmed the malware — the threat is still live until remediated.
        r = _run(plan_file, "--no-error-code")
        assert 'class="malware-resolved"' not in r.stdout

    def test_malware_callout_dimmed_when_remediated(self, tmp_path):
        plan = json.loads(json.dumps(_PLAN))
        for pkg in plan["analysis"]["packages"]:
            for f in pkg.get("findings", []):
                if f.get("type") in ("threats", "malware"):
                    f["remediation"] = {
                        "status":      "resolved",
                        "action":      "upgrade",
                        "old_version": "0.7.29",
                        "new_version": "0.7.30",
                        "summary":     "Upgraded to remove malicious package.",
                        "notes":       "",
                        "diff":        [],
                    }
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        assert 'class="malware-resolved"' in r.stdout

    def test_malware_callout_folds_rca2_carriers(self, tmp_path):
        # Six carriers of one supply-chain downloader (Archive-GZIP…, Script-BAT…, …)
        # share the RCA2 threat identity Downloader.SupplyChain — the callout folds
        # them to a single row with a ×6 badge rather than repeating the identity six
        # times, one per carrier file type.
        plan = json.loads(json.dumps(_PLAN))
        carriers = [
            "Archive-GZIP.Downloader.SupplyChain",
            "Script-BAT.Downloader.SupplyChain",
            "Script-JS.Downloader.SupplyChain",
            "Archive-TAR.Downloader.SupplyChain",
            "Text.Downloader.SupplyChain",
            "Script-Shell.Downloader.SupplyChain",
        ]
        plan["analysis"]["packages"][0]["classifications"] = [
            {"result": c, "status": "Malicious"} for c in carriers
        ]
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        out = _run(p, "--no-error-code").stdout
        # one folded threat row, with the count badge…
        assert '<span class="threat-name">Downloader.SupplyChain</span>' in out
        assert '<span class="threat-count">×6</span>' in out
        # …and none of the platform-prefixed carriers survive as their own rows.
        for c in carriers:
            assert f'<span class="threat-name">{c}</span>' not in out

    def test_malware_callout_keeps_distinct_threats_separate(self, tmp_path):
        # Different type.family identities are NOT folded together, and a lone
        # detection shows no ×N badge.
        plan = json.loads(json.dumps(_PLAN))
        plan["analysis"]["packages"][0]["classifications"] = [
            {"result": "Script-JS.Downloader.SupplyChain", "status": "Malicious"},
            {"result": "Win32.Trojan.SupplyChain",         "status": "Malicious"},
        ]
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        out = _run(p, "--no-error-code").stdout
        assert '<span class="threat-name">Downloader.SupplyChain</span>' in out
        assert '<span class="threat-name">Trojan.SupplyChain</span>' in out
        assert 'class="threat-count"' not in out

    def test_remediation_pending(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert "Pending" in r.stdout

    def test_cve_rows_expandable(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert "cve-row" in r.stdout
        assert "cve-detail-row" in r.stdout

    def test_remediation_summary_shown_when_set(self, tmp_path):
        plan = json.loads(json.dumps(_PLAN))
        plan["analysis"]["packages"][0]["findings"][0]["remediation"] = {
            "status":      "resolved",
            "action":      "upgrade",
            "old_version": "2.33.1",
            "new_version": "2.34.0",
            "summary":     "Upgraded requests to 2.34.0 to resolve CVE-2024-39689.",
            "notes":       "",
            "diff":        [],
        }
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        assert "Upgraded requests to 2.34.0" in r.stdout

    def test_appendix_shown_for_false_positives(self, tmp_path):
        plan = json.loads(json.dumps(_PLAN))
        plan["analysis"]["packages"][0]["findings"][0]["triage"]["verdict"] = "FALSE_POSITIVE"
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        assert "Excluded Findings" in r.stdout
        assert "CVE-2024-39689" in r.stdout

    def test_policy_violations_shown(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert "SQ31104" in r.stdout
        assert "callout-policy" in r.stdout

    def test_vuln_chips_shown(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert "vsev" in r.stdout
        assert "vuln-row" in r.stdout


# ---------------------------------------------------------------------------
# Regression tests for specific bug fixes / behavior changes
# ---------------------------------------------------------------------------

class TestRegressions:
    def test_fix_version_revised_takes_precedence(self, tmp_path):
        # When triage sets both fix_version and fix_version_revised, the report
        # must surface the revised value (the whole point of FIX_REVISED).
        plan = json.loads(json.dumps(_PLAN))
        plan["analysis"]["packages"][0]["findings"][0]["triage"]["fix_version"] = "2.99.0-WRONG"
        plan["analysis"]["packages"][0]["findings"][0]["triage"]["fix_version_revised"] = "2.34.0-CORRECT"
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        assert "2.34.0-CORRECT" in r.stdout
        assert "2.99.0-WRONG" not in r.stdout

    def test_cross_package_cve_dedup_prefers_unresolved(self, tmp_path):
        # Same CVE in two packages: one resolved, one not. The dashboard must
        # reflect the unresolved state — first-package-wins would silently hide
        # the live finding. Strip the malware pkg so the only counted findings
        # are the two CVE occurrences (which dedupe to one).
        plan = json.loads(json.dumps(_PLAN))
        plan["analysis"]["packages"] = [plan["analysis"]["packages"][0]]
        resolved_pkg = json.loads(json.dumps(plan["analysis"]["packages"][0]))
        resolved_pkg["purl"] = "pkg:pypi/requests-shadow@2.33.1"
        resolved_pkg["findings"][0]["remediation"] = {
            "status": "resolved", "action": "upgrade",
            "old_version": "2.33.1", "new_version": "2.34.0",
            "summary": "Upgraded.", "notes": "", "diff": [],
        }
        # Insert the resolved copy BEFORE the unresolved one so first-wins
        # would pick "resolved" and we can prove worst-state-wins overrides it.
        plan["analysis"]["packages"].insert(0, resolved_pkg)
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        # Pending breakdown must show 1 (the unresolved occurrence wins).
        assert 'Pending</span><span class="breakdown-count">1</span>' in r.stdout
        # Resolved must show 0 (the resolved occurrence is deduped away).
        assert 'Resolved</span><span class="breakdown-count">0</span>' in r.stdout

    def test_false_positive_excluded_from_exploitable_count(self, tmp_path):
        # A FALSE_POSITIVE finding with reachability=exploitable must NOT
        # inflate the Exploitable count — that would flip the risk hero to HIGH
        # for a finding the analyst has triaged away.
        plan = json.loads(json.dumps(_PLAN))
        plan["analysis"]["packages"][0]["findings"][0]["triage"]["verdict"] = "FALSE_POSITIVE"
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        assert '<span>Exploitable</span><span class="breakdown-count">0</span>' in r.stdout
        assert '<span>False positives</span><span class="breakdown-count">1</span>' in r.stdout

    def test_package_sort_excludes_false_positive_from_best_score(self, tmp_path):
        # A package whose only vulnerabilities are FALSE_POSITIVE must not bubble
        # to the top via inflated best_score — it would mislead the reader.
        plan = json.loads(json.dumps(_PLAN))
        fp_only_pkg = json.loads(json.dumps(plan["analysis"]["packages"][0]))
        fp_only_pkg["purl"] = "pkg:pypi/fp-only@1.0.0"
        fp_only_pkg["findings"][0]["assessment"]["cvss"]["score"] = 9.9  # critical, would sort first
        fp_only_pkg["findings"][0]["triage"]["verdict"] = "FALSE_POSITIVE"
        # Reduce the real package's CVSS so any sort by raw best_score would
        # put the FP-only package first.
        plan["analysis"]["packages"][0]["findings"][0]["assessment"]["cvss"]["score"] = 4.0
        plan["analysis"]["packages"].insert(0, fp_only_pkg)
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        # Real package (requests@2.33.1) must render before fp-only@1.0.0.
        assert r.stdout.index("requests@2.33.1") < r.stdout.index("fp-only@1.0.0")

    def test_transitive_cve_renders_via_row_linking_to_source(self, tmp_path):
        # A finding with transitive_sources pointing to another package in the
        # report must render as a compact cve-row-via (no expand toggle, "via →
        # source" summary) rather than a full cve-row with a detail panel.
        # The full row must still appear on the source package's card.
        plan = json.loads(json.dumps(_PLAN))
        plan["analysis"]["packages"] = [plan["analysis"]["packages"][0]]  # requests only

        source_purl = "pkg:pypi/certifi@2024.7.4"

        # Source package: carries CVE-2024-39689 as a direct finding.
        source_pkg = {
            "purl":             source_purl,
            "manifest_id":      "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "recommendation":   "WARN",
            "effective_status": "WARN",
            "license":          "Permissive (ISC)",
            "published":        "2024-07-01T00:00:00+00:00",
            "report_url":       "",
            "dependencies":     [],
            "governance":       [],
            "classifications":  [],
            "overrides":        [],
            "policy_violations": {},
            "findings": [
                {
                    "id":       "CVE-2024-39689",
                    "type":     "vulnerability",
                    "priority": 2,
                    "label":    "Certifi removes GLOBALTRUST root CA certificates.",
                    "assessment": {
                        "status": "warning",
                        "cvss":   {"version": 3, "score": 7.5, "vector": None},
                        "exploit": ["UNPROVEN"],
                        "reachability": None,
                        "recommendation": None,
                        "notes": "",
                    },
                    "triage": {
                        "verdict":             "CONFIRMED",
                        "severity_adjustment": "UNCHANGED",
                        "notes":               "certifi CA removal confirmed.",
                        "triaged_at":          "2026-05-09T11:00:00+02:00",
                        "sources":             [],
                    },
                    "remediation":       None,
                    "investigation":     None,
                    "transitive_sources": None,
                }
            ],
        }

        # Host package: same CVE, but transitive_sources points to certifi.
        host_pkg = plan["analysis"]["packages"][0]
        host_pkg["findings"][0]["transitive_sources"] = [source_purl]

        plan["analysis"]["packages"].insert(0, source_pkg)

        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")

        # Host card must have a compact via-row (no expand toggle).
        src_anchor  = "pkg-pypi-certifi-2024-7-4"
        html = r.stdout

        # cve-row-via must be present and link to the source card.
        assert "cve-row-via" in html
        assert f'href="#{src_anchor}' in html
        assert "cve-via-summary" in html
        assert source_purl in html  # full purl displayed in via link

        # Via-row must show the SOURCE's risk tag, not the host's.
        # Source finding has reachability=None → risk tag is "?" (rtag-con).
        # Host finding has reachability=exploitable → would be "EXPLOITABLE".
        # Confirm the via-row does NOT show the host's EXPLOITABLE tag.
        m_via = re.search(r'<tr class="[^"]*cve-row-via[^"]*">', html)
        assert m_via, "no cve-row-via <tr> found"
        via_row_html = html[m_via.start():html.index("</tr>", m_via.start())]
        assert "EXPLOITABLE" not in via_row_html

    def test_via_row_uses_direct_finding_not_propagated_host(self, tmp_path):
        # When the same CVE exists on both a direct source package and a transitive
        # host (via propagation), the via-row risk tag must come from the direct
        # (source) finding — not the host's propagated finding, which may have a
        # different reachability state and produce a different risk tag.
        plan = json.loads(json.dumps(_PLAN))
        plan["analysis"]["packages"] = [plan["analysis"]["packages"][0]]  # requests only

        source_purl = "pkg:pypi/certifi@2024.7.4"

        # Source finding: direct, not_affected reachability → risk tag NOT REACHABLE
        source_pkg = {
            "purl":             source_purl,
            "manifest_id":      "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "recommendation":   "WARN",
            "effective_status": "WARN",
            "license":          "Permissive (ISC)",
            "published":        "2024-07-01T00:00:00+00:00",
            "report_url":       "",
            "dependencies":     [],
            "governance":       [],
            "classifications":  [],
            "overrides":        [],
            "policy_violations": {},
            "findings": [{
                "id":       "CVE-2024-39689",
                "type":     "vulnerability",
                "priority": 2,
                "label":    "Certifi removes GLOBALTRUST root CA certificates.",
                "assessment": {
                    "status": "warning",
                    "cvss":   {"version": 3, "score": 7.5, "vector": None},
                    "exploit": ["UNPROVEN"],
                    "reachability": {"state": "not_affected"},
                    "recommendation": None,
                    "notes": "",
                },
                "triage": {
                    "verdict": "CONFIRMED", "severity_adjustment": "DOWNGRADED",
                    "notes": "not reachable", "triaged_at": "2026-05-09T11:00:00+02:00",
                },
                "remediation": None, "investigation": None,
                "transitive_sources": None,   # direct finding
            }],
        }

        # Host finding: transitive via certifi, reachability still in_triage → would
        # produce risk tag "?" if its finding were used instead of the source's.
        host_pkg = plan["analysis"]["packages"][0]
        host_pkg["findings"][0]["transitive_sources"] = [source_purl]
        host_pkg["findings"][0]["assessment"]["reachability"] = {"state": "in_triage"}

        plan["analysis"]["packages"].insert(0, source_pkg)

        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        html = r.stdout

        m = re.search(r'<tr class="[^"]*cve-row-via[^"]*">', html)
        assert m, "no cve-row-via <tr> found"
        row_end = html.index("</tr>", m.start())
        via_row_html = html[m.start():row_end]

        # Must show NOT REACHABLE (from source), not ? (from host's in_triage)
        assert "NOT REACHABLE" in via_row_html
        assert "rtag-con" not in via_row_html  # rtag-con is the "?" class

        # The source card must still have the full expandable row (with toggle).
        assert "cve-toggle" in html

        # The via-row must not contain an expand toggle of its own.
        # Locate the via-row and verify no cve-toggle precedes the CVE id anchor.
        m_via = re.search(r'<tr class="[^"]*cve-row-via[^"]*">', html)
        assert m_via, "no cve-row-via <tr> found"
        via_row_html = html[m_via.start():html.index("</tr>", m_via.start())]
        assert "cve-toggle" not in via_row_html

    def test_accepted_risk_shows_accepted_tag_not_reachability(self, tmp_path):
        # A finding with remediation.status == "accepted_risk" must show the
        # ACCEPTED risk tag regardless of reachability state — the user has made
        # an explicit risk decision that supersedes the reachability label.
        plan = json.loads(json.dumps(_PLAN))
        plan["analysis"]["packages"][0]["findings"][0]["assessment"]["reachability"] = {
            "state": "not_affected"
        }
        plan["analysis"]["packages"][0]["findings"][0]["remediation"] = {
            "status": "accepted_risk", "action": "none",
            "summary": "Component not imported — accepting risk.",
        }
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        assert "ACCEPTED" in r.stdout
        assert "rtag-acc" in r.stdout
        # The row's RISK column shows ACCEPTED, not the NOT REACHABLE risk *tag*. (The reachability
        # evidence browser modal may still describe the not_affected verdict — a separate surface.)
        assert 'class="rtag rtag-nr"' not in r.stdout

    def test_reachability_evidence_browser(self, plan_file):
        # The reachability row carries a "View evidence" button; its modal payload (an inert
        # <template> beside the button) holds the verdict pill, the path strip, and call-site cards.
        out = _run(plan_file, "--no-error-code").stdout
        assert 'class="cvd-evid-btn"' in out and "View evidence" in out
        assert 'class="cvd-evid-data"' in out                   # inert template payload
        assert 'class="reach-path' in out and 'class="reach-pill' in out  # path strip + verdict pill
        assert "function reachModal(html, focusSite, title, evid)" in out   # opener (site, context title, evidence id)
        assert "reachModal(tpl.innerHTML, focusSite, tpl.getAttribute('data-title'), evid)" in out  # wired via template
        assert ".reach-ln-hit{" in out                          # highlighted target-line style
        assert '<div class="reach-card" data-idx=' in out        # one card per site (shown one at a time)
        assert "function reachShow(modal, idx)" in out           # dropdown swaps the visible card
        # the trigger sits inline immediately after the reachability verdict chip it explains
        assert '</span><button type="button" class="cvd-evid-btn" data-evid=' in out
        assert 'class="cvd-evid-line"' not in out               # no longer a bottom block-line
        # the call-site chips are ALSO clickable: they open the modal focused on that site
        assert 'class="cvd-site cvd-site-link" data-evid=' in out and "data-site=" in out
        # trigger -> template is resolved by id (decoupled container; shared by reachability + malware)
        assert "var evid=el.getAttribute('data-evid')||'';" in out and "var tpl=document.getElementById(evid);" in out
        assert "var sp=e.target.closest('.cvd-site-link')" in out

    def test_reachability_graph_label_reflects_justification(self, tmp_path):
        # The graph's broken-link label must reflect WHY a finding is not_affected, not a blanket
        # "not imported": only component_not_present is truly not imported. A trust-boundary verdict
        # (vulnerable_code_cannot_be_controlled_by_adversary) means the package IS imported and the
        # code runs, so the label must NOT say "not imported".
        def render(just):
            plan = json.loads(json.dumps(_PLAN))
            f = plan["analysis"]["packages"][0]["findings"][0]
            f["assessment"]["reachability"] = {"state": "not_affected", "justification": just,
                                               "call_sites": ["config.py:22"]}
            p = tmp_path / f"plan_{just}.json"
            p.write_text(json.dumps(plan), encoding="utf-8")
            return _run(p, "--no-error-code").stdout
        tb = render("vulnerable_code_cannot_be_controlled_by_adversary")
        assert "input trusted" in tb                                # imported + reached, but input is trusted
        assert "not imported" not in tb                             # NOT the blanket "not imported"
        assert "not imported" in render("component_not_present")     # genuinely absent
        assert "code not called" in render("vulnerable_code_not_in_execute_path")  # imported, break is downstream
        assert ">patched<" in render("vulnerable_code_not_present")  # rolled-up dep resolves only at fixed versions

    def test_reachability_graph_never_contradicts_verdict(self, tmp_path):
        # The graph must agree with the pill and the embedded evidence. Three previously-inconsistent
        # cases: in_triage lit up an active "reachable" chain; trusted-input drew a broken link even
        # though the taint flow reaches the sink; no_tainted drew a hard break for an UNPROVEN verdict.
        def render(state, just=None):
            plan = json.loads(json.dumps(_PLAN))
            plan["analysis"]["packages"] = plan["analysis"]["packages"][:1]   # drop the malware pkg
            f = plan["analysis"]["packages"][0]["findings"][0]                # (its path is also "active")
            f["assessment"]["reachability"] = {"state": state, "justification": just, "call_sites": []}
            p = tmp_path / f"plan_{state}_{just}.json"
            p.write_text(json.dumps(plan), encoding="utf-8")
            return _run(p, "--no-error-code").stdout

        # assert on the RENDERED path div (class="reach-path reach-path-X"), not the bare class name
        # (which also appears in the CSS definitions), and on the connector label text.
        it = render("in_triage")                                    # undetermined -> neutral, not green
        assert 'class="reach-path reach-path-pending"' in it and ">not analysed<" in it
        assert 'class="reach-path reach-path-active"' not in it and ">reachable<" not in it
        assert 'class="reach-pill ok">IN TRIAGE<' in it

        tr = render("not_affected", "vulnerable_code_cannot_be_controlled_by_adversary")
        assert 'class="reach-path reach-path-gated"' in tr and ">input trusted<" in tr   # trust GATE
        assert 'class="reach-path reach-path-broken"' not in tr                           # NOT broken
        assert 'class="reach-pill ok">NOT EXPLOITABLE<' in tr        # honest: reached but not exploitable

        np = render("not_affected", "no_tainted_dataflow_to_sink")
        assert 'class="reach-path reach-path-unproven"' in np and ">unproven<" in np
        assert 'class="reach-path reach-path-broken"' not in np      # soft dashed amber, not a hard break
        assert 'class="reach-pill warn">UNPROVEN<' in np            # matches the card's WARN residual

        ex = render("exploitable")                                  # unchanged: active reachable chain
        assert 'class="reach-path reach-path-active"' in ex and ">reachable<" in ex
        assert 'class="reach-pill bad">EXPLOITABLE<' in ex

    def test_reachability_many_call_sites_single_view(self, tmp_path):
        # A long call-site list: the modal shows ONE card at a time (rest hidden) with a dropdown,
        # and the inline row caps at 3 chips + a "+N more" chip.
        (tmp_path / "scrapers").mkdir()
        (tmp_path / "scrapers" / "base.py").write_text(
            "\n".join(f"line{n}" for n in range(1, 60)), encoding="utf-8")
        plan = json.loads(json.dumps(_PLAN))
        plan["analysis"]["report"]["project"] = str(tmp_path)
        for pkg in plan["analysis"]["packages"]:                       # isolate: reachability only
            for fnd in pkg.get("findings", []):
                fnd["investigation"] = None
        sites = [f"scrapers/base.py:{n}" for n in range(10, 18)]   # 8 call sites
        plan["analysis"]["packages"][0]["findings"][0]["assessment"]["reachability"] = {
            "state": "exploitable", "detail": "many", "call_sites": sites}
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        out = _run(p, "--no-error-code").stdout
        assert out.count('<div class="reach-card" data-idx=') == 8     # one card per site
        assert out.count(" hidden>") >= 7                              # all but the first are hidden
        assert '<select class="reach-site-sel"' in out                # dropdown to pick the site
        assert out.count("<option value=") >= 8                       # an option per site
        assert ">+5 more</button>" in out                             # row caps at 3 chips + "+5 more"

    def test_reachability_snippet_baked_and_strippable(self, tmp_path):
        # With readable source the evidence card embeds the snippet (target line highlighted);
        # --no-source-snippets omits the code but keeps the call-site reference.
        (tmp_path / "scrapers").mkdir()
        (tmp_path / "scrapers" / "base.py").write_text(
            "\n".join(f"line{n}" for n in range(1, 40)), encoding="utf-8")
        plan = json.loads(json.dumps(_PLAN))
        plan["analysis"]["report"]["project"] = str(tmp_path)
        f0 = plan["analysis"]["packages"][0]["findings"][0]
        f0["assessment"]["reachability"] = {"state": "exploitable", "detail": "used here",
                                            "call_sites": ["scrapers/base.py:26"]}
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        on = _run(p, "--no-error-code").stdout
        assert 'class="reach-code reach-fix-orig"' in on and "line26" in on   # snippet embedded (original panel)
        assert 'class="reach-ln reach-ln-hit"' in on                   # target line highlighted
        # exploitable + source -> the AI-fix toggle is baked, using the .age-seg sliding-thumb pill,
        # and the header kebab carries the Fix-with-AI + Copy-path actions
        assert 'class="age-seg-btn" data-fix-view="orig"' in on
        assert 'data-kact="fix"' in on and 'data-kact="copy-path"' in on
        assert 'class="reach-fix-note"' in on and 'class="reach-fix-note-toggle"' in on  # collapsible AI-response bar
        off = _run(p, "--no-error-code", "--no-source-snippets").stdout
        assert 'class="reach-code reach-fix-orig"' not in off          # source omitted -> no snippet panel
        assert "scrapers/base.py:26" in off                            # call-site reference kept
        assert "source not available" in off                           # explicit no-source notice

    def test_snippet_source_root_from_report_project_not_manifest_file(self, tmp_path):
        # Regression: the source root for reachability snippets comes from `analysis.report.project`
        # (the plan's recorded project root), NOT the manifest `file`. A manifest `file` of "unknown"
        # (a create that never got --manifest) previously collapsed project_root to "." (the CWD) and
        # quietly rendered EVERY call site as "source not available". report.project always holds the
        # real root, so the snippet must still resolve.
        (tmp_path / "scrapers").mkdir()
        (tmp_path / "scrapers" / "base.py").write_text(
            "\n".join(f"line{n}" for n in range(1, 40)), encoding="utf-8")
        plan = json.loads(json.dumps(_PLAN))
        plan["analysis"]["report"]["project"] = str(tmp_path)          # authoritative project root
        plan["analysis"]["report"]["manifests"][0]["file"] = "unknown"  # the broken fallback value
        for pkg in plan["analysis"]["packages"]:                        # isolate the one call site
            for fnd in pkg.get("findings", []):
                fnd["investigation"] = None
                reach = (fnd.get("assessment") or {}).get("reachability")
                if reach:
                    reach["call_sites"] = []
        plan["analysis"]["packages"][0]["findings"][0]["assessment"]["reachability"] = {
            "state": "exploitable", "detail": "used here", "call_sites": ["scrapers/base.py:26"]}
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        out = _run(p, "--no-error-code").stdout
        assert "line26" in out                                          # snippet resolved via report.project
        assert 'class="reach-ln reach-ln-hit"' in out                   # target line highlighted
        assert "source not available" not in out                        # NOT collapsed to the CWD

    def test_malware_evidence_browser(self, tmp_path):
        # Malware call sites get the SAME evidence browser as reachability: a MALICIOUS verdict +
        # indicator chips, a malicious-code path node, clickable call-site chips, and a baked snippet.
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "install.py").write_text(
            "\n".join(f"line{n}" for n in range(1, 30)), encoding="utf-8")
        plan = json.loads(json.dumps(_PLAN))                 # _PLAN's SQ30109 finding has investigation
        plan["analysis"]["report"]["project"] = str(tmp_path)
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        out = _run(p, "--no-error-code").stdout
        assert ">MALICIOUS</span>" in out                                  # malware verdict pill
        assert 'data-title="Malware evidence"' in out                      # context-aware modal title
        assert 'class="reach-node reach-node-mal"' in out and ">malicious code</span>" in out  # red end node
        assert 'class="reach-inds"' not in out                             # indicator chips removed from modal
        # the investigation callout carries the evidence button + a clickable call-site chip (same id)
        assert 'class="cvd-evid-btn" data-evid=' in out
        assert 'class="cvd-site cvd-site-link" data-evid=' in out and "src/install.py:12" in out
        # snippet baked for the malicious call site (line 12 highlighted)
        assert 'class="reach-ln reach-ln-hit"' in out and "line12" in out

    def test_governance_reject_shows_reason_tooltip(self, tmp_path):
        # A package rejected solely by a governance block must show a tooltip
        # explaining the governance reason, so reviewers can distinguish it from
        # a security-driven rejection at a glance.
        plan = json.loads(json.dumps(_PLAN))
        plan["analysis"]["packages"][0]["governance"] = [
            {"status": "blocked", "reason": "Version published 2 day(s) ago"}
        ]
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        assert 'data-tip="Governance: Version published 2 day(s) ago"' in r.stdout

    def test_accepted_governance_drops_reject_badge(self, tmp_path):
        # Regression: a package whose ONLY block is a governance freshness gate that we've ACCEPTED
        # must read APPROVE — not the scanner's stale REJECT recommendation (which still carries the
        # gate). Previously the callout showed ACCEPTED but the header badge still said REJECT.
        plan = json.loads(json.dumps(_PLAN))
        pkg = plan["analysis"]["packages"][0]
        pkg["recommendation"] = "REJECT"      # scanner rejected it (freshness gate)
        pkg["effective_status"] = "REJECT"
        pkg["findings"] = []                   # no findings -> clean SAFE residual
        pkg["safe_assessment"] = {}
        pkg["governance"] = [{"status": "blocked", "reason": "Version published 0 day(s) ago",
                              "acceptance": {"statement": "trusted core lib",
                                             "audit": {"author": "a@b.com",
                                                       "timestamp": "2026-01-01T00:00:00+00:00",
                                                       "reason": "reviewed"}}}]
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        out = _run(p, "--no-error-code").stdout
        # the card wrapper carries its status: pkg-card-pass (APPROVE) / -warn / -reject
        m = re.search(r'class="pkg-card pkg-card-(\w+)"[^>]*data-purl="' + re.escape(pkg["purl"]) + r'"', out)
        assert m, "package card not found"
        assert m.group(1) == "pass", f"accepted-governance package should read APPROVE, got {m.group(1)}"
        assert "ACCEPTED" in out                # the block still renders as accepted

    def test_security_reject_shows_cve_and_policy_tooltip(self, tmp_path):
        # A package rejected for security reasons (no governance block) must show
        # a tooltip summarising critical/high CVE counts and policy violations.
        plan = json.loads(json.dumps(_PLAN))
        plan["analysis"]["packages"][0]["recommendation"]  = "REJECT"
        plan["analysis"]["packages"][0]["effective_status"] = "REJECT"
        plan["analysis"]["packages"][0]["governance"] = []
        # Mark the finding as unresolved CONFIRMED with a critical CVSS
        plan["analysis"]["packages"][0]["findings"][0]["assessment"]["cvss"]["score"] = 9.5
        plan["analysis"]["packages"][0]["findings"][0]["triage"]["verdict"] = "CONFIRMED"
        plan["analysis"]["packages"][0]["findings"][0]["remediation"] = None
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        assert "1 critical CVE" in r.stdout
        assert 'data-tip=' in r.stdout

    def test_infected_files_dict_shape_renders(self, tmp_path):
        # The investigator may write infected_files as dicts {path, sha256};
        # the report must accept this shape and render both fields.
        plan = json.loads(json.dumps(_PLAN))
        for pkg in plan["analysis"]["packages"]:
            for f in pkg.get("findings", []):
                inv = f.get("investigation")
                if inv:
                    inv["infected_files"] = [
                        {"path": "node_modules/ua-parser-js/preinstall.sh",
                         "sha256": "21e68b048024ba0cc5a2a94ecbc3a78c626ec7d5d705829a82ea4715131d0509"},
                    ]
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        assert "node_modules/ua-parser-js/preinstall.sh" in r.stdout
        assert "21e68b048024ba0cc5a2a94ecbc3a78c626ec7d5d705829a82ea4715131d0509" in r.stdout
        assert "SHA256:" in r.stdout

    def test_infected_file_hash_has_copy_button(self, tmp_path):
        # Each infected-file hash carries a copy-to-clipboard button (icon + data-copy),
        # backed by CSS and a JS click handler.
        plan = json.loads(json.dumps(_PLAN))
        for pkg in plan["analysis"]["packages"]:
            for f in pkg.get("findings", []):
                inv = f.get("investigation")
                if inv:
                    inv["infected_files"] = [
                        {"path": "node_modules/x/preinstall.sh", "sha256": "abc123def456"},
                    ]
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        out = _run(p, "--no-error-code").stdout
        assert 'class="inv-hash-copy" data-copy="abc123def456"' in out
        assert ".inv-hash-copy{" in out          # CSS shipped
        assert "Hash copied" in out              # JS handler shipped

    def test_investigation_call_sites_relativized(self, tmp_path):
        # The investigator records ABSOLUTE call-site + infected-file paths; the report
        # shows them project-relative (matching how Infected files already displayed),
        # never leaking the machine-absolute path. project_root = analysis.report.project.
        plan = json.loads(json.dumps(_PLAN))
        plan["analysis"]["report"]["project"] = str(tmp_path)
        abs_site = str(tmp_path / "index.js") + ":3"
        abs_file = str(tmp_path / "node_modules" / "ua-parser-js" / "preinstall.sh")
        for pkg in plan["analysis"]["packages"]:
            for f in pkg.get("findings", []):
                inv = f.get("investigation")
                if inv:
                    inv["call_sites"]     = [abs_site]
                    inv["infected_files"] = [{"path": abs_file, "sha256": "deadbeef"}]
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        out = _run(p, "--no-error-code").stdout
        assert "index.js:3" in out                                    # relative call site shown
        assert abs_site not in out                                    # absolute call site does NOT leak
        assert "node_modules/ua-parser-js/preinstall.sh" in out       # relative infected path shown
        assert abs_file not in out                                    # absolute infected path does NOT leak


# ---------------------------------------------------------------------------
# Output file
# ---------------------------------------------------------------------------

class TestOutputFile:
    def test_writes_to_file(self, plan_file, tmp_path):
        out = tmp_path / "report.html"
        r = _run(plan_file, "--output", str(out), "--no-error-code")
        assert r.returncode == 0
        assert out.exists()
        content = out.read_text(encoding="utf-8")
        assert "<!DOCTYPE html>" in content
        assert "Supply Chain Security Report" in content

    def test_stdout_silent_when_output_file(self, plan_file, tmp_path):
        out = tmp_path / "report.html"
        r = _run(plan_file, "--output", str(out), "--no-error-code")
        assert r.stdout.strip() == ""


# ---------------------------------------------------------------------------
# Signal rendering
# ---------------------------------------------------------------------------

class TestSignals:
    def test_signals_not_repeated_in_detail_row(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert "<td>Signals</td>" not in r.stdout


# ---------------------------------------------------------------------------
# purl-tip tooltip
# ---------------------------------------------------------------------------

class TestPurlTip:
    def test_purl_tip_shown_for_artifact_purl(self, tmp_path):
        plan = json.loads(json.dumps(_PLAN))
        plan["analysis"]["packages"][0]["purl"] = (
            "pkg:pypi/requests@2.33.1?artifact=requests-2.33.1-py3-none-any.whl"
        )
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        assert "purl-tip" in r.stdout
        assert 'data-purl="pkg:pypi/requests@2.33.1?artifact=requests-2.33.1-py3-none-any.whl"' in r.stdout

    def test_purl_tip_shown_for_plain_purl(self, plan_file):
        # Copy is now available on EVERY card -- even a plain purl with no ?artifact / no %xx encoding
        # renders the purl-tip (hover tooltip + Copy), for consistency across cards.
        r = _run(plan_file, "--no-error-code")
        assert 'class="purl-tip"' in r.stdout

    def test_quarantine_hazard_stripe(self, tmp_path):
        # a quarantined package gets the caution-tape hazard stripe at the top of its card
        plan = json.loads(json.dumps(_PLAN))
        plan["analysis"]["packages"][0]["quarantined"] = True
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        assert 'class="pkg-hazard"' in _run(p, "--no-error-code").stdout
        # not quarantined -> no stripe
        plan["analysis"]["packages"][0]["quarantined"] = False
        p.write_text(json.dumps(plan), encoding="utf-8")
        assert 'class="pkg-hazard"' not in _run(p, "--no-error-code").stdout


# ---------------------------------------------------------------------------
# Dependency chain
# ---------------------------------------------------------------------------

_MID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

def _plan_with_deps():
    """Fixture with a three-package dep chain:
    requests (no findings, no card) → certifi (findings, card)
    ua-parser-js (findings, card)   → certifi (findings, card)
    """
    plan = json.loads(json.dumps(_PLAN))
    # give requests a dep on certifi (requests has findings → has a card)
    plan["analysis"]["packages"][0]["dependencies"] = ["pkg:pypi/certifi@2026.4.22"]
    # add certifi — APPROVE, no findings → no card
    plan["analysis"]["packages"].append({
        "purl": "pkg:pypi/certifi@2026.4.22",
        "manifest_id": _MID,
        "recommendation": "APPROVE",
        "effective_status": "APPROVE",
        "license": "ISC",
        "published": "2026-01-01T00:00:00+00:00",
        "dependencies": [],
        "governance": [],
        "classifications": [],
        "overrides": [],
        "policy_violations": {},
        "safe_assessment": {},
        "indicators": [],
        "findings": [],
    })
    # add chardet — WARN, has a finding, depends on certifi
    plan["analysis"]["packages"].append({
        "purl": "pkg:pypi/chardet@4.0.0",
        "manifest_id": _MID,
        "recommendation": "WARN",
        "effective_status": "WARN",
        "license": "LGPL",
        "published": "2021-01-01T00:00:00+00:00",
        "dependencies": ["pkg:pypi/certifi@2026.4.22"],
        "governance": [],
        "classifications": [],
        "overrides": [],
        "policy_violations": {},
        "safe_assessment": {},
        "indicators": [],
        "findings": [
            {
                "id": "CVE-2020-0001",
                "type": "vulnerability",
                "priority": 3,
                "label": "Dummy finding.",
                "assessment": {
                    "status": "warning",
                    "cvss": {"version": 3, "score": 5.0, "vector": None},
                    "exploit": [],
                    "reachability": {
                        "state": "in_triage",
                        "justification": None,
                        "detail": "",
                        "call_sites": [],
                    },
                    "recommendation": None,
                    "notes": "",
                },
                "triage": None,
                "remediation": None,
                "investigation": None,
            }
        ],
    })
    return plan


class TestDepChain:
    def test_clean_parent_now_rendered_and_linked(self, tmp_path):
        # Clean/approved packages are no longer hidden — every package gets a card + table row so it
        # can still be upgraded (version switcher). So a clean parent (urllib3, no findings) now shows
        # a card and LINKS in dependency chains, instead of rendering as a no-card "chain-nolink" node.
        plan = _plan_with_deps()
        # add urllib3 (clean, no findings) as a parent of chardet
        plan["analysis"]["packages"].append({
            "purl": "pkg:pypi/urllib3@2.0.0",
            "manifest_id": _MID,
            "recommendation": "APPROVE",
            "effective_status": "APPROVE",
            "license": "permissive (MIT)",
            "published": "2023-01-01T00:00:00+00:00",
            "dependencies": ["pkg:pypi/chardet@4.0.0"],  # urllib3 → chardet (chardet has a card)
            "governance": [],
            "classifications": [],
            "overrides": [],
            "policy_violations": {},
            "safe_assessment": {},
            "indicators": [],
            "findings": [],  # clean → no card → chain-nolink when in chain path
        })
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        # urllib3 (clean) is now rendered as a card/row and links in chardet's chain
        assert 'data-purl="pkg:pypi/urllib3@2.0.0"' in r.stdout
        assert '<code class="chain-nolink"' not in r.stdout   # clean parents link now; no no-card node

    def test_card_parent_renders_link(self, tmp_path):
        # chardet (card) depends on certifi (no card);
        # requests (card) also depends on certifi — certifi's chain goes through requests (has card → link)
        plan = _plan_with_deps()
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        # requests has a card, so the chain link for requests should be a normal anchor link
        assert 'href="#pkg-pypi-requests' in r.stdout or "dep-chain" in r.stdout


# ---------------------------------------------------------------------------
# Error handling
# ---------------------------------------------------------------------------

class TestErrors:
    def test_missing_plan_exits_2(self, tmp_path):
        r = _run(tmp_path / "nonexistent.json", )
        assert r.returncode == 2

    def test_invalid_json_exits_2(self, tmp_path):
        bad = tmp_path / "bad.json"
        bad.write_text("not json", encoding="utf-8")
        r = _run(bad, )
        assert r.returncode == 2


# ---------------------------------------------------------------------------
# _pkg_worst_status — override-aware safe assessment aggregation
# ---------------------------------------------------------------------------

def _load_make_report():
    spec = _ilu.spec_from_file_location("make_report", SCRIPTS_DIR / "make-report.py")
    mod  = _ilu.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

_mr = _load_make_report()


class TestRelativeDate:
    """relative_date() buckets by CALENDAR day, not elapsed 24h periods — once the
    calendar day rolls over a timestamp is 'yesterday' regardless of the hour."""

    def test_same_calendar_day_is_today(self):
        # published in the morning, referenced the same evening -> today
        assert _mr.relative_date(
            "2026-07-08T09:00:00+02:00",
            reference=datetime(2026, 7, 8, 22, 0, tzinfo=timezone(timedelta(hours=2))),
        ) == "today"

    def test_next_calendar_day_under_24h_is_yesterday(self):
        # THE REGRESSION: scanned yesterday afternoon, viewed this morning ~23h later.
        # Old logic (elapsed 24h periods) said "today"; calendar-based says "yesterday".
        assert _mr.relative_date(
            "2026-07-07T13:24:36+02:00",
            reference=datetime(2026, 7, 8, 11, 2, 15, tzinfo=timezone.utc),
        ) == "yesterday"

    def test_next_calendar_day_over_24h_is_yesterday(self):
        assert _mr.relative_date(
            "2026-07-07T13:01:29+02:00",
            reference=datetime(2026, 7, 8, 11, 2, 15, tzinfo=timezone.utc),
        ) == "yesterday"

    def test_two_calendar_days(self):
        assert _mr.relative_date(
            "2026-07-06T23:30:00+02:00",
            reference=datetime(2026, 7, 8, 8, 0, tzinfo=timezone(timedelta(hours=2))),
        ) == "2 days ago"

    def test_tz_normalized_to_published_frame(self):
        # published just before local midnight (+02:00); reference just after, given in UTC.
        # In the published frame both land on 07-07 vs 07-08 -> yesterday, not "today".
        assert _mr.relative_date(
            "2026-07-07T23:50:00+02:00",  # = 21:50 UTC
            reference=datetime(2026, 7, 8, 0, 30, tzinfo=timezone(timedelta(hours=2))),
        ) == "yesterday"

    def test_future_timestamp_is_today(self):
        # clock skew / a publish date slightly ahead of now -> clamp to "today"
        assert _mr.relative_date(
            "2026-07-08T15:00:00+02:00",
            reference=datetime(2026, 7, 8, 10, 0, tzinfo=timezone(timedelta(hours=2))),
        ) == "today"

    def test_week_month_year_buckets(self):
        ref = datetime(2026, 7, 8, 12, 0, tzinfo=timezone.utc)
        def mk(d):
            return (ref - timedelta(days=d)).isoformat()
        assert _mr.relative_date(mk(7), reference=ref) == "1 week ago"
        assert _mr.relative_date(mk(20), reference=ref) == "2 weeks ago"
        assert _mr.relative_date(mk(45), reference=ref) == "1 month ago"
        assert _mr.relative_date(mk(200), reference=ref) == "6 months ago"
        assert _mr.relative_date(mk(400), reference=ref) == "1 year ago"
        assert _mr.relative_date(mk(800), reference=ref) == "2 years ago"

    def test_empty_and_bad_input(self):
        assert _mr.relative_date("") is None
        assert _mr.relative_date(None) is None
        assert _mr.relative_date("not-a-date") is None

    def test_js_helper_is_calendar_based(self):
        # the client-side popover helper must match: calendar-day rollover, not 24h rounding
        html = _mr._html_page("t", "<div/>", pkg_count=1)
        assert "const n0=new Date(now.getFullYear(),now.getMonth(),now.getDate());" in html
        assert "Math.round((n0-d0)/86400000)" in html
        assert "if(days<=0)return'today'" in html
        assert "Math.floor((Date.now()-d)/86400000)" not in html  # old 24h logic is gone


class TestChartTooltipPerf:
    """Chart tooltips must not force a synchronous reflow on every mousemove (laggy once the
    virtualized findings deck has grown/dirtied the DOM). Positioning is rAF-throttled and the
    tip height is measured once per hover, not per move."""

    def test_age_chart_tooltip_is_raf_throttled(self):
        pkg = {"purl": "pkg:pypi/x@1.0", "manifest_id": "m",
               "published": "2022-03-01T00:00:00Z", "findings": []}
        html = _mr._package_age_chart([pkg], {})
        assert html  # chart rendered (has a dated package)
        assert "requestAnimationFrame(_agePlace)" in html
        assert "b.addEventListener('mousemove',_ageOnMove)" in html
        # NO layout read anywhere in the hover path: tip height is a fixed estimate, so crossing a
        # bar never forces a synchronous reflow of the virtualized DOM
        assert "tip.offsetHeight" not in html
        assert "let tipH=300" in html
        # positioned via a compositor transform, not layout-inducing left/top
        assert "tip.style.transform='translate3d(" in html
        assert "tip.style.left=" not in html
        # the chart SVG is on its own compositor layer so a moving overlay / bar opacity change
        # doesn't force a repaint of the whole atomic SVG
        assert "overflow:visible;will-change:transform" in html
        # hovering must NOT mutate the SVG (that re-rasterizes the whole atomic SVG); the opacity
        # flip is gone and the tooltip is reparented to <body> for a clean compositor layer
        assert "setAttribute('opacity','1')" not in html
        assert "document.body.appendChild(tip)" in html

    def test_mounted_cards_are_layer_promoted(self):
        # mounted virtualized cards get their own compositor layer so a moving overlay (chart
        # tooltip) doesn't force per-frame re-rasterization of the card region
        html = _mr._html_page("t", "<div/>", pkg_count=2000)
        assert "#rl-vport>.pkg-card{will-change:transform}" in html
        # the age bars carry no opacity transition (mutating a bar repaints the whole SVG)
        assert ".age-bar{cursor:pointer}" in html

    def test_lifecycle_chart_tooltip_is_raf_throttled(self):
        pkg = {"purl": "pkg:pypi/x@1.0", "manifest_id": "m",
               "findings": [{"id": "CVE-2024-1", "type": "vulnerability",
                             "assessment": {"cvss": {"score": 7.5}, "exploit": []},
                             "triage": {}, "remediation": {}}]}
        html = _mr._vuln_lifecycle_chart([pkg], {})
        assert "requestAnimationFrame(_lcPlace)" in html
        assert "function moveTip(e){lcE=e;" in html
        # the old inline per-move positioner is gone
        assert "function moveTip(e){let x=e.clientX" not in html
        # reparented to <body> for a clean compositor layer
        assert "document.body.appendChild(tip)" in html
        # positioned via a compositor transform, not layout-inducing left/top
        assert "tip.style.transform='translate3d(" in html
        assert "tip.style.left=" not in html


class TestVirtualizerMountRange:
    """windowize() must mount NOTHING when the viewport doesn't intersect the deck. The old
    first=0/last=N-1 initializers mounted EVERY card in that case, which (with per-card layer
    promotion) caused a GPU-layer storm and made nearby interactions (the charts) choppy."""

    def test_degenerate_range_is_empty_not_full(self):
        js = _mr._VIRT_JS
        assert "var first=active.length, last=-1;" in js   # empty range on no-intersection
        assert "var first=0, last=active.length-1;" not in js

    def test_virtualizer_js_parses(self):
        # sanity: the constant is valid JS (guards against an edit breaking the windowing core)
        assert "function windowize()" in _mr._VIRT_JS

    # A filter that collapses the sections ABOVE the deck shrinks the page; the browser then clamps
    # the scroll position, but Firefox does so asynchronously and fires NO scroll event -- so a
    # windowize on stale pageYOffset computes an empty range and leaves the filtered deck blank until
    # the user nudges. windowize() must clamp its scroll input against the current document height so
    # the range is computed at the position the browser is about to settle on (deterministic; no
    # magic-number timer). Reproduced + fixed via headless Firefox; these are the in-suite canaries.
    def test_windowize_clamps_scroll_input(self):
        js = _mr._VIRT_JS
        assert "document.documentElement.scrollHeight - vh" in js
        assert "Math.min(window.pageYOffset, maxScroll)" in js
        # the raw, unclamped read must be gone
        assert "sc=window.pageYOffset," not in js

    def test_setvisible_double_pass_no_timer(self):
        js = _mr._VIRT_JS
        # two synchronous passes so the second reads the shrunk bottom spacer (paints once, no flash)
        assert "recompute(); windowize(); windowize();" in js
        # the fragile magic-number settle timer must NOT be how this is fixed
        assert "setTimeout(function(){ windowize(); }, 32)" not in js

    def test_resizeobserver_belt_present(self):
        js = _mr._VIRT_JS
        # class-level belt: any height change re-windows via the rAF-throttled schedule()
        assert "new ResizeObserver(function(){ schedule(); }).observe(document.body)" in js
        assert "if(window.ResizeObserver){" in js  # feature-guarded


class TestReviewFixes:
    """Fixes from the second make-report review (findings 1-5)."""

    # --- #1: setVisible flushes stale slots before rebuilding `active` ---
    def test_setvisible_flushes_slots_first(self):
        js = _mr._VIRT_JS
        assert "Flush every mounted slot BEFORE" in js
        # the flush loop must run while the OLD active still matches the DOM, before active=[]
        flush = js.index("if(slots[i].el.parentNode) slots[i].el.parentNode.removeChild(slots[i].el);\n"
                         "          if(active[slots[i].i]) active[slots[i].i].el=null; }")
        rebuild = js.index("active=[]; for(i=0;i<recs.length;i++){ if(!recs[i].hidden) active.push(recs[i]); }",
                           js.index("setVisible"))
        assert flush < rebuild

    # --- #2: CVE-row expand is a delegated document handler (reaches mounted virtualized cards) ---
    def test_cve_row_expand_delegated(self, plan_file):
        out = _run(plan_file, "--no-error-code").stdout
        assert "e.target.closest('tr.cve-row')" in out
        assert "document.querySelectorAll('tr.cve-row').forEach" not in out  # old load-time binding gone

    # --- #3: _dep_paths is non-exponential (shortest via BFS, extra capped) ---
    def test_dep_paths_correct(self):
        dp = _mr._dep_paths
        assert dp("t", {"t": ["B"], "B": ["A"], "A": []}) == (["A", "B", "t"], 0)
        sp, ex = dp("t", {"t": ["B", "C"], "B": ["A"], "C": ["A"], "A": []})
        assert len(sp) == 3 and ex == 1
        assert dp("A", {"A": []}) == (None, 0)
        assert dp("x", {}) == (None, 0)

    def test_dep_paths_capped_on_diamond(self):
        # a deep fan-in-2 graph used to be exponential; extra must be capped and it must be instant
        import time
        rd = {"t": ["n0_0", "n0_1"]}
        for d in range(30):
            for k in range(2):
                rd[f"n{d}_{k}"] = [f"n{d+1}_0", f"n{d+1}_1"] if d + 1 < 30 else ["R"]
        rd["R"] = []
        t0 = time.time()
        sp, ex = _mr._dep_paths("t", rd)
        assert sp is not None and ex <= 50 and (time.time() - t0) < 1.0

    def test_report_generates_without_hang(self, plan_file):
        # the 📦/🔗 icon no longer runs the (exponential) _dep_paths per package -> generation succeeds
        r = _run(plan_file, "--no-error-code")
        assert r.returncode == 0 and "pkg-table" in r.stdout

    def test_dep_tree_js_node_capped(self, plan_file):
        out = _run(plan_file, "--no-error-code").stdout
        assert "var DT_MAX=6000" in out and "if(++dtN>DT_MAX)return ''" in out

    # --- #4: escaping of untrusted advisory / license data ---
    def test_lifecycle_tooltip_escapes(self, plan_file):
        out = _run(plan_file, "--no-error-code").stdout
        assert "function esc(s){return String(s==null" in out
        assert "esc(d.label)" in out and "esc(n)" in out  # CVE summary + triage notes escaped

    def test_lic_family_sanitized(self):
        assert _mr._lic_family("Permissive (MIT)") == "permissive"
        assert _mr._lic_family("Copyleft (GPL-3.0)") == "copyleft"
        assert _mr._lic_family('x"><script>') == "xscript"   # no HTML metacharacters survive
        assert _mr._lic_family("") == "unknown"

    # --- #5: bridge localStorage keys are project-scoped (no cross-project bleed on shared origin) ---
    def test_localstorage_keys_project_scoped(self, plan_file):
        out = _run(plan_file, "--no-error-code").stdout
        assert 'window.RL_SK=function(k){return k+":"+(document.title||"");};' in out
        for k in ("rl_tasks", "rl_track", "rl_bridge_open", "rl_codefix", "rl_bridge_gen"):
            assert f"RL_SK('{k}')" in out
        # no un-scoped bare-key access to the leaking keys remains
        assert "lsGet('rl_tasks'" not in out and "lsSet('rl_track'" not in out

    # --- #7: _op_risk_html tolerates mixed naive/aware datetimes (no report-gen crash) ---
    def test_op_risk_html_mixed_datetimes(self):
        from datetime import datetime, timezone
        # naive reference (assessed_at) vs aware latest_published -- used to raise TypeError
        op_aware = {"latest": "2.0.0", "behind": False, "latest_published": "2020-01-01T00:00:00+00:00"}
        assert isinstance(_mr._op_risk_html(op_aware, reference=datetime(2026, 1, 1)), str)
        # and the reverse: aware reference vs naive latest_published
        op_naive = {"latest": "2.0.0", "behind": False, "latest_published": "2020-01-01T00:00:00"}
        assert isinstance(_mr._op_risk_html(op_naive, reference=datetime(2026, 1, 1, tzinfo=timezone.utc)), str)

    # --- #8: windowize inserts all cards, then measures (one reflow, not one per card) ---
    def test_windowize_two_pass_mount(self):
        js = _mr._VIRT_JS
        assert "mounted.push({i:i,rec:rec,el:el})" in js
        # the offsetHeight measurement is in the second loop, after every insertBefore
        insert = js.index("vport.insertBefore(el, ref); slots.push({i:i,el:el}); slots.sort")
        measure = js.index("mo.el.offsetHeight")
        assert insert < measure

    # --- #9: policy-filter scroll handler bails when none are open (no per-scroll qSA) ---
    def test_pol_filter_scroll_guarded(self, plan_file):
        out = _run(plan_file, "--no-error-code").stdout
        assert "var polOpen=0;" in out
        assert "function(){ if(!polOpen) return; document.querySelectorAll('.pol-filter[open]')" in out

    # --- #10: executePlan cancels the batch on a partial POST failure ---
    def test_executeplan_cancels_on_partial_failure(self, plan_file):
        out = _run(plan_file, "--no-error-code").stdout
        assert "body:JSON.stringify({batch:batch,op:'cancel'})" in out   # executePlan's own cancel

    # --- #11: run-stage ribbon stops on consecutive failures, not a 20-min elapsed cap ---
    def test_ribbon_stops_on_failures_not_time(self, plan_file):
        out = _run(plan_file, "--no-error-code").stdout
        assert "if(++fails>40) plRunStop()" in out
        assert "if(++tries>800)" not in out   # the elapsed-time cap is gone

    # --- #12: scrollToRec leaves planning mode before an out-of-band jump ---
    def test_scrolltorec_exits_planning(self, plan_file):
        out = _run(plan_file, "--no-error-code").stdout
        assert "window.rlExitPlanning=exitPlanning;" in out
        assert "if(planRec && window.rlExitPlanning) window.rlExitPlanning();" in out


class TestFavicon:
    """The report head carries a self-contained RL-logo favicon (SVG data URI, no external file)."""

    def test_favicon_link_in_head(self):
        html = _mr._html_page("t", "<div/>", pkg_count=1)
        assert '<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,' in html

    def test_favicon_is_rl_mark_and_self_contained(self):
        link = _mr._favicon_link()
        # RL brand-red background + white glyph + a distinctive RL-mark coordinate, URL-encoded
        assert "%23f6143f" in link  # #f6143f (RL logo red, matching the product favicon), encoded
        assert "56.3984" in link    # a coordinate unique to the RL 'L' stroke
        # self-contained: the href is a data: URI, not a remote src/href fetch
        assert 'href="data:image/svg+xml,' in link
        assert "https%3A" not in link  # no external https resource embedded

    def test_favicon_precedes_title(self):
        html = _mr._html_page("MyProj", "<div/>", pkg_count=1)
        assert html.index('rel="icon"') < html.index("<title>")


class TestBrowserNotice:
    """Large reports get a dismissible 'use a Chromium browser' notice; the JS gates it on
    package count + non-Chromium engine so small reports and Chrome/Edge never see it."""

    def _page(self, n):
        return _mr._html_page("t", "<div/>", pkg_count=n)

    def test_threshold_constant(self):
        assert isinstance(_mr._LARGE_REPORT_PKGS, int) and _mr._LARGE_REPORT_PKGS > 0

    def test_count_and_constants_baked(self):
        html = self._page(2000)
        assert "window.RL_PKG_COUNT=2000;" in html
        assert f"window.RL_LARGE_PKGS={_mr._LARGE_REPORT_PKGS};" in html

    def test_notice_markup_and_detection_present(self):
        html = self._page(2000)
        assert 'id="rl-browser-notice"' in html          # the (hidden) banner element
        assert "2,000</b> packages" in html               # count shown, thousands-separated
        assert "Chromium-based browser" in html
        # gated on count + engine in JS, dismissal remembered
        assert "navigator.userAgentData" in html and "window.chrome" in html
        # dismissal is per-report: keyed on the document title (project name), not a bare global key
        assert 'var K="rl_browser_notice:"+document.title;' in html
        assert "localStorage.setItem(K," in html and "localStorage.getItem(K)" in html
        assert "(window.RL_PKG_COUNT||0)>(window.RL_LARGE_PKGS||800)" in html

    def test_small_report_count_below_threshold(self):
        # markup is always emitted (JS hides it); the count is what keeps it hidden on a small report
        html = self._page(50)
        assert "window.RL_PKG_COUNT=50;" in html
        assert 50 < _mr._LARGE_REPORT_PKGS


class TestComponentFixedRendering:
    """component_fixed (not_affected / vulnerable_code_not_present) is a genuine resolution: FIXED
    risk tag, and the SAFE-card ⓘ records *why* — distinct from a present-but-unreachable CVE, which
    stays NOT REACHABLE with a 'not reachable — why' ⓘ (previously a bare, empty 'Fixed')."""

    CF = {"id": "CVE-1", "type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
          "assessment": {"reachability": {"state": "not_affected",
              "justification": "vulnerable_code_not_present", "detail": "certifi already patched"}}}
    NR = {"id": "CVE-2", "type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
          "assessment": {"reachability": {"state": "not_affected",
              "justification": "no_tainted_dataflow_to_sink", "detail": "const args only"}}}

    def _pkg(self, f):
        return {"safe_assessment": {"vulnerabilities": {"status": "fail", "label": "x"}},
                "findings": [f], "policy_violations": {}}

    def test_predicate(self):
        assert _mr._is_component_fixed(self.CF) is True
        assert _mr._is_component_fixed(self.NR) is False

    def test_risk_tag(self):
        assert _mr._effective_risk(self.CF) == "FIXED"            # the fix is present, not merely unreachable
        assert _mr._effective_risk(self.NR) == "NOT REACHABLE"    # soft residual unchanged

    def test_safe_override_records_why(self):
        cf = _mr._safe_category_override(self._pkg(self.CF), "vulnerabilities")
        assert cf["mode"] == "fixed" and "certifi already patched" in cf["summary"]   # not a bare "Fixed"
        # A no-tainted-dataflow (opengrep) residual is UNPROVEN (intraprocedurally blind), so the card
        # stays amber and the ⓘ says so honestly ("diverged"/differs-from-raw) — never a cleared
        # "Not reachable" headline. It is the sole finding here, so the unproven note is emitted.
        nr = _mr._safe_category_override(self._pkg(self.NR), "vulnerabilities")
        assert nr["mode"] == "diverged"
        assert "UNPROVEN" in nr["summary"] and "const args only" in nr["summary"]

    def test_not_reachable_override_not_revertible(self):
        assert _mr._safe_card_revert({"mode": "not_reachable", "to_status": "pass"}, "fail") == ""

    def test_component_fixed_closes_for_badge_shortcut(self):
        # audit #2: the FIXED/APPROVE badge shortcut must count component_fixed as closed (mirroring
        # plan.py), so a component_fixed-only package badges FIXED — consistent with its FIXED CVE row,
        # not APPROVE via the effective_status fallback.
        assert _mr._all_findings_resolved([self.CF]) is True
        assert _mr._fixed_or_approve_status([self.CF]) == "FIXED"

    def test_false_positive_card_improvement_is_dismissed_not_fixed(self):
        # audit #3: a card that goes green because its only CVE is FALSE_POSITIVE gets a 'dismissed' ⓘ
        # with a reason — not a bare, mislabelled empty "Fixed".
        fp = {"id": "CVE-9", "type": "vulnerability",
              "triage": {"verdict": "FALSE_POSITIVE", "notes": "version out of range"},
              "assessment": {"reachability": {"state": "in_triage"}}}
        pkg = {"safe_assessment": {"vulnerabilities": {"status": "fail", "label": "x"}},
               "findings": [fp], "policy_violations": {}}
        ov = _mr._safe_category_override(pkg, "vulnerabilities")
        assert ov["mode"] == "dismissed" and "version out of range" in ov["summary"]
        assert _mr._safe_card_revert(ov, "fail") == ""


class TestSafeOverrideProvenance:
    """The SAFE-card ⓘ is provenance — it flags that our rendered card diverges from a fresh
    scanner assessment (what Spectra Assure Community would show). It must fire on ANY handled
    finding, even when the category's status *tier* is unchanged: e.g. a still-exploitable high
    CVE holds the card at warning while sibling highs were assessed not-reachable — the count
    and RISK column still differ from the raw scan, so the delta must be explained."""

    def _exploitable(self, cvss=8.9):
        return {"id": "CVE-A", "type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
                "assessment": {"cvss": {"score": cvss}, "exploit": ["EXISTS"],
                               "reachability": {"state": "exploitable"}}}

    def _not_affected(self, cvss=8.9):
        return {"id": "CVE-B", "type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
                "assessment": {"cvss": {"score": cvss},
                               "reachability": {"state": "not_affected",
                                                "justification": "vulnerable_code_not_in_execute_path",
                                                "detail": "streaming API not used"}}}

    def _pkg(self, findings):
        return {"safe_assessment": {"vulnerabilities": {"status": "warning", "label": "x"}},
                "findings": findings, "policy_violations": {}}

    def test_same_tier_delta_uses_diverged_not_a_resolution_headline(self):
        # exploitable high holds the tier at warning; a sibling high is not-reachable. The tier
        # does not improve (warning stays warning), but the card diverges from the scan. The ⓘ
        # must appear as mode 'diverged' — NOT a 'fixed'/'not_reachable' headline that would
        # claim the card cleared — and it must name the still-active driver, not the handled one.
        pkg = self._pkg([self._exploitable(), self._not_affected()])
        assert (_mr._effective_category_status(pkg, "vulnerabilities", "scan")
                == _mr._effective_category_status(pkg, "vulnerabilities", "fixed"))   # unchanged tier
        ov = _mr._safe_category_override(pkg, "vulnerabilities")
        assert ov is not None and ov["mode"] == "diverged"
        assert ov["to_status"] == _mr._effective_category_status(pkg, "vulnerabilities", "fixed")
        assert "1 not-reachable" in ov["summary"]          # aggregate of what we handled
        assert "CVE-A" in ov["summary"]                    # the still-active driver is named
        assert "CVE-B" not in ov["summary"]                # the handled one is not the headline

    def test_diverged_override_not_revertible(self):
        assert _mr._safe_card_revert({"mode": "diverged", "to_status": "warning"}, "warning") == ""

    def test_no_delta_no_override(self):
        # a lone exploitable, nothing handled -> our view equals the raw scan -> no ⓘ.
        pkg = self._pkg([self._exploitable()])
        assert _mr._safe_category_override(pkg, "vulnerabilities") is None

    def _triaged_rollup(self):
        # rl-protect pre-attributed roll-up (TRIAGED exploit flag) that the CVE table hides;
        # e.g. a brotli/certifi CVE rolled onto the host, resolved component_fixed.
        return {"id": "CVE-ROLL", "type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
                "assessment": {"cvss": {"score": 7.5}, "exploit": ["EXISTS", "TRIAGED"],
                               "reachability": {"state": "not_affected",
                                                "justification": "vulnerable_code_not_present",
                                                "detail": "rolled-up dep already patched"}}}

    def test_triaged_rollup_excluded_from_override(self):
        # the ⓘ must NOT surface a TRIAGED roll-up the table hides. With an exploitable driver +
        # a shown not-reachable + a hidden TRIAGED roll-up, the diverged summary counts only the
        # shown not-reachable and never names the roll-up.
        pkg = self._pkg([self._exploitable(), self._not_affected(), self._triaged_rollup()])
        ov = _mr._safe_category_override(pkg, "vulnerabilities")
        assert ov is not None and ov["mode"] == "diverged"
        assert "CVE-ROLL" not in ov["summary"]
        assert "1 not-reachable" in ov["summary"]        # only the SHOWN not-reachable is counted

    def test_only_triaged_rollup_no_override(self):
        # if the ONLY thing differing from the scan is a hidden TRIAGED roll-up, the user sees no
        # delta on the card -> no ⓘ at all (not a bare, unattributable "Fixed").
        pkg = self._pkg([self._exploitable(), self._triaged_rollup()])
        assert _mr._safe_category_override(pkg, "vulnerabilities") is None

    # --- the diverged summary is data-driven, not hardcoded to one scenario ---
    def _cve(self, cid, score, state, rem=None, just="", fp=False):
        f = {"id": cid, "type": "vulnerability",
             "triage": {"verdict": "FALSE_POSITIVE" if fp else "CONFIRMED"},
             "assessment": {"cvss": {"score": score}, "exploit": ["EXISTS"],
                            "reachability": {"state": state, "justification": just, "detail": ""}}}
        if rem:
            f["remediation"] = {"status": rem, "acceptance": {"statement": "ok", "audit": {}}, "summary": "s"}
        return f

    def test_diverged_aggregates_multiple_handled_kinds(self):
        # resolved + component_fixed fold into "resolved in-build"; plain not_affected -> "not-reachable".
        pkg = {"safe_assessment": {"vulnerabilities": {"status": "warning", "label": "x"}},
               "policy_violations": {}, "findings": [
                   self._cve("CVE-DRIVER", 8.0, "exploitable"),
                   self._cve("CVE-R", 7.9, "exploitable", rem="resolved"),
                   self._cve("CVE-CF", 7.8, "not_affected", just="vulnerable_code_not_present"),
                   self._cve("CVE-N1", 7.7, "not_affected", just="no_tainted_dataflow_to_sink"),
                   self._cve("CVE-N2", 7.6, "not_affected", just="vulnerable_code_not_in_execute_path")]}
        ov = _mr._safe_category_override(pkg, "vulnerabilities")
        assert ov["mode"] == "diverged"
        assert "2 resolved in-build" in ov["summary"] and "2 not-reachable" in ov["summary"]
        assert "CVE-DRIVER is still active" in ov["summary"]

    def test_diverged_tier_word_reflects_fail(self):
        pkg = {"safe_assessment": {"vulnerabilities": {"status": "fail", "label": "x"}},
               "policy_violations": {}, "findings": [
                   self._cve("CVE-DRIVER", 9.6, "exploitable"),
                   self._cve("CVE-A", 9.5, "exploitable", rem="accepted_risk"),
                   self._cve("CVE-N", 9.3, "not_affected", just="vulnerable_code_not_in_execute_path")]}
        ov = _mr._safe_category_override(pkg, "vulnerabilities")
        assert ov["mode"] == "diverged"
        assert "1 accepted" in ov["summary"] and "1 not-reachable" in ov["summary"]
        assert "stays failing because CVE-DRIVER" in ov["summary"]

    def test_same_tier_delta_attaches_in_card_without_recolor(self):
        # end-to-end through the card entry: the same-tier override attaches (ⓘ renders) but the
        # card status stays warning (to_status == effective, so no recolor to a better tier).
        html = _mr._safe_card("vulnerabilities",
                              {"status": "warning", "label": "x",
                               "override": _mr._safe_category_override(
                                   self._pkg([self._exploitable(), self._not_affected()]),
                                   "vulnerabilities")},
                              "pkg:pypi/x@1", "m")
        assert "diverged" in html or "safe-ov" in html


class TestCrossPathConsistency:
    """Regressions for filter/handling rules that must be applied uniformly across sibling paths."""

    def test_dedup_prefers_active_over_accepted_same_cve(self):
        # #1: an accepted (closed) copy must not win the CVE dedup over a live exploitable copy, or
        # _collect_stats counts the CVE as accepted and the Exploitable/severity tiles undercount.
        base = {"type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
                "assessment": {"cvss": {"score": 9.0}, "exploit": ["EXISTS"],
                               "reachability": {"state": "exploitable"}}}
        accepted = {**base, "id": "CVE-X", "remediation": {"status": "accepted_risk"}}
        active   = {**base, "id": "CVE-X"}
        assert _mr._finding_activity_score(active) < _mr._finding_activity_score(accepted)
        # accepted iterated FIRST must still lose the dedup to the active copy (tie used to let it win)
        winners = {f["id"]: f for f in _mr._dedup_cve_findings([{"findings": [accepted]}, {"findings": [active]}])}
        assert (winners["CVE-X"].get("remediation") or {}).get("status") != "accepted_risk"

    def test_residual_label_excludes_triaged_rollup(self):
        # #2: a TRIAGED roll-up (hidden from the CVE table) must not be named in the SAFE-card label,
        # matching the chips / status / ⓘ. Its only vuln is a still-exploitable TRIAGED roll-up, so the
        # card reads clean -- the old local predicate (no TRIAGED check) would keep the scanner label.
        rollup = {"id": "CVE-ROLL", "type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
                  "assessment": {"cvss": {"score": 9.5}, "exploit": ["EXISTS", "TRIAGED"],
                                 "reachability": {"state": "exploitable"}}}
        assert _mr._vuln_residual_label({"findings": [rollup]}) == _mr._SAFE_CLEAN_LABEL["vulnerabilities"]


class TestVexDownload:
    def test_menu_item_and_divider_present(self, plan_file):
        # "Download VEX document" sits last in the pipeline kebab, after a divider.
        r = _run(plan_file, "--no-error-code")
        assert 'class="pl-vex"' in r.stdout
        assert "Download VEX document" in r.stdout
        assert 'class="pl-sep"' in r.stdout
        # the divider + item come after the AI steps (last in the menu)
        assert r.stdout.index('class="pl-sep"') > r.stdout.index('data-step="remediate"')

    def test_downloads_via_bridge_not_embedded(self, plan_file):
        # The VEX is NOT embedded (it can go stale as the user triages); the report fetches it
        # from the bridge's /vex endpoint, which re-exports it fresh.
        r = _run(plan_file, "--no-error-code")
        assert "/vex" in r.stdout
        assert "window.RL_VEX" not in r.stdout

    def test_item_is_bridge_gated(self, plan_file):
        # /vex is a bridge call, so the item is hidden when the bridge is offline.
        r = _run(plan_file, "--no-error-code")
        assert "body:not(.rl-online) .pl-vex" in r.stdout


class TestChatActions:
    def test_chat_can_stage_actions(self, plan_file):
        # a structured chat answer ({summary, stage:[...]}) stages into the plan bar, not just text
        r = _run(plan_file, "--no-error-code")
        assert "function chatApplyAnswer" in r.stdout      # the structured-answer handler
        assert "window.rlChatApply" in r.stdout            # exposed for the profile chat + tests
        assert "function stageFromEnvelope" in r.stdout    # parses + stages the payload
        assert "chatApplyAnswer(m.answer,m.answer_format)" in r.stdout   # wired w/ the format tag

    def test_chat_answer_switches_on_format_tag(self, plan_file):
        # the renderer trusts the server's answer_format tag instead of guessing from shape;
        # prose is never parsed for actions, and legacy/untagged rows still fall back to sniffing.
        r = _run(plan_file, "--no-error-code")
        assert "function chatApplyAnswer(answer, fmt)" in r.stdout
        assert "fmt==='prose'" in r.stdout                 # prose -> render markdown, never parse
        assert "fmt==='actions'" in r.stdout               # actions -> stage the validated payload
        assert "function parseEnvelope" in r.stdout        # legacy fallback still parses by shape

    def test_chat_waiting_heartbeat(self, plan_file):
        # a quiet model never looks frozen: generic lines cycle on the waiting bubble
        r = _run(plan_file, "--no-error-code")
        assert "function heartbeat" in r.stdout
        assert "WAIT_MSGS" in r.stdout
        assert "Still working" in r.stdout
        assert "data-progts" in r.stdout                   # real progress defers the heartbeat


class TestPlanningMode:
    def test_kebab_enter_item(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert 'class="pl-plan"' in r.stdout
        assert "Enter planning mode" in r.stdout

    def test_navigator_and_exit_chrome(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        for marker in ('id="rl-plan-ui"', 'id="rl-plan-prev"', 'id="rl-plan-next"',
                       'id="rl-plan-progress"', 'id="rl-exit-plan"'):
            assert marker in r.stdout, marker
        # the X exit button is hidden unless planning is active
        assert "body:not(.rl-planning) .rl-exit-plan" in r.stdout

    def test_focus_layer_and_wrapper(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert '<section id="rl-pkgs">' in r.stdout            # cards region stays visible
        assert "body.rl-planning .report>*:not(#rl-pkgs)" in r.stdout  # everything else hides
        assert "pkg-card-ghost" in r.stdout                   # dashed end-of-deck card
        # the ACTIVE end card keeps its flex centering: the never-blank display:block reveal
        # (id-weighted) outranks the ghost's class-level flex recipe, which top-pinned the
        # All-set contents inside the 64vh card (user 2026-08-05: "should be centered")
        assert "body.rl-planning #rl-pkgs .pkg-card-ghost.pkg-active{display:flex}" in r.stdout

    def test_end_card_recap(self, plan_file):
        # the end-of-deck card is a "minimal polish" recap: a check badge, "All set"
        # copy, and a per-action breakdown built from the staged TASKS (reusing the
        # plan-bar TASK_ICON/ACT_LABEL + rl-task-<action> colours).
        r = _run(plan_file, "--no-error-code")
        assert "pkg-ghost-check" in r.stdout                   # the check badge
        assert "RL_ICO.check" in r.stdout                      # uses the shared check SVG
        assert ">All set<" in r.stdout                         # completion heading
        assert "You reviewed all " in r.stdout                 # coverage copy
        assert "pkg-ghost-sum" in r.stdout                     # breakdown chips row
        assert "rl-task-act rl-task-" in r.stdout              # chips reuse the plan-bar styling

    def test_table_launcher_and_deck_identity(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert 'id="assess-plan"' in r.stdout                 # 🚀 in the packages-table filter bar
        assert "data-purl=" in r.stdout                       # rows/cards carry purl for deck mapping
        assert "rlPlanFromTable" in r.stdout                  # both entry points call this

    def test_filter_is_single_select_segmented(self, plan_file):
        r = _run(plan_file, "--no-error-code")
        assert 'class="assess-seg"' in r.stdout                            # one segmented control
        assert "assess-seg-thumb" in r.stdout                             # sliding-thumb (Staleness/Security style)
        assert 'data-assess="__all__">All packages' in r.stdout           # scope: every package
        assert 'class="assess-seg-btn active" data-assess="__issues__"' in r.stdout  # issues = default
        assert "let _assessSel" in r.stdout                              # single-select (string, not a Set)
        assert "function _scopeOk" in r.stdout                           # cards+rows filtered by scope
        assert "function _moveThumb" in r.stdout                         # JS-positioned sliding thumb

    def test_zone_key_shortcuts(self, plan_file):
        # planning-only single-key bucket shortcuts (A/T/U/F) staged on the focused card,
        # with the key shown as a badge in the top-right of each drop zone.
        r = _run(plan_file, "--no-error-code")
        for kbd in ('class="rl-zone-key">A<', 'class="rl-zone-key">T<',
                    'class="rl-zone-key">U<', 'class="rl-zone-key">F<'):
            assert kbd in r.stdout, kbd
        assert "body.rl-planning .rl-zone-key" in r.stdout    # badges show only in planning mode
        assert "var ZONE_KEYS=" in r.stdout                   # key->zone map
        assert "a:'accept'" in r.stdout and "u:'upgrade'" in r.stdout
        assert "function keyStage" in r.stdout                # mirrors the drop handler (incl. danger modal)

    def test_auto_sort_present(self, plan_file):
        # the bar's Auto-sort play-through: classifier + bucket-flash + runner
        r = _run(plan_file, "--no-error-code")
        assert 'class="rl-bar-auto"' in r.stdout            # Auto-sort button on the plan bar
        assert "Auto-sort" in r.stdout
        assert "function classify" in r.stdout              # Smart-route classifier
        assert "rl-zone-fire" in r.stdout                   # per-bucket flash animation
        assert "function stepFrom" in r.stdout              # the play-through runner
        assert "body:not(.rl-planning) .rl-bar-auto" in r.stdout   # planning-only

    def test_phase2_polish_present(self, plan_file):
        # decided ✓ + auto-advance, slide animation, touch swipe, session persistence
        r = _run(plan_file, "--no-error-code")
        assert "pkg-decided" in r.stdout                      # decided cards get an action-coloured ring
        assert 'data-rl-zone="upgrade"' in r.stdout           # ring colour keyed to the staged action
        assert "function onStaged" in r.stdout                # auto-advance hook on staging
        assert "pkg-slide-r" in r.stdout and "pkg-slide-l" in r.stdout  # directional slide
        assert "touchend" in r.stdout                         # touch swipe nav
        assert "'rl_plan'" in r.stdout                        # session-restore key


class TestCategoryAssessmentOverride:
    def test_override_clears_card_not_floored_by_risk_tier(self):
        # disabled-policy case (rl-protect emits assessment.override.to_status=pass): the
        # inherent per-code risk_tier must NOT floor the card back to warning
        pkg = {"safe_assessment": {"licenses": {"status": "warning",
                                                "override": {"to_status": "pass"}}},
               "policy_violations": {"SQ12101": {"status": "pass"}},
               "findings": [{"id": "SQ12101", "type": "licenses",
                             "assessment": {"status": "pass", "risk_tier": "warning"}}]}
        assert _mr._effective_category_status(pkg, "licenses", "scan") == "pass"
        assert _mr._effective_category_status(pkg, "licenses", "fixed") == "pass"

    def test_real_gate_fail_still_escalates_under_override(self):
        # a genuine per-code gate fail still shows even under a category override (only the
        # inherent tier is dropped, not a real failing gate)
        pkg = {"safe_assessment": {"licenses": {"status": "pass",
                                                "override": {"to_status": "pass"}}},
               "policy_violations": {"SQ12101": {"status": "fail"}},
               "findings": [{"id": "SQ12101", "type": "licenses",
                             "assessment": {"status": "fail", "risk_tier": "warning"}}]}
        assert _mr._effective_category_status(pkg, "licenses", "scan") == "fail"

    def test_no_override_still_floors_at_risk_tier(self):
        # without a category override, the inherent risk_tier floor is unchanged
        pkg = {"safe_assessment": {"licenses": {"status": "warning"}},
               "policy_violations": {"SQ12101": {"status": "pass"}},
               "findings": [{"id": "SQ12101", "type": "licenses",
                             "assessment": {"status": "pass", "risk_tier": "warning"}}]}
        assert _mr._effective_category_status(pkg, "licenses", "scan") == "warning"


class TestGovernanceAcceptance:
    def test_blocked_governance_is_blocking(self):
        pkg = {"governance": [{"status": "blocked", "reason": "Version published 1 day(s) ago"}]}
        assert _mr._gov_blocking(pkg) is True

    def test_accepted_governance_not_blocking(self):
        # an acceptance overlay closes the block -> no longer forces REJECT/HIGH
        pkg = {"governance": [{"status": "blocked", "reason": "fresh",
                               "acceptance": {"statement": "ok", "audit": {"author": "a@b.com"}}}]}
        assert _mr._gov_blocking(pkg) is False

    def test_mixed_blocks_one_unaccepted_still_blocking(self):
        pkg = {"governance": [
            {"status": "blocked", "reason": "fresh", "acceptance": {"statement": "ok", "audit": {}}},
            {"status": "blocked", "reason": "license"}]}
        assert _mr._gov_blocking(pkg) is True

    def test_accepted_governance_renders_accepted_callout(self):
        pkg = {"purl": "pkg:pypi/x@1", "manifest_id": "m", "governance": [
            {"status": "blocked", "reason": "Version published 1 day(s) ago",
             "acceptance": {"statement": "accept fresh", "audit": {"author": "a@b.com"}}}]}
        html = _mr._governance_callout(pkg)
        assert "gov-accepted" in html and "rtag-acc" in html and "ACCEPTED" in html


class TestRevertRendering:
    # _safe_card_revert maps a SAFE-card override to the change type "Revert changes" undoes.
    def test_accepted_override_is_accept(self):
        assert _mr._safe_card_revert({"mode": "accepted", "to_status": "pass"}, "warning") == "accept"

    def test_fixed_override_not_revertible(self):
        assert _mr._safe_card_revert({"mode": "fixed", "to_status": "pass"}, "warning") == ""

    def test_disabled_policy_downgrade_is_suppress(self):
        # scanner downgrade (improvement, only to_status) -> reverting removes the override
        assert _mr._safe_card_revert({"to_status": "pass"}, "warning") == "suppress"

    def test_gate_escalation_not_revertible(self):
        # a profile gate escalation (worsening) is not a change we own -> no revert
        assert _mr._safe_card_revert({"from_status": "pass", "to_status": "fail"}, "pass") == ""

    def test_no_override_no_revert(self):
        assert _mr._safe_card_revert(None, "pass") == ""

    def test_kebab_emits_reverted_attr(self):
        html = _mr._kebab("cve", "pkg:pypi/x@1", "m", "CVE-1", "lbl", reverted="accept")
        assert 'data-rl-reverted="accept"' in html

    def test_kebab_default_reverted_empty(self):
        html = _mr._kebab("cve", "pkg:pypi/x@1", "m", "CVE-1", "lbl")
        assert 'data-rl-reverted=""' in html

    def test_governance_accept_card_offers_revert(self):
        pkg = {"purl": "pkg:pypi/x@1", "manifest_id": "m", "governance": [
            {"status": "blocked", "reason": "fresh",
             "acceptance": {"statement": "ok", "audit": {"author": "a@b.com"}}}]}
        assert 'data-rl-reverted="governance"' in _mr._governance_callout(pkg)

    def test_unaccepted_governance_no_revert(self):
        pkg = {"purl": "pkg:pypi/x@1", "manifest_id": "m", "governance": [
            {"status": "blocked", "reason": "fresh"}]}
        assert 'data-rl-reverted="governance"' not in _mr._governance_callout(pkg)

    def test_accepted_safe_card_offers_revert(self):
        html = _mr._safe_card("licenses", {"status": "warning",
                                           "override": {"mode": "accepted", "to_status": "pass"}},
                              "pkg:pypi/x@1", "m")
        assert 'data-rl-reverted="accept"' in html

    def test_downgraded_safe_card_offers_suppress_revert(self):
        html = _mr._safe_card("licenses", {"status": "warning", "override": {"to_status": "pass"}},
                              "pkg:pypi/x@1", "m")
        assert 'data-rl-reverted="suppress"' in html


class TestPkgWorstStatus:
    def _pkg(self, sa):
        return {"safe_assessment": sa}

    def test_all_pass_no_override(self):
        pkg = self._pkg({"vulnerabilities": {"status": "pass"}, "licenses": {"status": "pass"}})
        assert _mr._pkg_worst_status(pkg) == "pass"

    def test_raw_warning_no_override(self):
        pkg = self._pkg({"vulnerabilities": {"status": "warning"}})
        assert _mr._pkg_worst_status(pkg) == "warning"

    def test_raw_fail_no_override(self):
        pkg = self._pkg({"vulnerabilities": {"status": "fail"}})
        assert _mr._pkg_worst_status(pkg) == "fail"

    def test_warning_overridden_to_pass(self):
        pkg = self._pkg({"vulnerabilities": {"status": "warning", "override": {"to_status": "pass"}}})
        assert _mr._pkg_worst_status(pkg) == "pass"

    def test_fail_overridden_to_warning(self):
        pkg = self._pkg({"vulnerabilities": {"status": "fail", "override": {"to_status": "warning"}}})
        assert _mr._pkg_worst_status(pkg) == "warning"

    def test_fail_overridden_to_pass(self):
        pkg = self._pkg({"vulnerabilities": {"status": "fail", "override": {"to_status": "pass"}}})
        assert _mr._pkg_worst_status(pkg) == "pass"

    def test_override_does_not_hide_other_raw_fail(self):
        pkg = self._pkg({
            "vulnerabilities": {"status": "warning", "override": {"to_status": "pass"}},
            "licenses":        {"status": "fail"},
        })
        assert _mr._pkg_worst_status(pkg) == "fail"

    def test_empty_safe_assessment(self):
        assert _mr._pkg_worst_status({"safe_assessment": {}}) == "pass"

    def test_pass_overridden_to_warning(self):
        pkg = self._pkg({"vulnerabilities": {"status": "pass", "override": {"to_status": "warning"}}})
        assert _mr._pkg_worst_status(pkg) == "warning"

    def test_pass_overridden_to_fail(self):
        pkg = self._pkg({"vulnerabilities": {"status": "pass", "override": {"to_status": "fail"}}})
        assert _mr._pkg_worst_status(pkg) == "fail"

    def test_warning_overridden_to_fail(self):
        pkg = self._pkg({"vulnerabilities": {"status": "warning", "override": {"to_status": "fail"}}})
        assert _mr._pkg_worst_status(pkg) == "fail"


# ---------------------------------------------------------------------------
# Policy violation acceptance rendering
# ---------------------------------------------------------------------------

def _make_accepted_violation_plan(stmt="Accepted: low-risk secrets in vendored code.",
                                   author="sec@example.com", ts="2026-05-22T10:00:00+02:00",
                                   reason="Reviewed with security team.", summary="No credential exposure."):
    """Return a minimal plan with one package that has SQ34304 as a failing
    policy_violation AND a matching NOT_CVE plan finding marked accepted_risk."""
    return {
        "analysis": {
            "report": {
                "project": "/work/proj",
                "manifests": [{"id": "aaaa", "file": "requirements.txt",
                               "report": "r.json", "assessed_at": "2026-05-22T10:00:00+02:00"}],
                "triaged_at": "2026-05-22T11:00:00+02:00",
                "remediated_at": None,
            },
            "summary": {"approve": 0, "warn": 0, "reject": 1,
                        "findings": {"0": 0, "1": 0, "2": 0, "3": 0}, "overall": "REJECT"},
            "packages": [{
                "purl":            "pkg:pypi/somelib@1.0.0",
                "manifest_id":     "aaaa",
                "recommendation":  "REJECT",
                "effective_status": "REJECT",
                "license":         "MIT",
                "published":       "2025-01-01T00:00:00+00:00",
                "report_url":      "",
                "dependencies":    [],
                "governance":      [],
                "classifications": [],
                "overrides":       [],
                "safe_assessment": {},
                "indicators":      [],
                "policy_violations": {
                    "SQ34304": {
                        "status":      "fail",
                        "description": "Detected presence of web service access tokens.",
                        "violations":  2,
                        "override":    None,
                    }
                },
                "findings": [{
                    "id":            "SQ34304",
                    "type":          "secrets",
                    "priority":      1,
                    "label":         "Detected presence of web service access tokens.",
                    "assessment":    {"status": "fail", "cvss": None, "exploit": [],
                                     "reachability": None, "recommendation": None, "notes": ""},
                    "triage":        {"verdict": "NOT_CVE", "severity_adjustment": "UNCHANGED",
                                     "notes": "", "triaged_at": "2026-05-22T10:30:00+02:00", "sources": []},
                    "remediation":   {
                        "status":  "accepted_risk",
                        "action":  "override",
                        "summary": summary,
                        "acceptance": {
                            "statement": stmt,
                            "audit": {"author": author, "timestamp": ts, "reason": reason},
                        },
                    },
                    "investigation": None,
                    "transitive_sources": None,
                }],
            }],
        }
    }


class TestPolicyViolationAcceptance:
    """Policy violations marked accepted_risk render as a green PASS (one cleared-state label, same as
    resolved-by-triage) — not a separate ACCEPTED pill — with a person icon marking the human decision
    and the audit trail in the ⓘ, instead of the FAIL badge."""

    def test_accepted_violation_renders_pass_with_usermark(self, tmp_path):
        plan = _make_accepted_violation_plan()
        p = (tmp_path / "plan.json")
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        m = re.search(r'class="callout callout-policy".*?</table>', r.stdout, re.DOTALL)
        assert m is not None
        assert "pol-usermark" in m.group(0)         # person icon marks the user-accepted row
        assert "badge-pass" in m.group(0)            # rendered PASS, not the old purple ACCEPTED pill
        assert "rtag-acc" not in m.group(0)          # the separate ACCEPTED label is gone

    def test_accepted_violation_not_labelled_accepted_in_policy_table(self, tmp_path):
        plan = _make_accepted_violation_plan()
        p = (tmp_path / "plan.json")
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        m = re.search(r'class="callout callout-policy".*?</table>', r.stdout, re.DOTALL)
        assert m is not None
        assert ">ACCEPTED<" not in m.group(0)        # PASS pill, not an ACCEPTED text label

    def test_accepted_violation_no_fail_badge(self, tmp_path):
        plan = _make_accepted_violation_plan()
        p = (tmp_path / "plan.json")
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        # Extract the callout-policy section and verify it has no badge-fail
        m = re.search(r'class="callout callout-policy".*?</table>', r.stdout, re.DOTALL)
        assert m is not None, "callout-policy section not found"
        assert "badge-fail" not in m.group(0)

    def test_accepted_violation_shows_statement(self, tmp_path):
        stmt = "Accepted: low-risk secrets in vendored test fixtures."
        plan = _make_accepted_violation_plan(stmt=stmt)
        p = (tmp_path / "plan.json")
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        assert stmt in r.stdout

    def test_accepted_violation_shows_audit_author(self, tmp_path):
        plan = _make_accepted_violation_plan(author="security@corp.com")
        p = (tmp_path / "plan.json")
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        assert "security@corp.com" in r.stdout

    def test_accepted_violation_shows_summary(self, tmp_path):
        plan = _make_accepted_violation_plan(summary="Token is test fixture only, no production exposure.")
        p = (tmp_path / "plan.json")
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        assert "Token is test fixture only, no production exposure." in r.stdout

    def test_accepted_violation_shows_safe_ov_icon(self, tmp_path):
        plan = _make_accepted_violation_plan()
        p = (tmp_path / "plan.json")
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        m = re.search(r'class="callout callout-policy".*?</table>', r.stdout, re.DOTALL)
        assert m is not None
        assert "safe-ov" in m.group(0)
        assert "data-override" in m.group(0)

    def test_accepted_violation_shows_violation_count(self, tmp_path):
        plan = _make_accepted_violation_plan()
        p = (tmp_path / "plan.json")
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        # count=2 from the fixture — must show "2 violation" not "—"
        assert "2 violation" in r.stdout

    def test_accepted_violation_no_cvd_acceptance_block(self, tmp_path):
        # Acceptance details must be in the tooltip (data-override), not an inline block
        plan = _make_accepted_violation_plan()
        p = (tmp_path / "plan.json")
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        m = re.search(r'class="callout callout-policy".*?</table>', r.stdout, re.DOTALL)
        assert m is not None
        assert "cvd-acceptance" not in m.group(0)

    def test_accepted_violation_statement_in_data_override(self, tmp_path):
        stmt = "Accepted: low-risk secrets in vendored code."
        plan = _make_accepted_violation_plan(stmt=stmt)
        p = (tmp_path / "plan.json")
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        # Statement must be present in the data-override attribute (HTML-encoded)
        assert stmt in r.stdout

    def test_accepted_violation_pkg_label_not_policy_violation(self, tmp_path):
        # _pkg_assessment_label must not return "Policy violation" when the only
        # non-CVE finding has been accepted.
        pkg = {
            "governance": [],
            "findings": [{
                "type":       "secrets",
                "assessment": {"status": "fail"},
                "triage":     {"verdict": "NOT_CVE"},
                "remediation": {"status": "accepted_risk"},
            }],
        }
        assert _mr._pkg_assessment_label(pkg)[1] != "Policy violation"


# ---------------------------------------------------------------------------
# Safe-assessment override helpers
# ---------------------------------------------------------------------------

def _acc(statement="Accepted risk.", author="sec@example.com",
         ts="2026-05-26T10:00:00+02:00", reason="Reviewed."):
    return {
        "status": "accepted_risk",
        "action": "none",
        "summary": "Triager accepted this finding.",
        "acceptance": {
            "statement": statement,
            "audit": {"author": author, "timestamp": ts, "reason": reason},
        },
    }


def _vuln_finding(cvss=7.5, exploit=None, verdict="CONFIRMED", rem_status=None):
    return {
        "id":   "CVE-2024-0001",
        "type": "vulnerability",
        "priority": 2,
        "label": "Test CVE.",
        "assessment": {
            "status": "warning",
            "cvss":   {"version": 3, "score": cvss, "vector": None},
            "exploit": exploit or [],
            "reachability": None,
            "recommendation": None,
            "notes": "",
        },
        "triage":      {"verdict": verdict, "severity_adjustment": "UNCHANGED",
                        "notes": "", "triaged_at": "2026-05-26T10:00:00+02:00"},
        "remediation": {"status": rem_status} if rem_status else None,
        "investigation": None,
    }


class TestHasActiveVulnFor:
    def test_accepted_not_active(self):
        f = _vuln_finding(cvss=9.5, rem_status="accepted_risk")
        assert not _mr._has_active_vuln_for([f], lambda x: _mr._f_cvss(x) >= 9.0)

    def test_resolved_not_active(self):
        f = _vuln_finding(cvss=9.5, rem_status="resolved")
        assert not _mr._has_active_vuln_for([f], lambda x: _mr._f_cvss(x) >= 9.0)

    def test_false_positive_not_active(self):
        f = _vuln_finding(cvss=9.5, verdict="FALSE_POSITIVE")
        assert not _mr._has_active_vuln_for([f], lambda x: _mr._f_cvss(x) >= 9.0)

    def test_not_cve_not_active(self):
        # NOT_CVE is the real verdict; the old inline copy tested a dead "NOT_APPLICABLE" value.
        # Now routed through _cve_active, which drops NOT_CVE.
        f = _vuln_finding(cvss=9.5, verdict="NOT_CVE")
        assert not _mr._has_active_vuln_for([f], lambda x: _mr._f_cvss(x) >= 9.0)

    def test_not_reachable_not_active(self):
        # audit fix A: a not-reachable / component_fixed CVE is now correctly dropped (the inline copy
        # missed this arm, so a policy code whose CVEs were cleared still showed as failing).
        f = _vuln_finding(cvss=9.5)
        f["assessment"]["reachability"] = {"state": "not_affected", "justification": "vulnerable_code_not_present"}
        assert not _mr._has_active_vuln_for([f], lambda x: _mr._f_cvss(x) >= 9.0)

    def test_confirmed_critical_is_active(self):
        f = _vuln_finding(cvss=9.5)
        assert _mr._has_active_vuln_for([f], lambda x: _mr._f_cvss(x) >= 9.0)

    def test_exploit_flag_match(self):
        f = _vuln_finding(exploit=["MANDATE"])
        assert _mr._has_active_vuln_for([f], lambda x: "MANDATE" in _mr._f_exploit(x))

    def test_non_vuln_type_skipped(self):
        f = {**_vuln_finding(), "type": "threats"}
        assert not _mr._has_active_vuln_for([f], lambda x: True)


class TestPolicyCodeResolution:
    """A policy code must reflect the TRIAGE state of the finding(s) feeding it. When cleared by
    triage (a vuln code whose CVEs are all not-reachable/resolved, or an ordinary code whose backing
    finding is FALSE_POSITIVE / resolved) but NOT risk-accepted, the row is KEPT and rendered a green
    PASS + provenance ⓘ — the scanner FAIL was overridden by triage — never a stale FAIL, never
    dropped. Risk-accepted -> ACCEPTED. Still-active -> plain FAIL/WARN."""

    # ---- vulnerability-driven codes (SQ31xxx) ----
    def _vuln_plan(self, reachability, rem_status=None):
        cve = {
            "id": "CVE-2024-9001", "type": "vulnerability", "priority": 2, "label": "Critical RCE.",
            "assessment": {"status": "fail", "cvss": {"version": 3, "score": 9.8, "vector": None},
                           "exploit": ["EXISTS", "MANDATE"], "reachability": reachability,
                           "recommendation": None, "notes": ""},
            "triage": {"verdict": "CONFIRMED", "severity_adjustment": "DOWNGRADED",
                       "notes": "", "triaged_at": "2026-07-03T10:00:00+02:00"},
            "remediation": {"status": rem_status} if rem_status else None,
            "investigation": None,
        }
        return {"analysis": {"packages": [{
            "purl": "pkg:pypi/pylibmc@1.6.3",
            "policy_violations": {
                "SQ31104": {"status": "fail", "description": "Critical severity vulnerabilities.",
                            "violations": 1, "override": None},
                "SQ18113": {"status": "fail", "description": "Missing hardening.",
                            "violations": 3, "override": None},
            },
            "findings": [cve],
        }]}}

    # ---- ordinary (non-vuln) codes: a backing NOT_CVE finding whose id == code ----
    def _policy_plan(self, verdict="NOT_CVE", rem_status=None, gate="fail"):
        f = {
            "id": "SQ14106", "type": "hardening", "priority": 2, "label": "Missing stack protection.",
            "assessment": {"status": gate, "risk_tier": "fail", "cvss": None, "exploit": [],
                           "reachability": None, "recommendation": None, "notes": ""},
            "triage": {"verdict": verdict, "severity_adjustment": "UNCHANGED",
                       "notes": "", "triaged_at": "2026-07-03T10:00:00+02:00"},
            "remediation": {"status": rem_status} if rem_status else None,
            "investigation": None,
        }
        return {"analysis": {"packages": [{
            "purl": "pkg:pypi/pylibmc@1.6.3",
            "policy_violations": {
                "SQ14106": {"status": gate, "description": "Stack protection absent.",
                            "violations": 1, "override": None},
            },
            "findings": [f],
        }]}}

    def _codes(self, plan):
        rows = _mr._load_policy_violations(plan).get("pkg:pypi/pylibmc@1.6.3", [])
        return {r[0]: r for r in rows}

    def test_vuln_resolved_kept_when_cve_not_reachable(self):
        codes = self._codes(self._vuln_plan({"state": "not_affected", "justification": "component_not_present"}))
        code, desc, count, ov, eff, acc, res = codes["SQ31104"]
        assert acc is None and res is not None                 # not accepted -> resolved provenance
        assert "cleared by triage" in res["summary"]
        assert codes["SQ18113"][6] is None                     # a real non-vuln FAIL is untouched

    def test_vuln_resolved_when_component_fixed(self):
        codes = self._codes(self._vuln_plan({"state": "not_affected", "justification": "vulnerable_code_not_present"}))
        assert codes["SQ31104"][6] is not None
        assert "component patched" in codes["SQ31104"][6]["summary"]

    def test_vuln_stays_fail_when_cve_active(self):
        codes = self._codes(self._vuln_plan({"state": "exploitable", "justification": None}))
        assert codes["SQ31104"][4] == "fail"
        assert codes["SQ31104"][5] is None and codes["SQ31104"][6] is None

    def test_vuln_accepted_shows_accepted_not_resolved(self):
        codes = self._codes(self._vuln_plan({"state": "exploitable", "justification": None}, rem_status="accepted_risk"))
        assert codes["SQ31104"][5] is not None and codes["SQ31104"][6] is None

    # ---- audit #1: ordinary policy codes cleared by FALSE_POSITIVE / resolved ----
    def test_nonvuln_false_positive_resolved(self):
        # backing finding dismissed FALSE_POSITIVE -> PASS + provenance, not a stale FAIL
        codes = self._codes(self._policy_plan(verdict="FALSE_POSITIVE"))
        assert codes["SQ14106"][5] is None and codes["SQ14106"][6] is not None
        assert "false positive" in codes["SQ14106"][6]["summary"]

    def test_nonvuln_remediation_resolved(self):
        codes = self._codes(self._policy_plan(verdict="NOT_CVE", rem_status="resolved"))
        assert codes["SQ14106"][6] is not None
        assert "fixed" in codes["SQ14106"][6]["summary"]

    def test_nonvuln_accepted_any_verdict(self):
        # audit #1: ACCEPTED lookup broadened beyond verdict==NOT_CVE — any accepted_risk finding
        codes = self._codes(self._policy_plan(verdict="CONFIRMED", rem_status="accepted_risk"))
        assert codes["SQ14106"][5] is not None and codes["SQ14106"][6] is None

    def test_nonvuln_active_stays_fail(self):
        codes = self._codes(self._policy_plan(verdict="NOT_CVE"))
        assert codes["SQ14106"][4] == "fail"
        assert codes["SQ14106"][5] is None and codes["SQ14106"][6] is None

    def test_nonvuln_warning_resolved_second_pass(self):
        # a gate-warning finding that's resolved must render PASS + provenance (not a stale WARN)
        codes = self._codes(self._policy_plan(verdict="NOT_CVE", rem_status="resolved", gate="warning"))
        assert codes["SQ14106"][6] is not None

    def test_resolved_row_renders_pass_and_provenance(self, tmp_path):
        # End-to-end: the rendered panel shows a green PASS badge + the safe-ov ⓘ (mode resolved)
        # carrying the provenance summary — and NOT the old NOT REACHABLE tag or a FAIL badge.
        plan = json.loads(json.dumps(_PLAN))
        pkg = plan["analysis"]["packages"][0]
        pkg["purl"] = "pkg:pypi/pylibmc@1.6.3"
        pkg["policy_violations"] = {
            "SQ31104": {"status": "fail", "description": "Critical severity vulnerabilities.",
                        "violations": 1, "override": None},
        }
        pkg["findings"] = [{
            "id": "CVE-2024-9001", "type": "vulnerability", "priority": 2, "label": "Critical RCE.",
            "assessment": {"status": "fail", "cvss": {"version": 3, "score": 9.8, "vector": None},
                           "exploit": ["EXISTS", "MANDATE"],
                           "reachability": {"state": "not_affected", "justification": "component_not_present"},
                           "recommendation": None, "notes": ""},
            "triage": {"verdict": "CONFIRMED", "severity_adjustment": "DOWNGRADED",
                       "notes": "", "triaged_at": "2026-07-03T10:00:00+02:00"},
            "remediation": None, "investigation": None,
        }]
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        html = _run(p, "--no-error-code").stdout
        assert "cleared by triage" in html                     # provenance summary present
        # scope the badge assertions to the policy table (the CVE table legitimately shows the CVE's
        # own NOT REACHABLE tag): the policy row must be a green PASS, never the old rtag-nr tag/FAIL.
        m = re.search(r'<table class="policy-table">.*?</table>', html, re.DOTALL)
        assert m is not None
        assert "badge-pass" in m.group(0)
        assert "rtag-nr" not in m.group(0) and "badge-fail" not in m.group(0)


class TestSafeAssessmentOverrideEndToEnd:
    """End-to-end: the safe assessment card flips when violations are accepted."""

    def _make_plan_with_safe_assessment(self, sa_status, findings, policy_violations):
        plan = json.loads(json.dumps(_PLAN))
        pkg = plan["analysis"]["packages"][0]
        pkg["safe_assessment"] = {"secrets": {"status": sa_status, "label": "2 secrets found"}}
        pkg["findings"] = findings
        pkg["policy_violations"] = policy_violations
        return plan

    def test_secrets_card_flips_to_pass_when_all_accepted(self, tmp_path):
        findings = [{
            "id":          "SQ34101",
            "type":        "secrets",
            "priority":    1,
            "label":       "Web service access token.",
            "assessment":  {"status": "fail", "risk_tier": "fail", "cvss": None, "exploit": [],
                            "reachability": None, "recommendation": None, "notes": ""},
            "triage":      {"verdict": "NOT_CVE", "severity_adjustment": "UNCHANGED",
                            "notes": "", "triaged_at": "2026-05-26T10:00:00+02:00"},
            "remediation": _acc(),
            "investigation": None,
        }]
        policy_violations = {
            "SQ34101": {"status": "fail", "description": "Token found.", "violations": 1, "override": None}
        }
        plan = self._make_plan_with_safe_assessment("fail", findings, policy_violations)
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        # The secrets safe card must now show class="pass" and an i icon
        assert 'safe-card pass' in r.stdout
        assert 'safe-ov' in r.stdout

    def test_scanner_downgrade_superseded_when_all_accepted(self, tmp_path):
        # rl-protect profile downgraded fail → warning via scanner override,
        # but AI accepted all CVEs → card should flip to pass.
        findings = [{
            "id":          "SQ34101",
            "type":        "secrets",
            "priority":    1,
            "label":       "Web service access token.",
            "assessment":  {"status": "fail", "risk_tier": "fail", "cvss": None, "exploit": [],
                            "reachability": None, "recommendation": None, "notes": ""},
            "triage":      {"verdict": "NOT_CVE", "severity_adjustment": "UNCHANGED",
                            "notes": "", "triaged_at": "2026-05-26T10:00:00+02:00"},
            "remediation": _acc(),
            "investigation": None,
        }]
        policy_violations = {
            "SQ34101": {"status": "fail", "description": "Token found.", "violations": 1, "override": None}
        }
        plan = json.loads(json.dumps(_PLAN))
        pkg = plan["analysis"]["packages"][0]
        pkg["safe_assessment"] = {
            "secrets": {
                "status": "fail",
                "label": "2 secrets found",
                "override": {"to_status": "warning", "audit": {"author": "profile", "reason": "downgraded"}},
            }
        }
        pkg["findings"] = findings
        pkg["policy_violations"] = policy_violations
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        assert 'safe-card pass' in r.stdout

    def _make_license_plan(self, findings, policy_violations):
        plan = json.loads(json.dumps(_PLAN))
        pkg = plan["analysis"]["packages"][0]
        pkg["safe_assessment"] = {
            "licenses": {"status": "warning", "label": "1 copyleft component", "count": 1, "override": None}
        }
        pkg["findings"] = findings
        pkg["policy_violations"] = policy_violations
        return plan

    def _sq12405_finding(self, rem=None):
        return {
            "id":          "SQ12405",
            "type":        "licenses",
            "priority":    1,
            "label":       "Copyleft license detected.",
            "assessment":  {"status": "pass", "risk_tier": "warning", "cvss": None, "exploit": [],
                            "reachability": None, "recommendation": None, "notes": ""},
            "triage":      {"verdict": "NOT_CVE", "severity_adjustment": "UNCHANGED",
                            "notes": "", "triaged_at": "2026-05-26T10:00:00+02:00"},
            "remediation": (rem if rem is not None else None),
            "investigation": None,
        }

    def test_licenses_card_escalated_to_fail_when_gate_override_present(self, tmp_path):
        # Scanner rollup = warning; profile overrides SQ12405 gate PASS→FAIL stored in
        # policy_violations.override (finding.assessment.status stays 'pass').
        # The rendered card must show class="safe-card fail" and an ⓘ for the override.
        pv = {"SQ12405": {"status": "pass", "description": "Copyleft license.",
                          "violations": 1, "override": {"to_status": "fail",
                          "audit": {"author": "sec@example.com", "reason": "Test override."}}}}
        plan = self._make_license_plan([self._sq12405_finding()], pv)
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        assert 'safe-card fail' in r.stdout
        assert 'safe-ov' in r.stdout
        # The ⓘ tooltip must read the pre-override scanner rollup as from_status — i.e.
        # "warning → fail", not "fail → fail". (_safe_card re-derives from_status from
        # entry["status"], so the escalation must NOT overwrite status with the new value.)
        assert "&quot;from_status&quot;: &quot;warning&quot;" in r.stdout
        assert "&quot;from_status&quot;: &quot;fail&quot;" not in r.stdout

    def test_licenses_card_pass_with_info_when_gate_override_accepted(self, tmp_path):
        # Same override setup but the gate-fail finding is accepted → card drops to pass with ⓘ.
        pv = {"SQ12405": {"status": "pass", "description": "Copyleft license.",
                          "violations": 1, "override": {"to_status": "fail"}}}
        plan = self._make_license_plan([self._sq12405_finding(rem=_acc())], pv)
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        assert 'safe-card pass' in r.stdout
        assert 'safe-ov' in r.stdout

    def test_secrets_card_unchanged_when_not_all_accepted(self, tmp_path):
        findings = [{
            "id":          "SQ34101",
            "type":        "secrets",
            "priority":    1,
            "label":       "Web service access token.",
            "assessment":  {"status": "fail", "risk_tier": "fail", "cvss": None, "exploit": [],
                            "reachability": None, "recommendation": None, "notes": ""},
            "triage":      {"verdict": "NOT_CVE", "severity_adjustment": "UNCHANGED",
                            "notes": "", "triaged_at": "2026-05-26T10:00:00+02:00"},
            "remediation": None,  # NOT accepted
            "investigation": None,
        }]
        policy_violations = {
            "SQ34101": {"status": "fail", "description": "Token found.", "violations": 1, "override": None}
        }
        plan = self._make_plan_with_safe_assessment("fail", findings, policy_violations)
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        # Card must remain fail, no synthetic override icon
        assert 'safe-card fail' in r.stdout


# ---------------------------------------------------------------------------
# SQ31xxx policy violation acceptance (synthesized from CVE findings)
# ---------------------------------------------------------------------------

def _make_sq31xxx_plan(code="SQ31104", cve_findings=None):
    """Minimal plan with one package having a SQ31xxx policy violation."""
    return {
        "analysis": {
            "packages": [{
                "purl": "pkg:pypi/vuln-pkg@1.0.0",
                "policy_violations": {
                    code: {"status": "fail", "description": "Critical CVEs detected.", "violations": 1, "override": None}
                },
                "findings": cve_findings or [],
            }]
        }
    }


class TestSQ31xxxPolicyCalloutAcceptance:
    """SQ31xxx policy violations show ACCEPTED when all matching CVEs are accepted."""

    def test_critical_cve_accepted_synthesizes_acc_data(self):
        cve = _vuln_finding(cvss=9.5)
        cve["remediation"] = _acc("Accepted: non-reachable.")
        plan = _make_sq31xxx_plan("SQ31104", [cve])
        result = _mr._load_policy_violations(plan)
        assert "pkg:pypi/vuln-pkg@1.0.0" in result
        _, _, _, _, _, acc_data, _ = result["pkg:pypi/vuln-pkg@1.0.0"][0]
        assert acc_data is not None
        assert acc_data.get("status") == "accepted_risk"

    def test_exploit_cve_accepted_synthesizes_acc_data(self):
        # SQ31102 = EXISTS exploit flag
        cve = _vuln_finding(cvss=8.0, exploit=["EXISTS"])
        cve["remediation"] = _acc()
        plan = _make_sq31xxx_plan("SQ31102", [cve])
        result = _mr._load_policy_violations(plan)
        assert "pkg:pypi/vuln-pkg@1.0.0" in result
        _, _, _, _, _, acc_data, _ = result["pkg:pypi/vuln-pkg@1.0.0"][0]
        assert acc_data is not None

    def test_active_cve_no_synthesis(self):
        cve = _vuln_finding(cvss=9.5)  # no remediation
        plan = _make_sq31xxx_plan("SQ31104", [cve])
        result = _mr._load_policy_violations(plan)
        assert "pkg:pypi/vuln-pkg@1.0.0" in result
        _, _, _, _, _, acc_data, _ = result["pkg:pypi/vuln-pkg@1.0.0"][0]
        assert acc_data is None

    def test_no_matching_cve_no_synthesis(self):
        # CVSS 6.0 doesn't match SQ31104 (≥9.0 threshold) → no matched CVEs → no synthesis
        cve = _vuln_finding(cvss=6.0)
        cve["remediation"] = _acc()
        plan = _make_sq31xxx_plan("SQ31104", [cve])
        result = _mr._load_policy_violations(plan)
        assert "pkg:pypi/vuln-pkg@1.0.0" in result
        _, _, _, _, _, acc_data, _ = result["pkg:pypi/vuln-pkg@1.0.0"][0]
        assert acc_data is None

    def test_one_active_one_accepted_no_synthesis(self):
        # Two CVEs matching SQ31104; one active → synthesis blocked
        cve_acc = _vuln_finding(cvss=9.5)
        cve_acc["remediation"] = _acc()
        cve_act = {**_vuln_finding(cvss=9.8), "id": "CVE-2024-0002", "remediation": None}
        plan = _make_sq31xxx_plan("SQ31104", [cve_acc, cve_act])
        result = _mr._load_policy_violations(plan)
        _, _, _, _, _, acc_data, _ = result["pkg:pypi/vuln-pkg@1.0.0"][0]
        assert acc_data is None

    def test_end_to_end_shows_accepted_badge(self, tmp_path):
        plan = json.loads(json.dumps(_PLAN))
        pkg = plan["analysis"]["packages"][0]
        pkg["policy_violations"] = {
            "SQ31104": {"status": "fail", "description": "Critical CVE present.", "violations": 1, "override": None}
        }
        cve = _vuln_finding(cvss=9.5)
        cve["remediation"] = _acc("Non-reachable transitive dep.")
        pkg["findings"] = [cve]
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        idx = r.stdout.find('class="callout callout-policy"')
        assert idx != -1, "callout-policy section not found"
        seg = r.stdout[idx:idx + 4000]      # callout nests a thead + tbody; scan the whole block
        assert "badge-pass" in seg          # accepted vuln code renders PASS (unified cleared-state label)
        assert "pol-usermark" in seg        # ...marked with the person icon (user decision)


class TestPolicyChecksPassOptIn:
    """The full policy posture is auditable: PASSING checks — incl. the CVE-related SQ31xxx codes,
    otherwise invisible unless they FAIL — are surfaced behind a status-filter dropdown (opt-in),
    while live/handled rows (fail/warn/accepted, and resolved-by-triage) stay default-visible. PASS
    auto-reveals when it is the only status, so a fully-triaged card's block never vanishes."""

    def _plan(self, purl, pv, findings=None):
        return {"analysis": {"packages": [{"purl": purl, "policy_violations": pv,
                                           "findings": findings or []}]}}

    def test_genuine_pass_vuln_code_now_surfaced(self):
        # SQ31105 (high-severity vulns) with NO matching CVE is genuinely passing -> surfaced as pass.
        pv = {"SQ31105": {"status": "pass", "description": "high severity vulnerabilities",
                          "violations": 2, "override": None}}
        rows = _mr._load_policy_violations(self._plan("pkg:pypi/x@1.0", pv))["pkg:pypi/x@1.0"]
        assert [r[0] for r in rows] == ["SQ31105"] and rows[0][4] == "pass"
        html = _mr._policy_callout(rows, "pkg:pypi/x@1.0", "m")
        assert 'data-status="pass"' in html and "Policy checks" in html   # renamed from "Policy violations"

    def test_vuln_code_row_is_risk_aware_not_gate(self):
        # THE FIX: a vuln code's row severity mirrors the SAFE card (catalogue risk tier while a
        # matching CVE is active), NOT the lenient gate. SQ31105 gate=pass but catalogue risk=warning,
        # and an active high CVE is present -> the row reads WARN, matching the amber Vulnerabilities
        # card, instead of a misleading green PASS. It buckets as "warn" (default-visible), not opt-in.
        high = _vuln_finding(cvss=8.1)          # active high-severity CVE (reachability default -> active)
        pv = {"SQ31105": {"status": "pass", "description": "high severity vulnerabilities",
                          "violations": 1, "override": None}}
        rows = _mr._load_policy_violations(self._plan("pkg:pypi/x@1.0", pv, [high]))["pkg:pypi/x@1.0"]
        code, desc, cnt, ov, eff, acc, res = rows[0]
        assert code == "SQ31105" and eff == "warning"      # risk tier, not the gate "pass"
        html = _mr._policy_callout(rows, "pkg:pypi/x@1.0", "m")
        assert 'data-status="warn"' in html                # default-visible, agrees with the SAFE card

    def test_vuln_code_clears_to_pass_when_cves_handled(self):
        # Once the matching CVEs are all cleared (not-reachable), the vuln code's row clears too — it
        # is no longer a live warning, so it reads a resolved PASS (like the SAFE card going green).
        cleared = _vuln_finding(cvss=8.1)
        cleared["assessment"]["reachability"] = {"state": "not_affected", "justification": "component_not_present"}
        pv = {"SQ31105": {"status": "pass", "description": "high severity vulnerabilities",
                          "violations": 1, "override": None}}
        rows = _mr._load_policy_violations(self._plan("pkg:pypi/x@1.0", pv, [cleared]))["pkg:pypi/x@1.0"]
        code, desc, cnt, ov, eff, acc, res = rows[0]
        assert code == "SQ31105" and res is not None        # resolved-by-triage (no live warning left)

    def test_vuln_row_capped_at_card_under_lenient_profile(self):
        # Review D1: a lenient profile can gate a critical CVE (catalogue "fail") below its tier. The
        # policy row must NOT read more severe than the SAFE card — it is capped at the vulnerabilities
        # scan status, so worst-row == card. (Before the fix `max(tier, gate)` rendered a red FAIL row
        # beside an amber/green card.)
        crit = _vuln_finding(cvss=9.5)                      # matches SQ31104 (catalogue fail)
        pkg = {"purl": "pkg:pypi/x@1.0", "governance": [],
               "safe_assessment": {"vulnerabilities": {"status": "warning"}},   # profile gated to warning
               "policy_violations": {"SQ31104": {"status": "warning", "description": "critical",
                                                 "violations": 1, "override": None}},
               "findings": [crit]}
        rows = _mr._load_policy_violations({"analysis": {"packages": [pkg]}})["pkg:pypi/x@1.0"]
        card = _mr._effective_category_status(pkg, "vulnerabilities", "fixed")
        assert rows[0][4] == "warning" == card              # capped at scan status; row agrees with card

    def test_vuln_row_matches_green_card_when_profile_passes_criticals(self):
        # Starker D1: profile passes even critical CVEs -> card is green PASS, so the row must be PASS too
        # (not a screaming FAIL). Worst-row == card == pass.
        crit = _vuln_finding(cvss=9.5)
        pkg = {"purl": "pkg:pypi/y@1.0", "governance": [],
               "safe_assessment": {"vulnerabilities": {"status": "pass"}},
               "policy_violations": {"SQ31104": {"status": "pass", "description": "critical",
                                                 "violations": 1, "override": None}},
               "findings": [crit]}
        rows = _mr._load_policy_violations({"analysis": {"packages": [pkg]}})["pkg:pypi/y@1.0"]
        card = _mr._effective_category_status(pkg, "vulnerabilities", "fixed")
        assert rows[0][4] == "pass" == card

    def test_only_pass_auto_revealed_without_filter(self):
        # A package whose only policy rows are PASS still renders — and shows them (no dropdown needed).
        pv = {"SQ31105": {"status": "pass", "description": "high", "violations": 1, "override": None},
              "TH30112": {"status": "pass", "description": "no declared license", "violations": 1, "override": None}}
        rows = _mr._load_policy_violations(self._plan("pkg:pypi/y@1.0", pv))["pkg:pypi/y@1.0"]
        assert len(rows) == 2
        html = _mr._policy_callout(rows, "pkg:pypi/y@1.0", "m")
        assert "pol-filter" not in html                     # single status -> no control
        assert html.count('class="pol-row"') == 2           # both shown (JS no-filter path shows all)

    def test_pass_is_opt_in_when_other_status_present(self):
        # A warn finding + a genuine pass code: dropdown shown; Warn checked, Pass unchecked (opt-in).
        # The title carries a total count (x2), like the malware callout.
        warn_f = {"id": "SQ34302", "type": "secrets", "label": "plaintext credentials",
                  "assessment": {"status": "warning", "risk_tier": "warning"},
                  "triage": {"verdict": "NOT_CVE"}}
        pv = {"SQ34302": {"status": "pass", "description": "creds", "violations": 3, "override": None},
              "SQ31105": {"status": "pass", "description": "high sev", "violations": 2, "override": None}}
        rows = _mr._load_policy_violations(self._plan("pkg:pypi/z@1.0", pv, [warn_f]))["pkg:pypi/z@1.0"]
        html = _mr._policy_callout(rows, "pkg:pypi/z@1.0", "m")
        assert "pol-filter" in html
        assert 'data-st="warn" checked' in html
        assert 'data-st="pass"' in html and 'data-st="pass" checked' not in html   # opt-in
        assert "&times;2" in html                            # total count in the title (SQ34302 + SQ31105)

    def test_accepted_and_resolved_are_default_visible(self):
        # An audited handled row (accepted OR resolved-by-triage) buckets as "accepted" and is shown by
        # DEFAULT — an audited decision is signal, not clutter. Here the only row is a resolved-by-triage
        # (a former FAIL cleared as not-reachable): it renders in the default-visible "accepted" bucket,
        # NOT hidden with genuine passes.
        cve = _vuln_finding(cvss=9.5)
        cve["assessment"]["reachability"] = {"state": "not_affected", "justification": "component_not_present"}
        pv = {"SQ31104": {"status": "fail", "description": "critical vulns", "violations": 1, "override": None}}
        rows = _mr._load_policy_violations(self._plan("pkg:pypi/w@1.0", pv, [cve]))["pkg:pypi/w@1.0"]
        code, desc, cnt, ov, eff, acc, res = rows[0]
        assert code == "SQ31104" and res is not None         # resolved-by-triage
        html = _mr._policy_callout(rows, "pkg:pypi/w@1.0", "m")
        assert 'data-status="accepted"' in html and 'data-status="pass"' not in html
        # accepted is default-on: if a dropdown renders, its Accepted box is checked (here single-status
        # -> no dropdown, row shown anyway)
        assert ('data-st="accepted" checked' in html) or ("pol-filter" not in html)


# ---------------------------------------------------------------------------
# Acceptance consistency — stats, chips, assessment label
# ---------------------------------------------------------------------------

def _pkg_with_cve(cvss=9.5, rem_status="accepted_risk", effective_status="REJECT",
                  recommendation="REJECT"):
    f = _vuln_finding(cvss=cvss)
    f["remediation"] = {"status": rem_status} if rem_status else None
    return {
        "purl":             "pkg:pypi/vuln-pkg@1.0.0",
        "recommendation":   recommendation,
        "effective_status": effective_status,
        "governance":       [],
        "findings":         [f],
    }


class TestCollectStatsAcceptance:
    def test_accepted_cve_goes_to_accepted_bucket(self):
        pkg = _pkg_with_cve(cvss=9.5, rem_status="accepted_risk")
        stats = _mr._collect_stats([pkg])
        assert stats["accepted"] == 1
        assert stats["pending"] == 0

    def test_accepted_non_cve_not_in_accepted_bucket(self):
        # Secrets/hardening findings are not tracked in vulnerability remediation stats
        f = {"id": "SQ34304", "type": "secrets", "priority": 1, "label": "token",
             "assessment": {"status": "fail", "cvss": None, "exploit": [], "reachability": None,
                            "recommendation": None, "notes": ""},
             "triage": {"verdict": "NOT_CVE"}, "remediation": {"status": "accepted_risk"}}
        pkg = {"purl": "pkg:pypi/x@1.0", "recommendation": "REJECT", "effective_status": "APPROVE",
               "governance": [], "findings": [f]}
        stats = _mr._collect_stats([pkg])
        assert stats["accepted"] == 0

    def test_accepted_cve_not_counted_in_critical(self):
        pkg = _pkg_with_cve(cvss=9.5, rem_status="accepted_risk")
        stats = _mr._collect_stats([pkg])
        assert stats["critical"] == 0

    def test_accepted_cve_not_counted_in_exploitable(self):
        f = _vuln_finding(cvss=9.5, exploit=["EXISTS"])
        f["assessment"]["reachability"] = {"state": "exploitable"}
        f["remediation"] = {"status": "accepted_risk"}
        pkg = {**_pkg_with_cve(), "findings": [f]}
        stats = _mr._collect_stats([pkg])
        assert stats["exploitable"] == 0
        assert stats["accepted"] == 1

    def test_active_cve_still_counts(self):
        pkg = _pkg_with_cve(cvss=9.5, rem_status=None)
        stats = _mr._collect_stats([pkg])
        assert stats["critical"] == 1
        assert stats["accepted"] == 0
        assert stats["pending"] == 1

    def test_component_fixed_goes_to_remediated_bucket(self):
        # F3: component_fixed (not_affected / vulnerable_code_not_present) is closed exactly like a
        # resolved finding -- the CVE row renders FIXED -- so it counts in `remediated`, never in the
        # active confirmed / pending / not_reachable buckets (which would contradict the FIXED row).
        f = _vuln_finding(cvss=9.5)
        f["assessment"]["reachability"] = {"state": "not_affected", "justification": "vulnerable_code_not_present"}
        stats = _mr._collect_stats([{**_pkg_with_cve(), "findings": [f]}])
        assert stats["remediated"] == 1
        assert stats["pending"] == 0
        assert stats["confirmed"] == 0
        assert stats["not_reachable"] == 0
        assert stats["critical"] == 0            # closed -> not an active severity tile

    def test_soft_not_reachable_stays_in_not_reachable(self):
        # contrast: a non-component-fixed not_affected (soft residual, renders NOT REACHABLE) still
        # counts in not_reachable and is NOT rerouted to remediated.
        f = _vuln_finding(cvss=9.5)
        f["assessment"]["reachability"] = {"state": "not_affected", "justification": "no_tainted_dataflow_to_sink"}
        stats = _mr._collect_stats([{**_pkg_with_cve(), "findings": [f]}])
        assert stats["not_reachable"] == 1
        assert stats["remediated"] == 0
        assert stats["confirmed"] == 1           # still a CONFIRMED residual (raw breakdown)
        assert stats["confirmed_active"] == 0    # ...but NOT a live risk -> excluded from the hero

    def test_reject_pkgs_uses_effective_status(self):
        # recommendation=REJECT but effective_status=APPROVE → accepted package
        pkg = _pkg_with_cve(rem_status="accepted_risk",
                            effective_status="APPROVE", recommendation="REJECT")
        stats = _mr._collect_stats([pkg])
        assert stats["reject_pkgs"] == 0

    def test_reject_pkgs_counts_active_reject(self):
        pkg = _pkg_with_cve(rem_status=None,
                            effective_status="REJECT", recommendation="REJECT")
        stats = _mr._collect_stats([pkg])
        assert stats["reject_pkgs"] == 1


class TestOverallRiskWithAcceptance:
    def test_clear_when_all_accepted(self):
        pkg = _pkg_with_cve(cvss=9.5, rem_status="accepted_risk",
                            effective_status="APPROVE", recommendation="REJECT")
        stats = _mr._collect_stats([pkg])
        _, level, _ = _mr._overall_risk(stats)
        assert level == "CLEAR"

    def test_medium_when_critical_still_active(self):
        pkg = _pkg_with_cve(cvss=9.5, rem_status=None,
                            effective_status="REJECT", recommendation="REJECT")
        stats = _mr._collect_stats([pkg])
        _, level, _ = _mr._overall_risk(stats)
        assert level == "MEDIUM"

    def test_clear_when_only_not_reachable(self):
        # App-centric: a project whose only confirmed finding is NOT REACHABLE (no attack surface)
        # reads CLEAR, not LOW — the not-reachable confirmed is excluded from confirmed_active, so it
        # no longer drives the hero. Matches the package's APPROVE badge.
        f = _vuln_finding(cvss=9.5)
        f["assessment"]["reachability"] = {"state": "not_affected", "justification": "no_tainted_dataflow_to_sink"}
        pkg = {**_pkg_with_cve(effective_status="APPROVE"), "findings": [f]}
        stats = _mr._collect_stats([pkg])
        assert stats["confirmed"] == 1 and stats["confirmed_active"] == 0
        _, level, _ = _mr._overall_risk(stats)
        assert level == "CLEAR"

    def test_low_when_active_confirmed_below_high(self):
        # A live confirmed finding below high severity, not exploitable/not-reachable (default
        # reachability None -> active), still reads LOW — the not-reachable exclusion is narrow.
        f = _vuln_finding(cvss=5.0)   # medium; reachability None -> active, not exploitable
        pkg = {**_pkg_with_cve(effective_status="WARN"), "findings": [f]}
        stats = _mr._collect_stats([pkg])
        assert stats["confirmed_active"] == 1 and stats["exploitable"] == 0
        _, level, _ = _mr._overall_risk(stats)
        assert level == "LOW"


class TestUnprovenReachabilityResidual:
    """opengrep's no-tainted-dataflow result is intraprocedurally blind -> UNPROVEN. It stays a soft
    WARN residual: amber (never red) vulnerabilities SAFE card, WARN badge (plan-side effective_status),
    NOT REACHABLE row, an honest 'unproven — review' ⓘ, and it does NOT escalate the severity tiles or
    the hero. A structural not_affected reason (not imported) closes to APPROVE by contrast."""

    def _pkg(self, just, eff, cvss=9.8):
        return {"purl": "pkg:pypi/x@1.0", "recommendation": "REJECT", "effective_status": eff,
                "governance": [],
                "safe_assessment": {"vulnerabilities": {"status": "fail"}, "licenses": {"status": "pass"},
                    "secrets": {"status": "pass"}, "hardening": {"status": "pass"},
                    "tampering": {"status": "pass"}, "malware": {"status": "pass"}},
                "policy_violations": {},
                "findings": [{"id": "CVE-9", "type": "vulnerability",
                    "triage": {"verdict": "CONFIRMED", "severity_adjustment": "DOWNGRADED"},
                    "assessment": {"cvss": {"score": cvss}, "exploit": ["UNPROVEN"],
                        "reachability": {"state": "not_affected", "justification": just}},
                    "remediation": None}]}

    def test_unproven_card_amber_badge_warn_never_reject(self):
        p = self._pkg("no_tainted_dataflow_to_sink", "WARN")   # critical CVSS
        assert _mr._is_unproven_reachability(p["findings"][0]) is True
        assert _mr._effective_category_status(p, "vulnerabilities", "fixed") == "warning"  # amber, not fail
        assert _mr._safe_residual_status(p) == "warning"
        assert _mr._pkg_badge(p) == "WARN"                     # never REJECT, even at CVSS 9.8
        assert _mr._effective_risk(p["findings"][0]) == "NOT REACHABLE"

    def test_unproven_does_not_escalate_hero(self):
        p = self._pkg("no_tainted_dataflow_to_sink", "WARN")
        stats = _mr._collect_stats([p])
        assert stats["critical"] == 0 and stats["confirmed_active"] == 0 and stats["not_reachable"] == 1
        assert _mr._overall_risk(stats)[1] == "CLEAR"          # a soft residual doesn't lift the hero

    def test_unproven_info_icon_is_honest_not_cleared(self):
        p = self._pkg("no_tainted_dataflow_to_sink", "WARN")
        ov = _mr._safe_category_override(p, "vulnerabilities")
        assert ov["mode"] == "diverged"                        # NOT "not_reachable"/"fixed" (cleared)
        assert "UNPROVEN" in ov["summary"] and "intraprocedural" in ov["summary"]

    def test_structural_not_reachable_closes_to_approve(self):
        p = self._pkg("component_not_present", "APPROVE")
        assert _mr._is_unproven_reachability(p["findings"][0]) is False
        assert _mr._effective_category_status(p, "vulnerabilities", "fixed") == "pass"
        assert _mr._pkg_badge(p) == "APPROVE"


class TestVulnChipsAcceptance:
    def test_accepted_cve_not_in_chips(self):
        f = _vuln_finding(cvss=9.5)
        f["remediation"] = {"status": "accepted_risk"}
        result = _mr._vuln_chips([f])
        assert result == ""

    def test_active_cve_still_in_chips(self):
        f = _vuln_finding(cvss=9.5)
        result = _mr._vuln_chips([f])
        assert "vsev" in result

    def test_mixed_only_active_counted(self):
        f_acc = _vuln_finding(cvss=9.5)
        f_acc["remediation"] = {"status": "accepted_risk"}
        f_act = {**_vuln_finding(cvss=7.5), "id": "CVE-2024-0002"}
        result = _mr._vuln_chips([f_acc, f_act])
        assert "vsev" in result
        assert result.count("vsev-count") == 1  # only the active high, not critical

    def test_transitive_host_excluded_when_source_accepted(self):
        # Host finding has no acceptance, but source finding is accepted_risk
        host = _vuln_finding(cvss=9.5)
        host["transitive_sources"] = ["pkg:pypi/source@1.0"]
        src = _vuln_finding(cvss=9.5)
        src["remediation"] = {"status": "accepted_risk"}
        result = _mr._vuln_chips([host], cve_source_finding={"CVE-2024-0001": src})
        assert result == ""

    def test_transitive_host_shown_when_source_active(self):
        host = _vuln_finding(cvss=9.5)
        host["transitive_sources"] = ["pkg:pypi/source@1.0"]
        src = _vuln_finding(cvss=9.5)  # no acceptance
        result = _mr._vuln_chips([host], cve_source_finding={"CVE-2024-0001": src})
        assert "vsev" in result


class TestPkgAssessmentLabelAcceptance:
    def test_all_cves_accepted_returns_dash(self):
        f = _vuln_finding(cvss=9.5)
        f["remediation"] = {"status": "accepted_risk"}
        pkg = {"governance": [], "findings": [f]}
        # _pkg_assessment_label returns (icon, text); text is the glyph-free label
        assert _mr._pkg_assessment_label(pkg)[1] == "—"

    def test_active_cve_still_shows_label(self):
        f = _vuln_finding(cvss=9.5)
        pkg = {"governance": [], "findings": [f]}
        assert _mr._pkg_assessment_label(pkg)[1] == "Vulnerabilities"

    def test_mixed_shows_worst_active(self):
        f_acc = _vuln_finding(cvss=9.5)
        f_acc["remediation"] = {"status": "accepted_risk"}
        f_act = {**_vuln_finding(cvss=7.5), "id": "CVE-2024-0002"}
        pkg = {"governance": [], "findings": [f_acc, f_act]}
        icon, text = _mr._pkg_assessment_label(pkg)
        assert text == "Vulnerabilities"
        # driven by f_act (high, 7.5) not f_acc (critical, 9.5) -> high-severity disc
        assert _mr.cvss_severity(7.5) == "high"
        assert "rl-ico-high" in icon

    def test_transitive_host_excluded_when_source_accepted(self):
        host = _vuln_finding(cvss=9.5)
        host["transitive_sources"] = ["pkg:pypi/source@1.0"]
        src = _vuln_finding(cvss=9.5)
        src["remediation"] = {"status": "accepted_risk"}
        pkg = {"governance": [], "findings": [host]}
        label = _mr._pkg_assessment_label(pkg, cve_source_finding={"CVE-2024-0001": src})
        assert label[1] == "—"

    def test_transitive_host_shown_when_source_active(self):
        host = _vuln_finding(cvss=9.5)
        host["transitive_sources"] = ["pkg:pypi/source@1.0"]
        src = _vuln_finding(cvss=9.5)
        pkg = {"governance": [], "findings": [host]}
        label = _mr._pkg_assessment_label(pkg, cve_source_finding={"CVE-2024-0001": src})
        assert label[1] == "Vulnerabilities"


class TestHeadlinePrecedenceDefectA:
    """Defect-A fix (2026-07-22): policy and vulnerabilities rank on ONE effective-severity
    scale -- the policy side by _finding_eff_rank over the active non-vulnerability findings,
    the vulnerabilities side by the category's own post-triage gate (_effective_category_status,
    "fixed" lens: the SQ31xxx sub-checks the CVEs themselves fail). The headline goes to
    whichever side STRICTLY outranks the other; TIES GO TO POLICY (vulnerabilities headline
    only when the only policy at the top rank is the vulnerability gate itself, at the warning
    tier the same way). The old unconditional policy-first early return let a warn-tier -- or
    even a catalogue-floored PASSING -- note steal the headline from a failing CVE (live repro:
    pyyaml 5.3.1, CVSS 9.3 headlined 'Policy violation' off a passing hardening note)."""

    def _note(self, code="SQ14127", ftype="hardening", status=None, risk_tier=None):
        assessment = {}
        if status is not None:
            assessment["status"] = status
        if risk_tier is not None:
            assessment["risk_tier"] = risk_tier
        return {"type": ftype, "id": code, "label": code, "assessment": assessment}

    def _pkg(self, findings, safe=None, pv=None):
        return {"governance": [], "findings": findings,
                "safe_assessment": safe or {}, "policy_violations": pv or {}}

    def test_failing_cve_beats_a_warn_tier_note(self):
        pkg = self._pkg(
            [_vuln_finding(cvss=9.3), self._note(status="warning")],
            safe={"vulnerabilities": {"status": "fail"}, "hardening": {"status": "warning"}},
            pv={"SQ14127": {"status": "warning"}})
        assert _mr._pkg_assessment_label(pkg)[1] == "Vulnerabilities"

    def test_the_pyyaml_shape_a_passing_note_floored_by_catalogue_tier_no_longer_wins(self):
        # The exact recorded repro mechanics: the note's GATE passes, but its catalogue
        # risk_tier floors it to rank 1 -- under the old early return that was enough to
        # headline "Policy violation" over a failing CVSS 9.3 CVE.
        pkg = self._pkg(
            [_vuln_finding(cvss=9.3), self._note(status="pass", risk_tier="warning")],
            safe={"vulnerabilities": {"status": "fail"}, "hardening": {"status": "pass"}},
            pv={"SQ14127": {"status": "pass"}})
        icon, text = _mr._pkg_assessment_label(pkg)
        assert text == "Vulnerabilities"
        assert icon == _mr._sev_dot(_mr.cvss_severity(9.3))

    def test_fail_tie_goes_to_policy(self):
        # A secrets check that GENUINELY fails alongside failing CVEs keeps the headline.
        pkg = self._pkg(
            [_vuln_finding(cvss=9.8),
             self._note(code="SQ34302", ftype="secrets", status="fail")],
            safe={"vulnerabilities": {"status": "fail"}, "secrets": {"status": "fail"}},
            pv={"SQ34302": {"status": "fail", "violations": 1}})
        icon, text = _mr._pkg_assessment_label(pkg)
        assert text == "Policy violation"
        assert icon == _mr._ICONS["blocked"]

    def test_warn_tie_goes_to_policy_too(self):
        # One ladder, no per-tier special case: a warn-tier note beats a CVE the
        # vulnerabilities gate only warns about.
        pkg = self._pkg(
            [_vuln_finding(cvss=5.0),
             self._note(code="SQ34204", ftype="secrets", status="warning")],
            safe={"vulnerabilities": {"status": "warning"}, "secrets": {"status": "warning"}},
            pv={"SQ34204": {"status": "warning"}})
        icon, text = _mr._pkg_assessment_label(pkg)
        assert text == "Policy violation"
        assert icon == _mr._ICONS["warn"]

    def test_failing_note_beats_a_warn_gate_cve(self):
        pkg = self._pkg(
            [_vuln_finding(cvss=5.0),
             self._note(code="SQ34302", ftype="secrets", status="fail")],
            safe={"vulnerabilities": {"status": "warning"}, "secrets": {"status": "fail"}},
            pv={"SQ34302": {"status": "fail"}})
        assert _mr._pkg_assessment_label(pkg)[1] == "Policy violation"

    def test_triaged_out_cves_leave_policy_headlining(self):
        # No displayable active CVE = the vulnerabilities side cannot headline, whatever the
        # raw gate said (the sqlalchemy shape).
        cleared = _vuln_finding(cvss=9.8, exploit=["UNPROVEN", "TRIAGED"])
        pkg = self._pkg(
            [cleared, self._note(code="SQ34304", ftype="secrets", status="fail")],
            safe={"vulnerabilities": {"status": "fail"}, "secrets": {"status": "fail"}},
            pv={"SQ34304": {"status": "fail"}})
        assert _mr._pkg_assessment_label(pkg)[1] == "Policy violation"

    def test_governance_and_malware_stay_on_top(self):
        pkg = self._pkg([_vuln_finding(cvss=9.8)],
                        safe={"vulnerabilities": {"status": "fail"}})
        pkg["governance"] = [{"status": "blocked", "reason": "too new"}]
        assert _mr._pkg_assessment_label(pkg)[1] == "Governance block"
        mal = self._pkg([_vuln_finding(cvss=9.8),
                         {"type": "threats", "id": "SQ30105", "label": "m", "assessment": {}}],
                        safe={"vulnerabilities": {"status": "fail"}})
        assert _mr._pkg_assessment_label(mal)[1] == "Malware"


class TestUnifiedActiveCvePredicate:
    """The severity tiles, chips, headline label, SAFE card and reject tile must all agree on
    which CVE/policy findings are still an open risk (shared _cve_active / _pkg_badge). These lock
    the divergences the report review found: FALSE_POSITIVE / not-reachable / resolved findings
    inflating one surface but not another, a raw-gate policy label, and a residual-SAFE REJECT the
    dashboard tile never counted."""

    def _pkg(self, findings, **kw):
        base = {"purl": "pkg:pypi/x@1.0", "effective_status": "APPROVE",
                "recommendation": "APPROVE", "governance": [], "findings": findings}
        base.update(kw)
        return base

    def _not_reachable(self, cvss=9.5):
        f = _vuln_finding(cvss=cvss)
        f["assessment"]["reachability"] = {"state": "not_affected"}
        return f

    # #1 — severity tiles / overall risk exclude dismissed and not-reachable CVEs
    def test_false_positive_not_counted_in_severity(self):
        f = _vuln_finding(cvss=9.5, verdict="FALSE_POSITIVE")
        stats = _mr._collect_stats([self._pkg([f])])
        assert stats["critical"] == 0 and stats["false_positive"] == 1

    def test_not_reachable_not_counted_in_severity(self):
        stats = _mr._collect_stats([self._pkg([self._not_reachable(9.5)])])
        assert stats["critical"] == 0 and stats["not_reachable"] == 1

    def test_overall_risk_not_medium_for_false_positive_critical(self):
        f = _vuln_finding(cvss=9.5, verdict="FALSE_POSITIVE")
        stats = _mr._collect_stats([self._pkg([f])])
        assert _mr._overall_risk(stats)[1] != "MEDIUM"

    # #2 — chips exclude not-reachable (was: only FP/TRIAGED/accepted/resolved)
    def test_not_reachable_excluded_from_chips(self):
        assert _mr._vuln_chips([self._not_reachable(9.5)]) == ""

    # #3 — headline label excludes resolved and not-reachable CVEs
    def test_resolved_cve_excluded_from_label(self):
        f = _vuln_finding(cvss=9.5)
        f["remediation"] = {"status": "resolved"}
        assert _mr._pkg_assessment_label({"governance": [], "findings": [f]})[1] == "—"

    def test_not_reachable_excluded_from_label(self):
        pkg = {"governance": [], "findings": [self._not_reachable(9.5)]}
        assert _mr._pkg_assessment_label(pkg)[1] == "—"

    # #4 — policy label reads the post-override gate, not the raw pre-override gate
    def test_policy_label_uses_post_override_gate(self):
        f = {"id": "SQ34304", "type": "secrets", "label": "token",
             "assessment": {"status": "pass", "risk_tier": "pass"},
             "triage": {"verdict": "NOT_CVE"}, "remediation": None}
        pkg = {"governance": [], "findings": [f],
               "policy_violations": {"SQ34304": {"status": "pass", "override": {"to_status": "fail"}}}}
        assert _mr._pkg_assessment_label(pkg)[1] == "Policy violation"

    def test_resolved_policy_excluded_from_label(self):
        f = {"id": "SQ34304", "type": "secrets", "assessment": {"status": "fail"},
             "triage": {"verdict": "NOT_CVE"}, "remediation": {"status": "resolved"}}
        assert _mr._pkg_assessment_label({"governance": [], "findings": [f]})[1] != "Policy violation"

    # #5 — reject_pkgs counts a package whose badge is REJECT via residual SAFE risk
    def test_reject_pkgs_counts_residual_safe_fail(self):
        f = {"id": "SQ34304", "type": "secrets",
             "assessment": {"status": "fail", "risk_tier": "fail"},
             "triage": {"verdict": "NOT_CVE"}, "remediation": None}
        pkg = self._pkg([f], safe_assessment={"secrets": {"status": "fail"}},
                        policy_violations={"SQ34304": {"status": "fail"}})
        assert _mr._pkg_status(pkg) == "REJECT"          # badge reads REJECT from residual SAFE
        assert _mr._collect_stats([pkg])["reject_pkgs"] == 1

    # unification — the SAFE vulnerabilities card also honors rl-protect's TRIAGED clearance
    def test_vuln_active_for_drops_triaged(self):
        triaged = _vuln_finding(cvss=9.5, exploit=["TRIAGED"])
        active  = _vuln_finding(cvss=9.5)
        assert _mr._vuln_active_for([triaged], lambda f: True, "triaged") is False
        assert _mr._vuln_active_for([active], lambda f: True, "triaged") is True


class TestReachabilityEmptyState:
    """The reachability modal's no-call-sites block must match the verdict: only a not-reachable
    finding may say 'the absence is the evidence'. An EXPLOITABLE finding reachable at the
    import/usage level (no single call site pinned) must not render that contradictory text."""

    def _f(self, state):
        return {"id": "CVE-2024-39689", "type": "vulnerability",
                "assessment": {"reachability": {"state": state, "call_sites": [],
                                                "justification": "imported and used", "detail": ""}}}

    def test_exploitable_no_sites_omits_absence_text(self):
        html = _mr._reach_evidence_html(self._f("exploitable"), "pkg:pypi/requests@2.34.2", None, False)
        assert "EXPLOITABLE" in html
        assert "absence is the evidence" not in html
        assert "no reference reaching this package" not in html
        assert "No specific call site" in html

    def test_not_affected_no_sites_keeps_absence_text(self):
        html = _mr._reach_evidence_html(self._f("not_affected"), "pkg:pypi/sqlcipher3-binary@0.6.0", None, False)
        assert "absence is the evidence" in html

    def test_exploitable_with_sites_shows_sites(self):
        f = self._f("exploitable")
        f["assessment"]["reachability"]["call_sites"] = ["scrapers/base.py:42"]
        html = _mr._reach_evidence_html(f, "pkg:pypi/requests@2.34.2", None, False)
        assert "absence is the evidence" not in html
        assert "No specific call site" not in html

    def test_component_fixed_shows_patched_evidence_not_absence(self):
        # component_fixed (vulnerable_code_not_present) is independent of host import: httpx is NOT
        # imported here, yet the CVE is cleared because certifi resolves only at a patched version.
        # The modal must NOT render the contradictory "no reference reaching this package / absence is
        # the evidence" story, and the path must NOT claim the source "imported" the package.
        f = {"id": "CVE-2024-39689", "type": "vulnerability",
             "assessment": {"reachability": {
                 "state": "not_affected", "justification": "vulnerable_code_not_present",
                 "call_sites": [],
                 "detail": "certifi resolves in the build only at 2026.6.17 (>= fix 2024.7.4)"}}}
        html = _mr._reach_evidence_html(f, "pkg:pypi/httpx@0.28.1", None, False)
        # the wrong "your source has no reference" story is gone
        assert "no reference reaching this package" not in html
        assert "absence is the evidence" not in html
        # the right, import-independent story is shown
        assert "Vulnerable version not in the build" in html
        assert "not present in the build" in html
        # the path breaks at the CVE (patched), never asserting an "imported" link
        assert ">patched<" in html
        assert ">imported<" not in html


class TestTaintPath:
    """opengrep taint-confirmed findings render a confidence badge + the dataflow origin embedded as
    a collapsible row under the matched (sink) line, and drop the coarse "Your source -> pkg -> CVE"
    strip. Heuristic findings (the default) render neither -- and keep the coarse strip."""

    _STEPS = [
        {"role": "source", "file": "scrapers/base.py", "line": 9, "label": "request.args"},
        {"role": "step", "file": "scrapers/base.py", "line": 20, "label": "url = build(x)"},
        {"role": "sink", "file": "scrapers/base.py", "line": 34, "label": "requests.get(url)"},
    ]

    def _f(self, confidence, taint_path):
        return {"id": "CVE-2024-39689", "type": "vulnerability",
                "assessment": {"reachability": {
                    "state": "exploitable", "justification": None, "detail": "",
                    "call_sites": ["scrapers/base.py:34"],
                    "confidence": confidence, "taint_path": taint_path}}}

    def test_taint_flow_html_full_path_with_arrows(self):
        # no project_root -> falls back to the bare code fragments (labels), but still renders the
        # full source->sink path with flow arrows between the steps
        html = _mr._taint_flow_html(self._STEPS)
        assert "reach-flow" in html and "reach-flow-toggle" in html
        assert "request.args" in html and "url = build(x)" in html   # source + intermediate
        assert "requests.get(url)" in html                            # sink included in the trace
        assert html.count("reach-flow-arrow") == 2                    # arrows between 3 steps
        assert "3 steps" in html

    def test_taint_flow_html_highlights_token_in_real_line(self, tmp_path):
        # with a readable source file, each step shows the real line with the tainted token marked
        (tmp_path / "svc.py").write_text("raw = open(p).read()\nurl = raw.strip()\nfetch(url)\n")
        steps = [
            {"role": "source", "file": "svc.py", "line": 1, "label": "open(p).read()"},
            {"role": "sink", "file": "svc.py", "line": 3, "label": "fetch(url)"},
        ]
        html = _mr._taint_flow_html(steps, project_root=str(tmp_path))
        assert '<mark class="reach-flow-hl">open(p).read()</mark>' in html   # token highlighted
        assert "raw = " in html                                             # rest of the real line shown

    def test_taint_flow_html_empty_below_two_steps(self):
        assert _mr._taint_flow_html([self._STEPS[2]]) == ""
        assert _mr._taint_flow_html([]) == ""

    def test_highlight_token_escapes_and_falls_back(self):
        assert _mr._highlight_token("a = f(x)", "f(x)") == 'a = <mark class="reach-flow-hl">f(x)</mark>'
        assert _mr._highlight_token("a < b", "nope") == "a &lt; b"          # escaped, no highlight

    def test_taint_confirmed_shows_badge_graph_and_embedded_flow(self):
        html = _mr._reach_evidence_html(self._f("taint_confirmed", self._STEPS),
                                        "pkg:pypi/requests@2.34.2", None, False)
        assert "reach-conf-badge" in html and "TAINT-CONFIRMED" in html
        assert "reach-flow" in html and "request.args" in html   # embedded dataflow
        assert "Your source" in html            # reachability graph kept (high-level picture)

    def test_heuristic_keeps_coarse_strip_no_flow(self):
        html = _mr._reach_evidence_html(self._f("heuristic", []),
                                        "pkg:pypi/requests@2.34.2", None, False)
        assert "reach-conf-badge" not in html
        assert "reach-flow" not in html
        assert "Your source" in html           # heuristic findings still get the coarse strip

    def test_missing_confidence_key_treated_as_heuristic(self):
        # a legacy finding with no confidence/taint_path keys must render exactly as before
        f = {"id": "CVE-1", "type": "vulnerability",
             "assessment": {"reachability": {"state": "exploitable", "call_sites": ["a.py:1"]}}}
        html = _mr._reach_evidence_html(f, "pkg:pypi/x@1", None, False)
        assert "reach-conf-badge" not in html and "reach-flow" not in html
        assert "Your source" in html


class TestTriagedFindings:
    def _triaged(self, cvss=7.5):
        f = _vuln_finding(cvss=cvss, exploit=["UNPROVEN", "TRIAGED"])
        return f

    def test_excluded_from_stats(self):
        f = self._triaged(cvss=9.5)
        pkg = {"purl": "pkg:pypi/x@1.0", "effective_status": "APPROVE",
               "governance": [], "findings": [f]}
        stats = _mr._collect_stats([pkg])
        assert stats["critical"] == 0
        assert stats["pending"]  == 0
        assert stats["total"]    == 1  # still counted in Findings tile

    def test_not_counted_as_accepted_in_stats(self):
        f = self._triaged(cvss=9.5)
        f["remediation"] = {"status": "accepted_risk"}
        pkg = {"purl": "pkg:pypi/x@1.0", "effective_status": "APPROVE",
               "governance": [], "findings": [f]}
        stats = _mr._collect_stats([pkg])
        assert stats["accepted"] == 0

    def test_excluded_from_vuln_chips(self):
        f = self._triaged(cvss=9.5)
        html = _mr._vuln_chips([f])
        assert html == ""

    def test_excluded_from_pkg_assessment_label(self):
        f = self._triaged(cvss=9.5)
        pkg = {"governance": [], "findings": [f]}
        assert _mr._pkg_assessment_label(pkg)[1] == "—"

    def test_excluded_from_all_findings_resolved(self):
        f = self._triaged()
        # TRIAGED finding should not count as an active finding
        assert _mr._all_findings_resolved([f]) is False
        # Because active set is empty, _all_findings_resolved returns False (bool([]) is False)

    def test_dedup_deprioritised(self):
        f_triaged  = self._triaged(cvss=9.5)
        f_active   = _vuln_finding(cvss=5.0)
        # TRIAGED should have a higher activity score (lower priority)
        assert _mr._finding_activity_score(f_triaged) > _mr._finding_activity_score(f_active)

    def test_exit_code_not_triggered(self):
        f = self._triaged()
        pkg = {"purl": "pkg:pypi/x@1.0", "findings": [f]}
        plan = {"analysis": {"packages": [pkg], "manifests": []}}
        unresolved = any(
            f2.get("remediation") is None
            and (f2.get("triage") or {}).get("verdict") not in ("FALSE_POSITIVE", "NOT_CVE", None)
            and "TRIAGED" not in ((f2.get("assessment") or {}).get("exploit") or [])
            for p in plan["analysis"]["packages"]
            for f2 in p.get("findings", [])
        )
        assert not unresolved

    def test_appendix_collection(self, tmp_path):
        plan = json.loads(json.dumps(_PLAN))
        plan["analysis"]["packages"][0]["findings"][0]["assessment"]["exploit"] = ["TRIAGED"]
        plan["analysis"]["packages"][0]["findings"][0]["triage"]["verdict"] = None
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        r = _run(p, "--no-error-code")
        assert "Excluded Findings" in r.stdout
        assert "TRIAGED" in r.stdout
        assert "transitive dependency" in r.stdout


def _pkg_badge_tokens(html):
    """Status tokens from package status badges only (class 'badge badge-*'),
    excluding the per-CVE risk tags (class 'rtag-*') which also read FIXED."""
    return re.findall(
        r'class="badge badge-\w+">(?:(?!</span>).)*?\b(APPROVE|FIXED|REJECT|WARN)</span>',
        html, re.S)


class TestAllFindingsResolved:
    def _f(self, rem_status=None, verdict=None, exploit=None):
        f = _vuln_finding(cvss=7.5)
        f["remediation"] = {"status": rem_status} if rem_status else None
        if verdict:
            f["triage"]["verdict"] = verdict
        if exploit:
            f["assessment"]["exploit"] = exploit
        return f

    def test_all_resolved_returns_true(self):
        assert _mr._all_findings_resolved([self._f("resolved")]) is True

    def test_all_accepted_risk_returns_true(self):
        assert _mr._all_findings_resolved([self._f("accepted_risk")]) is True

    def test_mix_resolved_and_accepted_returns_true(self):
        assert _mr._all_findings_resolved([
            self._f("resolved"), self._f("accepted_risk"),
        ]) is True

    def test_pending_finding_returns_false(self):
        assert _mr._all_findings_resolved([self._f(None)]) is False

    def test_mix_accepted_and_pending_returns_false(self):
        assert _mr._all_findings_resolved([
            self._f("accepted_risk"), self._f(None),
        ]) is False

    def test_empty_active_set_returns_false(self):
        # TRIAGED findings are excluded from active set → no active findings → False
        assert _mr._all_findings_resolved([self._f(exploit=["TRIAGED"])]) is False

    def test_false_positive_excluded(self):
        # FALSE_POSITIVE findings are excluded from active set → no active findings → False
        assert _mr._all_findings_resolved([self._f(verdict="FALSE_POSITIVE")]) is False

    def _run_single_pkg(self, findings, tmp_path):
        pkg = {
            "purl": "pkg:pypi/lxml@6.1.1",
            "manifest_id": "m1",
            "recommendation": "REJECT",
            "effective_status": "WARN",
            "governance": [],
            "findings": findings,
        }
        plan = {
            "analysis": {
                "report": {"project": "/work/proj", "scan_time": "2026-06-02T10:00:00Z"},
                "packages": [pkg],
                "manifests": [{"id": "m1", "path": "requirements.txt", "ecosystem": "pypi"}],
            }
        }
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        return _run(p, "--no-error-code")

    def test_card_status_approve_when_all_accepted(self, tmp_path):
        # accepted_risk → APPROVE (risk was accepted, not fixed)
        r = self._run_single_pkg([self._f("accepted_risk")], tmp_path)
        assert 'class="pkg-card pkg-card-pass"' in r.stdout
        # badge text is now a glyph-free token rendered after an inline icon
        toks = _pkg_badge_tokens(r.stdout)
        assert "APPROVE" in toks and "FIXED" not in toks

    def test_card_status_fixed_when_all_resolved(self, tmp_path):
        # resolved → FIXED (vulnerability was actually patched)
        r = self._run_single_pkg([self._f("resolved")], tmp_path)
        assert 'class="pkg-card pkg-card-pass"' in r.stdout
        toks = _pkg_badge_tokens(r.stdout)
        assert "FIXED" in toks and "APPROVE" not in toks

    def test_card_status_approve_when_mix_resolved_and_accepted(self, tmp_path):
        # mixed resolved + accepted_risk → APPROVE (not everything was truly fixed)
        r = self._run_single_pkg([self._f("resolved"), self._f("accepted_risk")], tmp_path)
        assert 'class="pkg-card pkg-card-pass"' in r.stdout
        toks = _pkg_badge_tokens(r.stdout)
        assert "APPROVE" in toks and "FIXED" not in toks


# ---------------------------------------------------------------------------
# _effective_category_status — scan / triaged / fixed lenses
# ---------------------------------------------------------------------------

def _cve_finding(score, reach="exploitable", verdict="CONFIRMED", rem=None):
    return {
        "id": "CVE-2024-0001", "type": "vulnerability", "label": "",
        "assessment": {
            "cvss": {"score": score}, "exploit": ["EXISTS"],
            "reachability": {"state": reach},
        },
        "triage": {"verdict": verdict, "severity_adjustment": "UNCHANGED"},
        "remediation": ({"status": rem} if rem else None),
    }


class TestEffectiveCategoryStatus:
    def _pkg(self, sa, findings, policy_violations=None):
        return {"safe_assessment": sa, "findings": findings, "policy_violations": policy_violations or {}}

    def test_absent_category_returns_none(self):
        pkg = self._pkg({}, [])
        assert _mr._effective_category_status(pkg, "vulnerabilities", "scan") is None

    def test_scan_honors_scanner_override(self):
        pkg = self._pkg({"vulnerabilities": {"status": "fail", "override": {"to_status": "warning"}}}, [])
        assert _mr._effective_category_status(pkg, "vulnerabilities", "scan") == "warning"

    def test_vuln_triaged_clears_not_reachable(self):
        # critical CVE marked not_affected → scan fail, triaged pass
        pkg = self._pkg({"vulnerabilities": {"status": "fail"}}, [_cve_finding(9.5, reach="not_affected")])
        assert _mr._effective_category_status(pkg, "vulnerabilities", "scan") == "fail"
        assert _mr._effective_category_status(pkg, "vulnerabilities", "triaged") == "pass"

    def test_vuln_triaged_keeps_reachable(self):
        # critical CVE still reachable and unaccepted → triaged stays fail
        pkg = self._pkg({"vulnerabilities": {"status": "fail"}}, [_cve_finding(9.5, reach="exploitable")])
        assert _mr._effective_category_status(pkg, "vulnerabilities", "triaged") == "fail"

    def test_vuln_fixed_clears_accepted(self):
        # reachable critical, accepted_risk → triaged fail, fixed pass
        pkg = self._pkg({"vulnerabilities": {"status": "fail"}},
                        [_cve_finding(9.5, reach="exploitable", rem="accepted_risk")])
        assert _mr._effective_category_status(pkg, "vulnerabilities", "triaged") == "fail"
        assert _mr._effective_category_status(pkg, "vulnerabilities", "fixed") == "pass"

    def test_vuln_fixed_clears_resolved(self):
        pkg = self._pkg({"vulnerabilities": {"status": "fail"}},
                        [_cve_finding(9.5, reach="exploitable", rem="resolved")])
        assert _mr._effective_category_status(pkg, "vulnerabilities", "fixed") == "pass"

    def test_lens_never_worsens_scan(self):
        # scanner says pass; a stray reachable critical must not push it to fail
        pkg = self._pkg({"vulnerabilities": {"status": "pass"}}, [_cve_finding(9.5, reach="exploitable")])
        assert _mr._effective_category_status(pkg, "vulnerabilities", "triaged") == "pass"

    def test_high_severity_recomputes_to_warning(self):
        # high (7-9) CVE not reachable → triaged drops to pass; reachable stays warning
        reachable = self._pkg({"vulnerabilities": {"status": "warning"}}, [_cve_finding(8.0, reach="exploitable")])
        cleared   = self._pkg({"vulnerabilities": {"status": "warning"}}, [_cve_finding(8.0, reach="not_affected")])
        assert _mr._effective_category_status(reachable, "vulnerabilities", "triaged") == "warning"
        assert _mr._effective_category_status(cleared, "vulnerabilities", "triaged") == "pass"

    def test_nonvuln_triaged_equals_scan(self):
        # triage does not close policy findings — triaged == scan for non-vuln cats
        pkg = self._pkg({"secrets": {"status": "fail"}}, [])
        assert _mr._effective_category_status(pkg, "secrets", "scan") == "fail"
        assert _mr._effective_category_status(pkg, "secrets", "triaged") == "fail"

    def _policy_finding(self, code, cat, tier, rem=None):
        return {"id": code, "type": cat, "label": code,
                "assessment": {"status": "pass", "risk_tier": tier},
                "triage": {"verdict": "NOT_CVE"},
                "remediation": ({"status": rem, "acceptance": {"statement": "ok"}} if rem else None)}

    def test_nonvuln_gate_fail_via_override_escalates_card_to_fail(self):
        # profile override: SQ12405 gate PASS→FAIL stored in policy_violations.override;
        # finding.assessment.status stays 'pass' (raw pre-override gate).
        # scan and fixed lenses must both report fail (finding is unaccepted).
        f   = self._policy_finding("SQ12405", "licenses", tier="warning")
        pv  = {"SQ12405": {"status": "pass", "violations": 1,
                            "override": {"to_status": "fail"}}}
        pkg = self._pkg({"licenses": {"status": "warning"}}, [f], policy_violations=pv)
        assert _mr._effective_category_status(pkg, "licenses", "scan") == "fail"
        assert _mr._effective_category_status(pkg, "licenses", "fixed") == "fail"

    def test_nonvuln_suppressed_risk_gate_pass_tier_warning_unchanged(self):
        # gate is pass, tier is warning (hardening / suppressed risk) → card stays warning
        f   = self._policy_finding("SQ14106", "hardening", tier="warning")
        pkg = self._pkg({"hardening": {"status": "warning"}}, [f])
        assert _mr._effective_category_status(pkg, "hardening", "scan") == "warning"
        assert _mr._effective_category_status(pkg, "hardening", "fixed") == "warning"

    def test_nonvuln_gate_fail_accepted_drops_and_override_fires(self):
        # gate-fail finding accepted → fixed drops to pass, ⓘ override fires
        f   = self._policy_finding("SQ12405", "licenses", tier="warning", rem="accepted_risk")
        pv  = {"SQ12405": {"status": "pass", "violations": 1,
                            "override": {"to_status": "fail"}}}
        pkg = self._pkg({"licenses": {"status": "warning"}}, [f], policy_violations=pv)
        assert _mr._effective_category_status(pkg, "licenses", "fixed") == "pass"
        ov = _mr._safe_category_override(pkg, "licenses")
        assert ov is not None and ov["to_status"] == "pass" and ov["mode"] == "accepted"


# ---------------------------------------------------------------------------
# Lifecycle chart — acceptance handling
# ---------------------------------------------------------------------------

class TestLifecycleAcceptance:
    def _pkg(self, findings):
        return {"purl": "pkg:pypi/x@1.0.0", "manifest_id": "m", "findings": findings}

    def _plan(self):
        return {"analysis": {"report": {"triaged_at": "t", "remediated_at": "r"}}}

    def _cve(self, cid, score, rem=None):
        return {
            "id": cid, "type": "vulnerability", "label": "",
            "assessment": {"cvss": {"score": score}, "exploit": ["EXISTS"],
                           "reachability": {"state": "exploitable"}},
            "triage": {"verdict": "CONFIRMED", "severity_adjustment": "UNCHANGED"},
            "remediation": ({"status": rem} if rem else None),
        }

    def test_accepted_excluded_from_remaining_and_counted(self):
        pkgs = [self._pkg([
            self._cve("CVE-A", 9.5, rem="accepted_risk"),
            self._cve("CVE-B", 8.0, rem=None),
        ])]
        html = _mr._vuln_lifecycle_chart(pkgs, self._plan())
        # remaining excludes the accepted one (1, not 2); accepted shown separately
        assert "1 Remaining Vulnerability" in html
        assert "1 Accepted" in html

    def test_all_accepted_shows_zero_remaining(self):
        pkgs = [self._pkg([self._cve("CVE-A", 9.5, rem="accepted_risk")])]
        html = _mr._vuln_lifecycle_chart(pkgs, self._plan())
        assert "0 Remaining Vulnerabilities" in html
        assert "1 Accepted" in html

    def test_no_accepted_omits_accepted_suffix(self):
        pkgs = [self._pkg([self._cve("CVE-B", 8.0, rem=None)])]
        html = _mr._vuln_lifecycle_chart(pkgs, self._plan())
        assert "1 Remaining Vulnerability" in html
        # the "· N Accepted" subtitle suffix must be absent (the per-CVE tooltip's
        # static "Accepted risk" label is unrelated)
        assert "1 Accepted" not in html

    def test_default_view_is_fixed_when_remediated(self):
        # driven by a closed finding, not report.remediated_at
        pkgs = [self._pkg([self._cve("CVE-B", 8.0, rem="accepted_risk")])]
        html = _mr._vuln_lifecycle_chart(pkgs, {"analysis": {"report": {}}})
        assert "renderBoxes('fixed')" in html
        # stage selector is the same dropdown as the Package Age chart
        assert 'id="lc-stage-select"' in html
        assert re.search(r'<option value="fixed"[^>]*selected', html)

    def test_default_view_is_scan_when_neither(self):
        # an untriaged CVE -> scan default even though report.triaged_at is stamped
        untriaged = {"id": "CVE-B", "type": "vulnerability", "label": "",
                     "assessment": {"cvss": {"score": 8.0}, "exploit": ["EXISTS"],
                                    "reachability": {"state": "in_triage"}},
                     "triage": None, "remediation": None}
        html = _mr._vuln_lifecycle_chart([self._pkg([untriaged])],
                                         {"analysis": {"report": {"triaged_at": "t"}}})
        assert "renderBoxes('scan')" in html
        assert 'id="lc-stage-select"' in html
        assert re.search(r'<option value="scan"[^>]*selected', html)

    def test_untriaged_cve_shows_in_scan_stage(self):
        # A freshly-scanned (untriaged) CVE must appear in the chart's Scan-results stage — the
        # chart is no longer gated on triage (the bug: "Scan results" hidden until confirmed).
        cve = {"id": "CVE-X", "type": "vulnerability", "label": "",
               "assessment": {"cvss": {"score": 9.1}, "exploit": ["EXISTS"],
                              "reachability": {"state": "in_triage"}},
               "triage": None, "remediation": None}
        html = _mr._vuln_lifecycle_chart([self._pkg([cve])], {"analysis": {"report": {}}})
        assert html != ""                       # rendered, not hidden
        assert "1 Vulnerability" in html        # raw scan subtitle (not "Confirmed")
        assert "CVE-X" in html

    def test_triaged_option_disabled_when_cves_untriaged_despite_timestamp(self):
        # Regression: assessor stamps triaged_at when auto-marking policy findings NOT_CVE, but the
        # real CVEs are untriaged. The "After triage" dropdown option must be disabled (mirrors the
        # pipeline bar's "Triaged: Pending"), and "After fixing" too.
        untriaged = {"id": "CVE-U", "type": "vulnerability", "label": "",
                     "assessment": {"cvss": {"score": 9.1}, "exploit": ["EXISTS"],
                                    "reachability": {"state": "in_triage"}},
                     "triage": None, "remediation": None}
        html = _mr._vuln_lifecycle_chart([self._pkg([untriaged])],
                                         {"analysis": {"report": {"triaged_at": "t"}}})
        assert "disabled" in re.search(r'<option value="triaged"[^>]*', html).group(0)
        assert "disabled" in re.search(r'<option value="fixed"[^>]*', html).group(0)
        assert "disabled" not in re.search(r'<option value="scan"[^>]*', html).group(0)

    def test_false_positive_drops_at_triaged_not_scan(self):
        fp = {"id": "CVE-FP", "type": "vulnerability", "label": "",
              "assessment": {"cvss": {"score": 7.0}, "exploit": ["EXISTS"],
                             "reachability": {"state": "exploitable"}},
              "triage": {"verdict": "FALSE_POSITIVE", "severity_adjustment": "UNCHANGED"},
              "remediation": None}
        html = _mr._vuln_lifecycle_chart([self._pkg([fp])], {"analysis": {"report": {"triaged_at": "t"}}})
        assert "1 Vulnerability" in html                 # present in scan stage
        assert "0 Reachable Vulnerabilities" in html     # dropped at triaged stage


# ---------------------------------------------------------------------------
# Age chart — Security/Staleness segmented control + Stage dropdown
# ---------------------------------------------------------------------------

class TestAgeChartLenses:
    # Stage availability is driven by the findings the chart displays (real CVE verdicts /
    # remediations), NOT report.triaged_at — the assessor stamps that timestamp when it auto-marks
    # policy findings NOT_CVE, so it doesn't imply any CVE was triaged. The dropdown must mirror the
    # Assessed|Triaged|Remediated bar: a stage the bar shows Pending stays disabled here.
    def _pkg(self, findings=None):
        return {
            "purl": "pkg:pypi/x@1.0.0", "manifest_id": "m", "published": "2025-01-01T00:00:00+00:00",
            "safe_assessment": {"vulnerabilities": {"status": "fail"}},
            "findings": [_cve_finding(9.5, reach="not_affected")] if findings is None else findings,
        }

    def test_segmented_control_and_stage_options(self):
        plan = {"analysis": {"report": {}}}
        html = _mr._package_age_chart([self._pkg()], plan)
        assert 'data-ageprimary="security"' in html
        assert 'data-ageprimary="staleness"' in html
        # stage dropdown carries the three pipeline stages
        assert 'id="age-stage-select"' in html
        assert 'value="scan"' in html and 'value="triaged"' in html and 'value="fixed"' in html
        assert '"lenses"' in html
        assert 'id="age-lens-summary"' in html

    def test_fixed_stage_disabled_without_remediation(self):
        # a triaged-but-unremediated CVE -> triaged selectable, fixed still Pending
        plan = {"analysis": {"report": {}}}
        html = _mr._package_age_chart([self._pkg([_cve_finding(9.5, verdict="CONFIRMED")])], plan)
        assert "disabled" in re.search(r'<option value="fixed"[^>]*', html).group(0)
        assert "disabled" not in re.search(r'<option value="triaged"[^>]*', html).group(0)

    def test_triaged_stage_disabled_without_triage(self):
        # untriaged CVE (no verdict) -> triaged Pending even though a timestamp could be stamped
        plan = {"analysis": {"report": {"triaged_at": "t", "remediated_at": None}}}
        html = _mr._package_age_chart([self._pkg([_cve_finding(9.5, verdict=None)])], plan)
        assert "disabled" in re.search(r'<option value="triaged"[^>]*', html).group(0)
        assert "disabled" not in re.search(r'<option value="scan"[^>]*', html).group(0)

    def test_default_stage_is_fixed_when_remediated(self):
        plan = {"analysis": {"report": {}}}
        html = _mr._package_age_chart([self._pkg([_cve_finding(9.5, rem="fixed")])], plan)
        assert "selected" in re.search(r'<option value="fixed"[^>]*', html).group(0)

    def test_default_stage_is_triaged_when_only_triaged(self):
        plan = {"analysis": {"report": {}}}
        html = _mr._package_age_chart([self._pkg([_cve_finding(9.5, verdict="CONFIRMED")])], plan)
        assert "selected" in re.search(r'<option value="triaged"[^>]*', html).group(0)

    def test_default_stage_is_scan_when_neither(self):
        # untriaged CVE -> defaults to scan regardless of any stamped timestamp
        plan = {"analysis": {"report": {"triaged_at": "t", "remediated_at": None}}}
        html = _mr._package_age_chart([self._pkg([_cve_finding(9.5, verdict=None)])], plan)
        assert "selected" in re.search(r'<option value="scan"[^>]*', html).group(0)


# ---------------------------------------------------------------------------
# _resolved_pkg_badge — reconcile all-findings-closed with residual SAFE status
# ---------------------------------------------------------------------------

class TestResolvedPkgBadge:
    def _pkg(self, sa, rem="accepted_risk"):
        # one accepted/resolved critical CVE → _all_findings_resolved is satisfied
        return {"safe_assessment": sa, "findings": [_cve_finding(9.5, reach="exploitable", rem=rem)]}

    def test_residual_secrets_warning_downgrades_to_warn(self):
        # vulnerabilities accepted (→pass) but secrets still warning and not a finding
        pkg = self._pkg({"vulnerabilities": {"status": "fail"}, "secrets": {"status": "warning"}})
        assert _mr._resolved_pkg_badge(pkg) == "WARN"

    def test_no_residual_keeps_approve(self):
        pkg = self._pkg({"vulnerabilities": {"status": "fail"}})
        assert _mr._resolved_pkg_badge(pkg) == "APPROVE"

    def test_no_residual_all_resolved_is_fixed(self):
        pkg = self._pkg({"vulnerabilities": {"status": "fail"}}, rem="resolved")
        assert _mr._resolved_pkg_badge(pkg) == "FIXED"

    def test_residual_secrets_fail_downgrades_to_reject(self):
        pkg = self._pkg({"vulnerabilities": {"status": "fail"}, "secrets": {"status": "fail"}})
        assert _mr._resolved_pkg_badge(pkg) == "REJECT"

    def test_empty_safe_assessment_keeps_approve(self):
        pkg = {"safe_assessment": {}, "findings": [_cve_finding(9.5, rem="accepted_risk")]}
        assert _mr._resolved_pkg_badge(pkg) == "APPROVE"


def test_has_active_vuln_for_uses_canonical_predicate():
    # audit fix A: _has_active_vuln_for now routes through _cve_active, so a cleared CVE
    # (not_affected / component_fixed / TRIAGED) is no longer counted as active — it used to inline a
    # divergent predicate (dead NOT_APPLICABLE verdict, no not_affected/TRIAGED arm), so a policy code
    # whose CVEs were cleared as not-reachable still showed as failing.
    def always(_f):
        return True
    na = {"type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
          "assessment": {"reachability": {"state": "not_affected", "justification": "vulnerable_code_not_present"}}}
    triaged = {"type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
               "assessment": {"exploit": ["TRIAGED"], "reachability": {"state": "exploitable"}}}
    live = {"type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
            "assessment": {"reachability": {"state": "exploitable"}}}
    assert _mr._has_active_vuln_for([na], always) is False        # component_fixed → not active
    assert _mr._has_active_vuln_for([triaged], always) is False   # TRIAGED-cleared → not active
    assert _mr._has_active_vuln_for([live], always) is True       # a genuinely open CVE still counts


def test_dep_tree_uses_reconciled_badge_not_raw_effective_status(tmp_path):
    # audit #4: the dependency-tree node status must be the reconciled _pkg_badge (same as the card
    # and the reject tile), not raw effective_status. A governance-blocked package can carry
    # effective_status APPROVE while _pkg_badge is REJECT — the tree node must show REJECT.
    plan = json.loads(json.dumps(_PLAN))
    blocked = {
        "purl": "pkg:pypi/staledep@1.0.0",
        "manifest_id": plan["analysis"]["report"]["manifests"][0]["id"],
        "recommendation": "APPROVE", "effective_status": "APPROVE",
        "license": "MIT", "published": "2020-01-01T00:00:00+00:00", "report_url": "",
        "dependencies": [], "classifications": [], "overrides": [], "policy_violations": {},
        "governance": [{"status": "blocked", "reason": "version published 900 days ago"}],
        "findings": [],
    }
    plan["analysis"]["packages"].append(blocked)
    # the divergence the bug hid: _pkg_badge says REJECT, raw effective_status says APPROVE
    assert _mr._pkg_badge(blocked) == "REJECT" and blocked["effective_status"] == "APPROVE"

    p = tmp_path / "plan.json"
    p.write_text(json.dumps(plan), encoding="utf-8")
    out = _run(p, "--no-error-code").stdout
    dt = json.loads(re.search(r"window\.__dt=(\{.*?\});</script>", out, re.S).group(1))
    rec = {pk["purl"]: pk["rec"] for mid in dt.values() for pk in mid["packages"]}
    assert rec["pkg:pypi/staledep@1.0.0"] == "REJECT"   # reconciled badge, not the raw APPROVE


# ---------------------------------------------------------------------------
# _pkg_status — the scanner-recommendation badge path, incl. the accepted-governance fix.
# A package whose ONLY block is an accepted governance gate (and has no findings, so it never
# reaches the _resolved_pkg_badge shortcut) must read APPROVE, not the scanner's stale REJECT.
# Both badge paths reconcile via the shared _reconcile_with_residual helper.
# ---------------------------------------------------------------------------

class TestPkgStatusGovernance:
    def _pkg(self, gov, rec="REJECT", sa=None, findings=None):
        return {"purl": "pkg:pypi/x@1.0", "recommendation": rec, "effective_status": rec,
                "governance": gov, "safe_assessment": sa or {}, "findings": findings or []}

    def _accepted(self, reason="Version published 0 day(s) ago"):
        return [{"status": "blocked", "reason": reason,
                 "acceptance": {"statement": "trusted core lib", "audit": {"author": "a@b.com"}}}]

    def test_accepted_governance_no_findings_is_approve(self):
        # the fix: scanner said REJECT (freshness gate), but the gate is accepted and nothing else
        # is wrong -> APPROVE. This is the typing-extensions case (governance-only, no findings).
        pkg = self._pkg(self._accepted(), rec="REJECT")
        assert _mr._pkg_status(pkg) == "APPROVE"
        assert _mr._pkg_badge(pkg) == "APPROVE"          # dispatcher agrees

    def test_unaccepted_governance_is_reject(self):
        pkg = self._pkg([{"status": "blocked", "reason": "x"}], rec="REJECT")
        assert _mr._pkg_status(pkg) == "REJECT"

    def test_accepted_governance_but_residual_fail_stays_reject(self):
        # accepting the gate does NOT whitewash a real fail-tier SAFE card
        pkg = self._pkg(self._accepted(), rec="REJECT", sa={"secrets": {"status": "fail"}})
        assert _mr._pkg_status(pkg) == "REJECT"

    def test_accepted_governance_residual_warning_is_warn(self):
        pkg = self._pkg(self._accepted(), rec="REJECT", sa={"secrets": {"status": "warning"}})
        assert _mr._pkg_status(pkg) == "WARN"

    def test_no_governance_trusts_scanner_recommendation(self):
        # regression guard: with no accepted gov block, the scanner recommendation still stands
        assert _mr._pkg_status(self._pkg([], rec="REJECT")) == "REJECT"
        assert _mr._pkg_status(self._pkg([], rec="APPROVE")) == "APPROVE"


# ---------------------------------------------------------------------------
# Resolved (fixed) findings are "closed": not active, package not REJECT/WARN,
# ⓘ labelled "fixed" not "accepted"
# ---------------------------------------------------------------------------

class TestResolvedFindingClosed:
    def test_resolved_cve_counts_remediated_not_active(self):
        f = _vuln_finding(cvss=7.5, exploit=["EXISTS"])
        f["assessment"]["reachability"] = {"state": "exploitable"}
        f["remediation"] = {"status": "resolved"}
        pkg = {"purl": "pkg:pypi/x@2.0", "recommendation": "APPROVE",
               "effective_status": "APPROVE", "governance": [], "findings": [f]}
        stats = _mr._collect_stats([pkg])
        assert stats["remediated"] == 1
        assert stats["high"] == 0
        assert stats["exploitable"] == 0
        assert stats["confirmed"] == 0

    def test_safe_override_is_fixed_mode_for_resolved(self):
        pkg = {"safe_assessment": {"vulnerabilities": {"status": "warning"}},
               "findings": [_cve_finding(7.5, reach="exploitable", rem="resolved")]}
        ov = _mr._safe_category_override(pkg, "vulnerabilities")
        assert ov is not None
        assert ov["mode"] == "fixed"

    def test_safe_override_is_accepted_mode_for_accepted(self):
        pkg = {"safe_assessment": {"vulnerabilities": {"status": "warning"}},
               "findings": [_cve_finding(7.5, reach="exploitable", rem="accepted_risk")]}
        ov = _mr._safe_category_override(pkg, "vulnerabilities")
        assert ov is not None
        assert ov["mode"] == "accepted"


# ---------------------------------------------------------------------------
# Vulnerabilities SAFE card: residual label + the ⓘ cites the tier-driving acceptance
# ---------------------------------------------------------------------------

def _v(cvss, exploit, reach="in_triage", rem=None, vid="CVE-x", stmt=None):
    remd = None
    if rem:
        remd = {"status": rem}
        if stmt:
            remd["acceptance"] = {"statement": stmt, "audit": {}}
    return {"id": vid, "type": "vulnerability", "label": "",
            "assessment": {"cvss": {"score": cvss}, "exploit": exploit,
                           "reachability": {"state": reach}},
            "triage": {"verdict": "CONFIRMED", "severity_adjustment": "UNCHANGED"},
            "remediation": remd}


class TestVulnResidualLabel:
    def _pkg(self, findings):
        return {"safe_assessment": {"vulnerabilities": {"status": "warning"}}, "findings": findings}

    def test_nothing_handled_keeps_scanner_label(self):
        # all CVEs still active → keep the scanner's original label (return None)
        pkg = self._pkg([_v(7.5, [], vid="CVE-h1"), _v(7.8, [], vid="CVE-h2")])
        assert _mr._safe_residual_label(pkg, "vulnerabilities") is None

    def test_severe_accepted_label_recomputes_to_residual_high(self):
        # severe-exploited CVE accepted (non-reachable) → label names the residual high CVEs,
        # not the now-accepted severe one ("1 severe vulnerabilities exploited" was stale).
        pkg = self._pkg([
            _v(8.8, ["EXISTS"], reach="not_affected", rem="accepted_risk", vid="CVE-sev"),
            _v(7.5, [], rem="blocked", vid="CVE-h1"),
            _v(7.8, [], rem="blocked", vid="CVE-h2"),
        ])
        assert _mr._safe_residual_label(pkg, "vulnerabilities") == "2 high severity vulnerabilities"

    def test_all_handled_uses_clean_label(self):
        pkg = self._pkg([_v(8.8, ["EXISTS"], reach="not_affected", rem="accepted_risk")])
        assert _mr._safe_residual_label(pkg, "vulnerabilities") == "No known vulnerabilities detected"

    def test_no_vulns_returns_none(self):
        pkg = self._pkg([])
        assert _mr._safe_residual_label(pkg, "vulnerabilities") is None

    def test_override_cites_most_severe_accepted_not_list_order(self):
        # CVE-med (medium) is FIRST in list; CVE-sev (exploited) is more severe. The ⓘ must
        # cite the severe one's rationale — the old next()-picks-first logic showed the medium.
        pkg = self._pkg([
            _v(6.1, [], rem="accepted_risk", vid="CVE-med", stmt="medium accepted under CVSS<7 rule"),
            _v(8.8, ["EXISTS"], reach="not_affected", rem="accepted_risk", vid="CVE-sev",
               stmt="severe exploited accepted as non-reachable"),
        ])
        ov = _mr._safe_category_override(pkg, "vulnerabilities")
        assert ov is not None and ov["mode"] == "accepted"
        assert ov["statement"] == "severe exploited accepted as non-reachable"


# ---------------------------------------------------------------------------
# SAFE-card label recomputes from residual policy violations
# ---------------------------------------------------------------------------

class TestSafeResidualLabel:
    def _f(self, code, tier, rem=None, gate="pass"):
        return {"id": code, "type": "hardening", "label": code + " description",
                "assessment": {"status": gate, "risk_tier": tier},
                "triage": {"verdict": "NOT_CVE"},
                "remediation": ({"status": rem} if rem else None)}

    def _pkg(self, findings, violations):
        return {"safe_assessment": {"hardening": {"status": "warning",
                                                  "label": "2 reduced effectiveness mitigations"}},
                "policy_violations": violations, "findings": findings}

    def test_keeps_scanner_label_when_nothing_handled(self):
        pkg = self._pkg([self._f("SQ14106", "warning"), self._f("SQ14122", "warning")],
                        {"SQ14106": {"violations": 2}, "SQ14122": {"violations": 4}})
        assert _mr._safe_residual_label(pkg, "hardening") is None

    def test_label_recomputes_from_remaining_active(self):
        # SQ14106 accepted → representative becomes SQ14122 (count 4, catalogue label)
        pkg = self._pkg([self._f("SQ14106", "warning", rem="accepted_risk"), self._f("SQ14122", "warning")],
                        {"SQ14106": {"violations": 2}, "SQ14122": {"violations": 4}})
        assert _mr._safe_residual_label(pkg, "hardening") == "4 modern mitigations missing"

    def test_all_handled_uses_clean_label(self):
        # When every risk in the category is handled, the card reads like a clean one.
        pkg = self._pkg([self._f("SQ14106", "warning", rem="accepted_risk"),
                         self._f("SQ14122", "warning", rem="accepted_risk")],
                        {"SQ14106": {"violations": 2}, "SQ14122": {"violations": 4}})
        assert _mr._safe_residual_label(pkg, "hardening") == "No application hardening issues"

    def test_cleared_category_still_has_override_for_info_icon(self):
        # The ⓘ must still explain why there are no remaining risks — the override fires.
        pkg = self._pkg([self._f("SQ14106", "warning", rem="accepted_risk"),
                         self._f("SQ14122", "warning", rem="accepted_risk")],
                        {"SQ14106": {"violations": 2}, "SQ14122": {"violations": 4}})
        ov = _mr._safe_category_override(pkg, "hardening")
        assert ov is not None and ov["to_status"] == "pass" and ov["mode"] == "accepted"

    def test_vulnerabilities_returns_none(self):
        pkg = {"safe_assessment": {"vulnerabilities": {"status": "warning"}}, "findings": []}
        assert _mr._safe_residual_label(pkg, "vulnerabilities") is None

    def test_priority_outranks_count_within_tier(self):
        # SQ14138 (catalogue priority 2) outranks SQ14122 (priority 3) even though
        # SQ14122 has more violations — priority breaks the tie before count.
        pkg = self._pkg(
            [self._f("SQ14106", "warning", rem="accepted_risk"),
             self._f("SQ14138", "warning"),
             self._f("SQ14122", "warning")],
            {"SQ14106": {"violations": 1}, "SQ14138": {"violations": 2}, "SQ14122": {"violations": 4}})
        assert _mr._safe_residual_label(pkg, "hardening") == "2 misconfigured toolchains detected"

    def test_gate_fail_tier_pass_is_eligible(self):
        # gate overridden to fail, tier=pass → effective rank=fail → must appear in active set;
        # tier-only filter would miss it (pass not in ("warning","fail")).
        f_gate_fail = self._f("SQ14138", "pass")   # tier=pass, gate override → fail
        f_handled   = self._f("SQ14106", "warning", rem="accepted_risk")
        pv = {"SQ14106": {"violations": 2}, "SQ14138": {"violations": 1,
                          "override": {"to_status": "fail"}}}
        pkg = {**self._pkg([f_handled, f_gate_fail], pv)}
        label = _mr._safe_residual_label(pkg, "hardening")
        # SQ14138 must be in the active set → label is not the clean "no issues" wording
        assert label != "No application hardening issues"
        assert label is not None

    def test_gate_fail_outranks_tier_warning_in_sort(self):
        # gate=fail override on SQ14122 (tier=warning) must outrank SQ14138 (tier=warning, no override)
        # even when SQ14138 has more violations.
        f_gate_fail = self._f("SQ14122", "warning")   # eff rank = fail (via override)
        f_tier_warn = self._f("SQ14138", "warning")   # eff rank = warning (no override)
        f_handled   = self._f("SQ14106", "warning", rem="accepted_risk")
        pv = {"SQ14106": {"violations": 1},
              "SQ14122": {"violations": 2, "override": {"to_status": "fail"}},
              "SQ14138": {"violations": 5}}
        pkg = {**self._pkg([f_handled, f_gate_fail, f_tier_warn], pv)}
        label = _mr._safe_residual_label(pkg, "hardening")
        # SQ14122 (gate-fail) must win over SQ14138 (tier-warning only, more violations)
        assert label == "2 modern mitigations missing"


# ---------------------------------------------------------------------------
# Version switcher bar + operational-risk (alternate-version explorer)
# ---------------------------------------------------------------------------

class TestVersionSwitcher:
    PURL = "pkg:pypi/requests@2.25.0"

    def _vo(self, candidates):
        return {"current": {"version": "2.25.0"}, "candidates": candidates}

    def _cand(self, role, ver, issue_delta=0, cve_delta=0, behavior_delta=0, card=None,
              published="2024-01-01T00:00:00+0000"):
        return {"role": role, "version": ver, "published": published,
                "counts": {"resolved": 0, "introduced": 0, "residual": 0,
                           "issue_delta": issue_delta, "cve_delta": cve_delta,
                           "behavior_delta": behavior_delta},
                "resolves": [], "introduces": [], "residual": [],
                "card": card or {"purl": f"pkg:pypi/requests@{ver}", "recommendation": "APPROVE",
                                 "published": "2024-01-01T00:00:00+0000", "license": "MIT",
                                 "safe_assessment": {}, "policy_violations": {}, "governance": [],
                                 "indicators": [], "classifications": [], "findings": []}}

    def test_risk_chip_and_delta_html(self):
        assert "APPROVE" in _mr._risk_chip("pass") and "vo-risk-pass" in _mr._risk_chip("pass")
        assert "WARN" in _mr._risk_chip("warn") and "REJECT" in _mr._risk_chip("reject")
        assert "vo-down" in _mr._delta_html(-2) and "-2" in _mr._delta_html(-2)   # improvement
        assert "vo-up" in _mr._delta_html(1) and "+1" in _mr._delta_html(1)       # worse
        assert "vo-dim" in _mr._delta_html(0) and "vo-dim" in _mr._delta_html(None)

    def test_short_date(self):
        assert _mr._short_date("2024-06-15T00:00:00+0000") == "Jun 2024"
        assert _mr._short_date(None) == "--"

    def test_op_risk_html_states(self):
        from datetime import datetime, timezone, timedelta
        now = datetime.now(timezone.utc)
        # behind: text only (no icon), "N major behind ... days behind", warning pill
        b = _mr._op_risk_html({"latest": "3.0.0", "behind": True, "major_behind": 2, "days_behind": 713})
        assert "2 major behind" in b and "713 days behind" in b and "pkg-vrisk" in b
        assert "<svg" not in b
        # days_behind 0 is shown ("0 days behind", like governance), not dropped
        z = _mr._op_risk_html({"latest": "3.0.0", "behind": True, "major_behind": 2, "days_behind": 0})
        assert "0 days behind" in z
        # days_behind unknown (None) -> the days tail is omitted (only the version delta shows)
        n = _mr._op_risk_html({"latest": "3.0.0", "behind": True, "major_behind": 2, "days_behind": None})
        assert "2 major behind" in n and "days behind" not in n
        # up to date: ok pill
        up = _mr._op_risk_html({"latest": "3.0.0", "behind": False,
                                "latest_published": now.isoformat()}, reference=now)
        assert "Up to date" in up and "pkg-vok" in up
        # outdated: latest release > 2 years old -> warning pill
        old = (now - timedelta(days=3 * 365)).isoformat()
        od = _mr._op_risk_html({"latest": "3.0.0", "behind": False, "latest_published": old}, reference=now)
        assert "Outdated" in od and "no update in 3 years" in od
        assert "pkg-vrisk-crit" in od   # outdated -> red, not just behind-orange
        # unknown latest -> nothing
        assert _mr._op_risk_html({}) == "" and _mr._op_risk_html({"behind": False}) == ""

    def test_version_op_risk_per_version(self):
        base = {"latest": "5.0.6", "latest_published": "2026-01-01T00:00:00+0000"}
        # a version equal to latest -> not behind
        eq = _mr._version_op_risk("5.0.6", "2026-01-01T00:00:00+0000", base)
        assert eq["behind"] is False and "Up to date" in _mr._op_risk_html(eq)
        # an older version -> behind, with a days delta vs latest's publish date
        old = _mr._version_op_risk("1.1.12", "2024-02-22T00:00:00+0000", base)
        assert old["behind"] and old["major_behind"] == 4 and old["days_behind"] > 0
        # mixed naive/aware publish dates must not raise -> days_behind just None
        mixed = _mr._version_op_risk("1.0.0", "2024-01-01", base)
        assert mixed["behind"] and mixed["days_behind"] is None
        assert _mr._version_op_risk("1.0.0", None, {}) == {}   # no latest -> empty

    def test_version_danger(self):
        f = _mr._version_danger
        assert f({"safe_assessment": {"malware": {"status": "fail"}}}) is True
        assert f({"safe_assessment": {"tampering": {"status": "fail"}}}) is True
        assert f({"findings": [{"type": "malware"}]}) is True
        assert f({"safe_assessment": {"malware": {"status": "pass"}}}) is False
        assert f({}) is False and f(None) is False

    def test_wrench_and_danger_in_dropdown(self):
        # a malware/tampering-failing candidate is flagged data-danger; the apply wrench is present
        dangerous = self._cand("latest", "9.9.9", card={
            "purl": "pkg:pypi/requests@9.9.9", "recommendation": "REJECT",
            "safe_assessment": {"malware": {"status": "fail"}}, "policy_violations": {},
            "governance": [], "indicators": [], "classifications": [], "findings": []})
        html = _mr._version_select(self._vo([dangerous]),
                                   {"latest": "9.9.9", "behind": True, "minor_behind": 1},
                                   self.PURL, "m1", status_by_ver={"9.9.9": "reject"})
        assert 'class="pkg-vapply"' in html        # apply (upgrade) wrench, hidden until a pick
        assert 'data-danger="1"' in html           # dangerous candidate flagged for the confirm
        assert 'data-cur="2.25.0"' in html         # current version on .pkg-vsel (for the -> arrow)

    def test_vuln_chips_exclude_resolved(self):
        # a candidate version merges fixed CVEs back stamped resolved -> they must NOT inflate the
        # "VULNERABILITIES" chips, so the count drops when you select a version that fixes one
        findings = [{"type": "vulnerability", "assessment": {"cvss": {"score": 7.5}}},
                    {"type": "vulnerability", "assessment": {"cvss": {"score": 5.0}},
                     "remediation": {"status": "resolved"}}]
        chips = _mr._vuln_chips(findings)
        assert ">H<" in chips.replace('vsev-tag">', '>')   # the live high CVE counts
        assert ">M<" not in chips.replace('vsev-tag">', '>')   # the resolved medium is excluded

    def test_preview_cve_checkboxes_shown_but_disabled(self):
        # alternate-version preview CVE tables keep the checkboxes visible but disabled (no bulk
        # actions on a version that isn't installed); the live table keeps them interactive
        findings = [{"id": "CVE-1", "type": "vulnerability", "assessment": {"cvss": {"score": 7.5}}}]
        prev = _mr._cve_table(findings, "pkg:npm/x@1.0.0", "m1", disabled_checks=True)
        assert 'class="rl-cve-check" disabled' in prev and 'class="rl-cve-all" disabled' in prev
        live = _mr._cve_table(findings, "pkg:npm/x@1.0.0", "m1")
        assert 'class="rl-cve-check" disabled' not in live and 'class="rl-cve-all" disabled' not in live
        assert "rl-cve-check" in live   # still present (interactive) on the live table

    def test_find_versions_kebab_when_unexplored(self):
        # explorer hasn't run for this package -> a "Find upgrade versions" kebab (data-rl-unexplored)
        html = _mr._version_select(None, None, self.PURL, "m1", explored=False)
        assert 'data-rl-unexplored="1"' in html and "pkg-version-kebab" in html
        assert 'class="vo-ver-num">2.25.0' in html        # current version still shown
        # explored (op_risk present) -> normal static pill, NOT the unexplored kebab
        html2 = _mr._version_select(None, {"latest": "3.0.0", "behind": True, "minor_behind": 1},
                                    self.PURL, "m1", explored=True)
        assert "data-rl-unexplored" not in html2

    def test_removed_version_tags(self):
        # a candidate pulled from the registry shows community-style tags next to its version number
        cand = self._cand("latest", "9.9.9")
        cand["card"]["removed"] = True
        html = _mr._version_select(self._vo([cand]),
                                   {"latest": "9.9.9", "behind": True, "minor_behind": 1},
                                   self.PURL, "m1", status_by_ver={"9.9.9": "pass"})
        assert 'class="vo-tag vo-tag-removed"' in html and ">REMOVED</span>" in html
        # quarantined -> MALICIOUS tag; both can show together
        cand2 = self._cand("latest", "8.8.8")
        cand2["card"]["removed"] = True
        cand2["card"]["quarantined"] = True
        html2 = _mr._version_select(self._vo([cand2]), {"latest": "8.8.8", "behind": True},
                                    self.PURL, "m1", status_by_ver={"8.8.8": "pass"})
        assert ">REMOVED</span>" in html2 and 'class="vo-tag vo-tag-mal"' in html2 and ">MALICIOUS</span>" in html2

    def test_per_version_report_url(self):
        # each option carries its version's portal report URL; vselPick retargets the Full report link
        cand = self._cand("latest", "3.0.0")
        cand["card"]["report_url"] = "https://secure.software/npm/packages/x/3.0.0"
        html = _mr._version_select(self._vo([cand]),
                                   {"latest": "3.0.0", "behind": True, "minor_behind": 1},
                                   self.PURL, "m1", status_by_ver={"3.0.0": "pass"},
                                   cur_report_url="https://secure.software/pypi/packages/requests/2.25.0")
        assert 'data-report-url="https://secure.software/pypi/packages/requests/2.25.0"' in html  # current
        assert 'data-report-url="https://secure.software/npm/packages/x/3.0.0"' in html           # candidate

    def test_status_pill_per_version_swappable(self):
        vo = self._vo([self._cand("patch", "2.26.0"), self._cand("latest", "2.32.3")])
        html = _mr._version_select(vo, {"latest": "2.32.3", "behind": True, "minor_behind": 7,
                                        "latest_published": "2026-01-01T00:00:00+0000"},
                                   self.PURL, "m1", status_by_ver={"2.26.0": "pass", "2.32.3": "pass"})
        # one status pill per version (current + 2 candidates); only current is visible
        assert html.count('class="pkg-vstatus"') == 3
        assert 'class="pkg-vstatus" data-ver="2.32.3" hidden' in html   # latest pill present, hidden
        assert 'class="pkg-vstatus" data-ver="2.25.0"' in html          # current pill (visible)

    def test_dropdown_is_a_table_with_stats(self):
        vo = self._vo([self._cand("latest", "2.32.3", issue_delta=-2, cve_delta=-1, behavior_delta=6)])
        html = _mr._version_select(vo, {"latest": "2.32.3", "behind": True, "major_behind": 0,
                                        "minor_behind": 7}, self.PURL, "m1",
                                   status_by_ver={"2.25.0": "warn", "2.32.3": "pass"})
        # table header with the kept columns (incl Published date); Behaviors column was dropped.
        # Each column header is a sortable cell -- same `sortable` class as the CVE table.
        assert 'class="pkg-vsel-head"' in html
        for col in ("Role", "Version", "Published", "Risk", "Issues", "CVEs"):
            assert f'class="sortable">{col}</span>' in html
        assert ">Behaviors<" not in html and ">Behavior<" not in html
        assert "Current" in html and "Latest" in html and "2.32.3" in html
        assert "Jan 2024" in html                      # published date cell (Mon YYYY)
        # the latest row: APPROVE risk chip + signed deltas (-2 issues, -1 CVEs)
        assert "vo-risk-pass" in html and "APPROVE" in html
        assert "vo-down" in html and "-2" in html and "-1" in html
        assert "7 minor behind" in html               # behind-latest status (right side)
        assert 'data-rl-kind="version"' in html       # the upgrade kebab

    def test_dropdown_columns_are_sortable(self):
        # Reuses the CVE table's mechanism: `sortable` headers + per-cell data-sort values (read by
        # the shared cellText/sortCmp). Role/Risk sort by rank, Published by YYYYMMDD, Version by its
        # bare number, Issues/CVEs by their signed delta.
        vo = self._vo([self._cand("latest", "2.32.3", issue_delta=-2, cve_delta=-1)])
        html = _mr._version_select(vo, {"latest": "2.32.3", "behind": True},
                                   self.PURL, "m1",
                                   status_by_ver={"2.25.0": "warn", "2.32.3": "pass"})
        for col in ("Role", "Version", "Published", "Risk", "Issues", "CVEs"):
            assert f'class="sortable">{col}</span>' in html
        assert 'class="vo-role" data-sort="3">Latest' in html        # latest role rank = 3
        assert 'class="vo-ver" data-sort="2.32.3"' in html           # version sorts by its number
        assert 'vo-date" data-sort="20240101"' in html               # published -> YYYYMMDD
        assert 'class="vo-cell" data-sort="0">' in html              # latest risk pass -> rank 0
        assert '<span class="vo-cell" data-sort="-2">' in html       # issue delta
        assert '<span class="vo-cell" data-sort="-1">' in html       # cve delta

    def test_add_row_disabled_at_limit(self):
        # five user-added candidates -> the "Add another version" row is disabled, no POST target
        cands = [self._cand("added", f"9.0.{i}") for i in range(_mr._MAX_ADDED_VERSIONS)]
        html = _mr._version_select(self._vo(cands), None, self.PURL, "m1")
        assert "Maximum of 5 added versions" in html
        assert 'class="pkg-vsel-add" disabled' in html
        # under the limit -> the live add button is back (AI action -> carries the aistar icon)
        html2 = _mr._version_select(self._vo(cands[:-1]), None, self.PURL, "m1")
        assert "Add another version" in html2 and "disabled" not in html2.split("pkg-vsel-add")[1][:40]

    def test_remove_button_only_on_added_versions(self):
        # an "added" candidate is user-supplied and removable; a normal role is not
        vo = self._vo([self._cand("added", "9.9.9"), self._cand("latest", "2.32.3")])
        html = _mr._version_select(vo, None, self.PURL, "m1",
                                   status_by_ver={"9.9.9": "pass", "2.32.3": "pass"})
        assert 'class="vo-remove"' in html
        assert html.count('class="vo-remove"') == 1   # only the added row
        assert 'data-ver="9.9.9"' in html

    def test_dropdown_has_add_version_row(self):
        vo = self._vo([self._cand("latest", "2.32.3")])
        html = _mr._version_select(vo, None, self.PURL, "m1")
        assert 'class="pkg-vsel-add"' in html
        assert "Add another version" in html
        assert 'data-rl-purl="pkg:pypi/requests@2.25.0"' in html

    def test_status_only_row_without_candidates(self):
        # no alternate versions -> static version pill (styled like the dropdown) + status, but inert
        html = _mr._version_select({"current": {"version": "2.25.0"}, "candidates": []},
                                   {"latest": "3.0.0", "behind": True, "major_behind": 1,
                                    "days_behind": 200}, self.PURL, "m1")
        assert "1 major behind" in html and "200 days behind" in html
        assert 'class="pkg-vsel-static"' in html           # looks like the dropdown trigger...
        assert '<span class="vo-ver">2.25.0</span>' in html  # current version shown
        assert "pkg-version-kebab" not in html             # nothing to upgrade to
        assert "pkg-vsel-trigger" not in html              # ...but NOT the trigger class -> inert
        assert "pkg-vsel-menu" not in html                 # no dropdown menu

    def test_first_approved_upgrade(self):
        f = _mr._first_approved_upgrade
        cands = [{"role": "patch", "version": "1.1.15"}, {"role": "minor", "version": "2.1.1"},
                 {"role": "latest", "version": "5.0.6"}, {"role": "added", "version": "9.9.9"}]
        # first managed candidate that is APPROVE (pass), in list order; patch warns -> minor wins
        st = {"1.1.15": "warn", "2.1.1": "pass", "5.0.6": "pass", "9.9.9": "pass"}
        assert f(cands, st) == "2.1.1"
        # an approved user-`added` row is NOT auto-picked (only managed roles)
        assert f([{"role": "added", "version": "9.9.9"}], {"9.9.9": "pass"}) == ""
        # nothing approved -> ''
        assert f(cands, {"1.1.15": "warn", "2.1.1": "reject", "5.0.6": "warn"}) == ""
        assert f([], {}) == "" and f(None, None) == ""

    def test_no_row_when_latest_unknown(self):
        # no candidates and no known latest -> no version row at all
        assert _mr._version_select({"candidates": []}, {"behind": False}, self.PURL, "m1") == ""

    def test_preview_panel_fixed_and_status(self):
        # an alternate version that resolves a CVE: card.findings carry remediation.resolved ->
        # the CVE table renders FIXED, and the header badge comes from the candidate's recommendation
        cve = {"id": "CVE-9", "type": "vulnerability", "label": "x",
               "assessment": {"status": "fail", "cvss": {"score": 9.1}, "exploit": [],
                              "reachability": {"state": "exploitable"}},
               "triage": {"verdict": "CONFIRMED", "severity_adjustment": "UNCHANGED"},
               "remediation": {"status": "resolved", "action": "upgrade", "new_version": "2.0.0"}}
        card = {"purl": "pkg:pypi/requests@2.0.0", "recommendation": "APPROVE",
                "published": "2024-01-01T00:00:00+0000", "license": "MIT",
                "safe_assessment": {"vulnerabilities": {"status": "pass", "label": "ok"}},
                "policy_violations": {}, "governance": [], "indicators": [],
                "classifications": [], "findings": [cve]}
        head, body, status_cls = _mr._preview_panel(card, "<span class='dep-chain'>x</span>", "m1", None,
                                                     set(), None, {}, transitive=True)
        assert "2.0.0" in head
        assert "rtag-fix" in body          # CVE rendered FIXED via _effective_risk
        assert "CVE-9" in body
        assert status_cls in ("pass", "warn", "reject")

    def test_pkg_card_has_panels_and_dropdown(self):
        cve = {"id": "CVE-9", "type": "vulnerability", "label": "x",
               "assessment": {"status": "fail", "cvss": {"score": 9.1}, "exploit": [],
                              "reachability": {"state": "exploitable"}},
               "triage": {"verdict": "CONFIRMED", "severity_adjustment": "UNCHANGED"}, "remediation": None}
        cand_card = {"purl": "pkg:pypi/requests@2.32.3", "recommendation": "APPROVE",
                     "published": "2024-06-01T00:00:00+0000", "license": "MIT",
                     "safe_assessment": {}, "policy_violations": {}, "governance": [],
                     "indicators": [], "classifications": [],
                     "findings": [{**cve, "remediation": {"status": "resolved", "new_version": "2.32.3"}}]}
        pkg = {"purl": self.PURL, "manifest_id": "m1", "recommendation": "REJECT", "findings": [cve],
               "safe_assessment": {}, "policy_violations": {}, "governance": [], "indicators": [],
               "version_options": self._vo([self._cand("latest", "2.32.3", cve_delta=-1, card=cand_card)]),
               "op_risk": {"behind": True, "major_behind": 0, "minor_behind": 7}}
        html = _mr._pkg_card(pkg, {}, None, {self.PURL: []}, {"m1": "requirements.txt"}, set(), None, {})
        # current panel (visible) + one hidden preview panel
        assert html.count('class="pkg-vbody"') == 1                    # current, visible
        assert html.count('pkg-vpanel-preview') == 1                   # one alternate, hidden
        assert 'data-ver="2.32.3"' in html and 'data-ver="2.25.0"' in html
        assert 'class="pkg-vsel-trigger"' in html                      # rich dropdown
        # the preview panel's CVE is FIXED; current panel's is not
        assert "rtag-fix" in html

    def test_menuspec_js_has_version_kind(self):
        assert "k==='version'" in _mr._BRIDGE_JS
        assert "Upgrade to selected version" in _mr._BRIDGE_JS


class TestAgeChartOperationalRisk:
    def _pkgs(self):
        return [
            {"purl": "pkg:pypi/a@1.0.0", "published": "2020-01-01T00:00:00+0000",
             "safe_assessment": {}, "policy_violations": {}, "findings": [],
             "op_risk": {"latest": "3.0.0", "latest_published": "2026-01-01T00:00:00+0000",
                         "behind": True, "major_behind": 2, "minor_behind": None,
                         "patch_behind": None, "days_behind": 700}},
            {"purl": "pkg:pypi/b@2.0.0", "published": "2026-02-01T00:00:00+0000",
             "safe_assessment": {}, "policy_violations": {}, "findings": [],
             "op_risk": {"latest": "2.0.0", "latest_published": "2026-02-01T00:00:00+0000",
                         "behind": False}},
        ]

    def test_oprisk_lens_present(self):
        plan = {"analysis": {"report": {}}}
        html = _mr._package_age_chart(self._pkgs(), plan)
        assert 'data-ageprimary="security"' in html     # segmented control, below the chart
        assert 'data-ageprimary="staleness"' in html
        assert 'id="age-stage-select"' in html          # Stage dropdown (refines Security)
        assert "const OPR={behind:1,total:2" in html    # one of two behind
        # Staleness shows only stale packages, stacked by tier, with a legend
        assert 'class="age-stale"' in html
        assert 'id="age-legend"' in html
        # Staleness must be enabled when op_risk data exists
        assert re.search(r'data-ageprimary="staleness"[^>]*>Staleness', html)
        assert not re.search(r'data-ageprimary="staleness"[^>]*disabled', html)
        # controls sit in the card header (top-right), before the chart body
        assert html.index('class="age-controls"') < html.index('class="age-card-body"')
        # segment order is Staleness then Security
        assert html.index('data-ageprimary="staleness"') < html.index('data-ageprimary="security"')
        # sliding-thumb segmented control: a thumb element + data-active default to Security (index 1)
        assert 'class="age-seg-thumb"' in html
        assert 'class="age-seg" role="tablist" aria-label="Chart view" data-active="1"' in html
        assert "box.dataset.active=Array.prototype.indexOf.call(seg,this)" in html  # slides on toggle

    def test_staleness_stacks_only_the_behind_portion(self):
        # _pkgs(): one major-behind package (2020) + one up-to-date package (2026). The stacked
        # group must color ONLY the behind one — not paint a whole cohort red.
        html = _mr._package_age_chart(self._pkgs(), {"analysis": {"report": {}}})
        stale = re.search(r'<g class="age-stale".*?</g>', html, re.S).group(0)
        assert 'fill="var(--sev-c-bar)"' in stale   # the major-behind segment (red)
        assert stale.count("<rect") == 1            # only the behind package -> one segment

    def test_staleness_disabled_without_data(self):
        plan = {"analysis": {"report": {}}}
        pkgs = [{"purl": "pkg:pypi/a@1.0.0", "published": "2020-01-01T00:00:00+0000",
                 "safe_assessment": {}, "policy_violations": {}, "findings": []}]
        html = _mr._package_age_chart(pkgs, plan)
        # Staleness segment renders but is disabled (no op_risk data)
        assert re.search(r'data-ageprimary="staleness"[^>]*disabled', html)


# ---------------------------------------------------------------------------
# Pipeline-stage completeness (Assessed / Triaged / Remediated)
# ---------------------------------------------------------------------------

def _stage_val(html, label):
    """Return '<class-suffix>|<inner-html>' for the named pipeline stage's value span."""
    m = re.search(r'<span class="stage-label">' + label +
                  r'</span>\s*<span class="stage-val([^"]*)"[^>]*>(.*?)</span>', html, re.S)
    return (m.group(1) + "|" + m.group(2)) if m else ""


def _mk_plan(cves, *, triaged_at="2026-05-09T11:00:00+02:00", remediated_at=None,
             assessed_at="2026-05-09T10:00:00+02:00"):
    # The pipeline strip counts PACKAGES needing judgment, so put each finding in its OWN package —
    # a test of "N of M triaged" then means M packages. (Multi-finding packages: _mk_plan_pkgs.)
    return {"analysis": {
        "report": {"manifests": [{"assessed_at": assessed_at}],
                   "triaged_at": triaged_at, "remediated_at": remediated_at},
        "packages": [{"findings": [f]} for f in cves]}}


def _mk_plan_pkgs(pkgs, *, triaged_at="2026-05-09T11:00:00+02:00", remediated_at=None,
                  assessed_at="2026-05-09T10:00:00+02:00"):
    # Explicit control of which findings share a package (each item is a list of findings).
    return {"analysis": {
        "report": {"manifests": [{"assessed_at": assessed_at}],
                   "triaged_at": triaged_at, "remediated_at": remediated_at},
        "packages": [{"findings": fs} for fs in pkgs]}}


def _cve(verdict=None, rem=None):
    return {"type": "vulnerability", "id": "CVE-x",
            "triage": ({"verdict": verdict} if verdict else None),
            "remediation": ({"status": rem} if rem else None)}


def _mal(verdict=None, rem=None):
    return {"type": "threats", "id": "SQ30109",
            "triage": ({"verdict": verdict} if verdict else None),
            "remediation": ({"status": rem} if rem else None)}


def _policy():   # auto-marked NOT_CVE by the assessor — must NOT count toward triage progress
    return {"type": "hardening", "id": "SQ14125", "triage": {"verdict": "NOT_CVE"}, "remediation": None}


class TestPipelineStageCompleteness:
    def test_triaged_is_pending_when_cves_untriaged_despite_timestamp(self):
        # The regression: the assessor stamps triaged_at when marking non-CVE findings NOT_CVE,
        # but every CVE is still untriaged. The stage must read Pending, not done.
        html = _mr._pipeline_meta(_mk_plan([_cve(), _cve()]))   # triaged_at set, 0/2 CVEs triaged
        val = _stage_val(html, "Triaged")
        assert "Pending" in val
        assert "2026-05-09" not in val                          # no false "done" timestamp

    def test_triaged_done_when_all_cves_triaged(self):
        html = _mr._pipeline_meta(_mk_plan([_cve("CONFIRMED"), _cve("FALSE_POSITIVE")]))
        val = _stage_val(html, "Triaged")
        assert "Pending" not in val and "stage-progress" not in val
        assert _mr._fmt_ts("2026-05-09T11:00:00+02:00") in val   # done -> shows the triage timestamp

    def test_triaged_partial_shows_count(self):
        html = _mr._pipeline_meta(_mk_plan([_cve("CONFIRMED"), _cve(), _cve()]))  # 1 of 3
        val = _stage_val(html, "Triaged")
        assert "stage-progress" in val and "1/3 done" in val

    def test_triaged_complete_when_no_cves(self):
        html = _mr._pipeline_meta(_mk_plan([], triaged_at=None))
        val = _stage_val(html, "Triaged")
        assert "Complete" in val and "Pending" not in val

    def test_remediated_pending_until_cves_closed(self):
        html = _mr._pipeline_meta(_mk_plan([_cve("CONFIRMED")]))   # triaged but not fixed
        assert "Pending" in _stage_val(html, "Remediated")

    def test_remediated_partial_and_done(self):
        partial = _mr._pipeline_meta(_mk_plan([_cve("CONFIRMED", "fixed"), _cve("CONFIRMED")]))
        assert "1/2 done" in _stage_val(partial, "Remediated")
        # a FALSE_POSITIVE needs no fix -> counts as closed; all closed => done
        done = _mr._pipeline_meta(_mk_plan(
            [_cve("CONFIRMED", "accepted_risk"), _cve("FALSE_POSITIVE")],
            remediated_at="2026-05-09T12:00:00+02:00"))
        rval = _stage_val(done, "Remediated")
        assert "Pending" not in rval and "stage-progress" not in rval

    def test_blocked_never_closes_the_remediated_stage(self):
        # "blocked" is an OPEN item by definition - the upgrade awaits the user's
        # acceptance/override decision - so it must never read "Complete" (live-observed
        # 2026-07-29: restored blocked+accepted records closed the strip over a pending
        # review).
        html = _mr._pipeline_meta(_mk_plan([_cve("CONFIRMED", "blocked"), _cve("CONFIRMED", "accepted_risk")]))
        rval = _stage_val(html, "Remediated")
        assert "stage-progress" in rval and "1/2 done" in rval

    def test_fmt_ts_converts_aware_stamps_to_real_utc(self):
        # The label SAYS UTC, so the value must BE it: a +02:00 stamp used to print its
        # local wall time labeled "UTC" (live-observed 2026-07-29: 21:16+02:00 rendered
        # "21:16 UTC" - two hours wrong as a claim).
        assert _mr._fmt_ts("2026-07-29T21:16:03+02:00") == "2026-07-29 19:16 UTC"
        assert _mr._fmt_ts("2026-07-29T19:16:03+00:00") == "2026-07-29 19:16 UTC"
        # A naive stamp has no offset to convert from and keeps the historical read.
        assert _mr._fmt_ts("2026-07-29T21:16:03") == "2026-07-29 21:16 UTC"

    def test_assessed_is_binary(self):
        assert "Pending" in _stage_val(_mr._pipeline_meta(_mk_plan([], assessed_at=None)), "Assessed")
        assert "Pending" not in _stage_val(_mr._pipeline_meta(_mk_plan([])), "Assessed")

    def test_uninvestigated_malware_keeps_triaged_pending(self):
        # malware/threats need a real verdict (investigator); an untriaged one holds the stage open
        # even when all CVEs are triaged.
        html = _mr._pipeline_meta(_mk_plan([_cve("CONFIRMED"), _mal()]))
        assert "stage-progress" in _stage_val(html, "Triaged") and "1/2 done" in _stage_val(html, "Triaged")

    def test_confirmed_malware_counts_as_triaged(self):
        # CVE fixed (closed), malware confirmed but not yet removed (open) -> both judged (Triaged
        # done), but malware still owes remediation (Remediated 1/2).
        html = _mr._pipeline_meta(_mk_plan([_cve("CONFIRMED", "fixed"), _mal("CONFIRMED_MALWARE")]))
        tval = _stage_val(html, "Triaged")
        assert "Pending" not in tval and "stage-progress" not in tval   # both judged -> done
        assert "1/2 done" in _stage_val(html, "Remediated")            # malware not removed yet

    def test_auto_not_cve_policy_findings_do_not_count(self):
        # a plan of only NOT_CVE policy findings (no CVEs, no malware) -> nothing needed judgment ->
        # Triaged is trivially complete, NOT inflated by the NOT_CVE marking.
        html = _mr._pipeline_meta(_mk_plan([_policy(), _policy()], triaged_at=None))
        val = _stage_val(html, "Triaged")
        assert "Complete" in val and "stage-progress" not in val and "Pending" not in val

    def test_counts_are_packages_not_cves(self):
        # A single package with 3 CVEs, only 1 triaged, is NOT a triaged package (2 CVEs still open).
        # Two such packages -> Triaged reads 0/2, so the metric is PACKAGES, not the 1/6 CVE fraction.
        one = _mr._pipeline_meta(_mk_plan_pkgs([[_cve("CONFIRMED"), _cve(), _cve()]]))
        assert "Pending" in _stage_val(one, "Triaged")            # 0/1 packages -> not started
        two = _mr._pipeline_meta(_mk_plan_pkgs([
            [_cve("CONFIRMED"), _cve()],                            # package A: partial -> untriaged
            [_cve("CONFIRMED"), _cve("FALSE_POSITIVE")],           # package B: fully triaged
        ]))
        assert "1/2 done" in _stage_val(two, "Triaged")           # 1 of 2 PACKAGES, not 3 of 4 CVEs

    def test_triaged_flag_findings_excluded_from_count(self):
        # a package whose ONLY finding is a rl-protect roll-up attributed to an out-of-scan dep
        # (TRIAGED exploit flag) is never triaged by design -> it must NOT count as pending work,
        # or the stage would stall below 100% forever. Only the actionable package counts.
        triaged_flag = {"type": "vulnerability", "id": "CVE-rollup",
                        "assessment": {"exploit": ["UNPROVEN", "TRIAGED"]},
                        "triage": None, "remediation": None}
        html = _mr._pipeline_meta(_mk_plan_pkgs([[_cve("CONFIRMED")], [triaged_flag]]))
        val = _stage_val(html, "Triaged")
        assert "Pending" not in val and "stage-progress" not in val   # 1/1 actionable -> done
        # and a package MIXING an actionable + a TRIAGED-flag finding is triaged on the actionable one
        mixed = _mr._pipeline_meta(_mk_plan_pkgs([[_cve("CONFIRMED"), triaged_flag]]))
        assert "Pending" not in _stage_val(mixed, "Triaged")


class TestRejectTooltipCveCount:
    """audit #2: the 'why REJECT' status tooltip counts only CVEs still OPEN under _cve_active — a
    not-reachable or accepted CVE (shown NOT REACHABLE / ACCEPTED in the CVE table) is not counted."""

    def _plan(self):
        plan = json.loads(json.dumps(_PLAN))
        pkg = plan["analysis"]["packages"][0]
        pkg["recommendation"] = "REJECT"
        pkg["effective_status"] = "REJECT"
        pkg["governance"] = []
        pkg["policy_violations"] = {
            "SQ18106": {"status": "fail", "description": "Missing hardening.", "violations": 1, "override": None},
        }
        pkg["findings"] = [
            {  # fail-tier NOT_CVE policy finding -> keeps the package REJECT
                "id": "SQ18106", "type": "hardening", "priority": 1, "label": "Missing hardening.",
                "assessment": {"status": "fail", "risk_tier": "fail", "cvss": None, "exploit": [],
                               "reachability": None, "recommendation": None, "notes": ""},
                "triage": {"verdict": "NOT_CVE", "severity_adjustment": "UNCHANGED",
                           "notes": "", "triaged_at": "2026-07-03T10:00:00+02:00"},
                "remediation": None, "investigation": None,
            },
            {  # critical CVE, NOT reachable -> must NOT be counted in the tooltip
                "id": "CVE-2024-1000", "type": "vulnerability", "priority": 0, "label": "Critical.",
                "assessment": {"status": "fail", "cvss": {"version": 3, "score": 9.8, "vector": None},
                               "exploit": [], "reachability": {"state": "not_affected",
                               "justification": "component_not_present"}, "recommendation": None, "notes": ""},
                "triage": {"verdict": "CONFIRMED", "severity_adjustment": "DOWNGRADED",
                           "notes": "", "triaged_at": "2026-07-03T10:00:00+02:00"},
                "remediation": None, "investigation": None,
            },
            {  # critical CVE, ACCEPTED -> must NOT be counted in the tooltip
                "id": "CVE-2024-1001", "type": "vulnerability", "priority": 0, "label": "Critical.",
                "assessment": {"status": "fail", "cvss": {"version": 3, "score": 9.8, "vector": None},
                               "exploit": [], "reachability": {"state": "exploitable", "justification": None},
                               "recommendation": None, "notes": ""},
                "triage": {"verdict": "CONFIRMED", "severity_adjustment": "UNCHANGED",
                           "notes": "", "triaged_at": "2026-07-03T10:00:00+02:00"},
                "remediation": {"status": "accepted_risk"}, "investigation": None,
            },
        ]
        return plan

    def test_cleared_cves_not_counted_in_reject_tooltip(self, tmp_path):
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(self._plan()), encoding="utf-8")
        html = _run(p, "--no-error-code").stdout
        # neither the not-reachable nor the accepted critical CVE is enumerated as a REJECT reason
        assert "critical CVE" not in html
        assert "high CVE" not in html


class TestNotCveRiskTagAndLowSevTooltip:
    """F7c: a NOT_CVE verdict renders a friendly 'NOT A CVE' tag (muted style), not the raw
    underscored token. F7d: a security REJECT driven only by medium/low CVEs still gets a 'why'
    tooltip (crit/high-only enumeration used to leave it empty)."""

    def test_not_cve_effective_risk_label(self):
        f = {"triage": {"verdict": "NOT_CVE"}, "assessment": {}, "remediation": None}
        assert _mr._effective_risk(f) == "NOT A CVE"          # not the raw "NOT_CVE" token
        assert _mr._rtag_cls("NOT A CVE") == "nr"             # muted, not the default "con"

    def test_reject_by_medium_cve_shows_tooltip(self, tmp_path):
        plan = json.loads(json.dumps(_PLAN))
        pkg = plan["analysis"]["packages"][0]
        pkg["recommendation"] = "REJECT"
        pkg["effective_status"] = "REJECT"
        pkg["governance"] = []
        pkg["policy_violations"] = {}
        pkg["findings"] = [{
            "id": "CVE-2024-5555", "type": "vulnerability", "priority": 2, "label": "Medium sev.",
            "assessment": {"status": "warning", "cvss": {"version": 3, "score": 5.0, "vector": None},
                           "exploit": ["EXISTS"], "reachability": {"state": "exploitable", "justification": None},
                           "recommendation": None, "notes": ""},
            "triage": {"verdict": "CONFIRMED", "severity_adjustment": "UNCHANGED",
                       "notes": "", "triaged_at": "2026-07-04T00:00:00+00:00"},
            "remediation": None, "investigation": None,
        }]
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        html = _run(p, "--no-error-code").stdout
        assert "medium CVE" in html            # the low-sev REJECT reason is now enumerated

    def test_reject_tooltip_names_exploitable_reachability(self, tmp_path):
        # (b) The security-REJECT tooltip says reachability drove the escalation, so a red badge over an
        # amber Vulnerabilities card (high severity but exploitable) does not look unexplained.
        plan = json.loads(json.dumps(_PLAN))
        pkg = plan["analysis"]["packages"][0]
        pkg["recommendation"] = "REJECT"; pkg["effective_status"] = "REJECT"
        pkg["governance"] = []; pkg["policy_violations"] = {}
        pkg["findings"] = [{
            "id": "CVE-2024-7777", "type": "vulnerability", "priority": 2, "label": "High sev.",
            "assessment": {"status": "warning", "cvss": {"version": 3, "score": 8.1, "vector": None},
                           "exploit": ["UNPROVEN"], "reachability": {"state": "exploitable", "justification": None},
                           "recommendation": None, "notes": ""},
            "triage": {"verdict": "CONFIRMED", "severity_adjustment": "UNCHANGED",
                       "notes": "", "triaged_at": "2026-07-04T00:00:00+00:00"},
            "remediation": None, "investigation": None,
        }]
        p = tmp_path / "plan.json"
        p.write_text(json.dumps(plan), encoding="utf-8")
        html = _run(p, "--no-error-code").stdout
        assert "escalated to REJECT by 1 exploitable" in html


class TestCandidateSafeCardRecompute:
    """A preview (alternate-version) card recomputes its SAFE cards from ITS triaged findings via the
    shared _safe_assessment_html -- so a candidate cleared to not_affected shows a cleared card, not
    the raw scanner 'severe vulnerability exploited' verdict."""

    def test_recomputes_over_raw_safe_assessment(self):
        card = {"purl": "pkg:pypi/x@1.0", "recommendation": "REJECT", "governance": [],
                "safe_assessment": {"vulnerabilities": {"status": "fail",
                                    "label": "1 severe vulnerability exploited"}},
                "policy_violations": {},
                "findings": [{"id": "CVE-1", "type": "vulnerability", "triage": {"verdict": "CONFIRMED"},
                              "assessment": {"reachability": {"state": "not_affected",
                                  "justification": "vulnerable_code_not_in_execute_path"}}}]}
        assert _mr._effective_category_status(card, "vulnerabilities", "fixed") == "pass"
        recomputed = _mr._safe_assessment_html(card)
        raw = _mr._safe_assessment_panel(card["safe_assessment"])
        assert recomputed != raw                                       # recompute changed the render
        assert "1 severe vulnerability exploited" not in recomputed    # stale raw label is gone


class TestUpgradeActionsName:
    """The Upgrade Actions row names the package the way every other display surface does: through
    _purl_name_version, which KEEPS the namespace and percent-decodes it. A hand-rolled
    last-path-segment split dropped npm scopes, so @nivo/core read "core" - ambiguous in a project
    that also holds @mui/material and @emotion/react (user 2026-08-05)."""

    def _pkg(self, purl):
        return {"purl": purl, "manifest_id": "m1", "provenance": "direct",
                "version_options": {"current": {"version": "0.72.0"}, "candidates": [
                    {"version": "0.99.0", "recommendation": "APPROVE", "resolves": ["GHSA-1"],
                     "introduces": [], "counts": {"resolved": 1},
                     "published": "2026-04-01T00:00:00+0000",
                     "diff": {"indicator_changes": {"added": [{"id": "BH1"}]}}}]}}

    def test_scoped_package_keeps_its_namespace(self, monkeypatch):
        monkeypatch.setattr(_mr, "_INTERACTIVE", True)
        html = _mr._actions_section([self._pkg("pkg:npm/%40nivo/core@0.72.0")])
        assert '<span class="rl-action-name">@nivo/core</span>' in html
        assert '<span class="rl-action-name">core</span>' not in html

    def test_unscoped_package_is_unchanged(self, monkeypatch):
        monkeypatch.setattr(_mr, "_INTERACTIVE", True)
        html = _mr._actions_section([self._pkg("pkg:npm/lodash@4.17.21")])
        assert '<span class="rl-action-name">lodash</span>' in html


class TestVirtualization:
    """Large-report virtualization: cards become inert <template>s mounted on demand by the windowing
    core, keeping the live DOM tiny. Gated on the rendered-card count so small reports are unchanged."""

    def _render(self):
        return _mr.render_report(_PLAN, _mr._load_policy_violations(_PLAN))

    def test_baked_below_threshold(self):
        # Default threshold (400) with the 1-package fixture -> no virtualization, cards live in #rl-pkgs.
        html = self._render()
        assert "window.RL_VIRT=false" in html
        assert '<template class="rl-card-tpl"' not in html            # no inert card templates
        assert '<div id="rl-vport">' not in html                     # no mount point
        assert '<section id="rl-pkgs"><div class="pkg-card' in html   # card is a live direct child

    def test_virt_above_threshold(self, monkeypatch):
        monkeypatch.setattr(_mr, "_VIRT_PKGS", 0)                      # force virtualization on the fixture
        html = self._render()
        assert "window.RL_VIRT=true" in html
        assert '<template class="rl-card-tpl"' in html
        assert '<section id="rl-pkgs"><div id="rl-vport"></div>' in html
        assert "data-h=" in html and "data-anchors=" in html
        # the card HTML stays verbatim INSIDE the template (string-level output preserved)
        assert re.search(r'<template class="rl-card-tpl"[^>]*>\s*<div class="pkg-card pkg-card-\w+"', html)

    def test_deck_core_and_hooks_present_only_needed(self, monkeypatch):
        monkeypatch.setattr(_mr, "_VIRT_PKGS", 0)
        html = self._render()
        for sym in ("window.RL_DECK", "RL_cardInit", "RL_CARD_INITS", "RL_vselApply",
                    "window.rlRevealRec", "_scopeOkRec", "planningMount", "findByAnchor"):
            assert sym in html, sym

    def test_per_card_inits_registered(self, monkeypatch):
        # Every load-time card-internal binding must register a per-mount callback, else the feature is
        # dead on virtualized cards (regression: the purl hover box was lost this way).
        monkeypatch.setattr(_mr, "_VIRT_PKGS", 0)
        html = self._render()
        for fn in ("_bindSafeOv", "_initPol", "_bindTree", "_initPrevChk", "_bindPurlTips"):
            assert f"RL_CARD_INITS.push({fn})" in html, fn
        assert "root.querySelectorAll('table.cve-table').forEach(makeSortable)" in html

    def test_deck_present_in_baked_too(self):
        # The Deck facade is always emitted (baked mode drives it over the live cards) so the rewired
        # filter/navigator/planning have a single code path.
        assert "window.RL_DECK" in self._render()

    def test_jump_match_is_encoding_insensitive(self):
        # Regression: a scoped-npm package's purl is stored %40-encoded on the card
        # (pkg:npm/%40babel/core@1), but a chat/codefix rl-pkg: link may carry the decoded form
        # (pkg:npm/@babel/core@1). RL_DECK.find must normalize (decode) BOTH sides before comparing,
        # or the jump silently fails with "not shown in this report". RL_purlDisp decodes for DISPLAY
        # only -- the MATCH path needs its own normalizer (normP), not the raw baseP comparison.
        html = self._render()
        assert "function normP(" in html                        # the encoding-insensitive matcher exists
        assert "decodeURIComponent" in html and "%40" in html   # it decodes, with a %40 fallback
        # find() must compare via normP, not the old raw baseP loop
        assert "normP(recs[i].purl)===n" in html
        assert "baseP(recs[i].purl)===b" not in html            # the encoding-sensitive comparison is gone

    def test_card_height_estimate_grows_with_content(self):
        base = _mr._card_height_est({})
        more_findings = _mr._card_height_est({"findings": [{}, {}, {}]})
        assert base >= 300                       # a real clean card, not a low floor (keeps jump offsets close)
        assert more_findings > base              # more findings -> taller card

    def test_anchors_survive_on_template(self, monkeypatch):
        monkeypatch.setattr(_mr, "_VIRT_PKGS", 0)
        html = self._render()
        # data-anchors carries the in-card anchor ids so a jump to a virtualized card can still find it
        m = re.search(r'data-anchors="([^"]+)"', html)
        assert m and m.group(1).strip()


# ---------------------------------------------------------------------------
# Actionability menu gating (SUGGESTED-FIX Steps 0 + 2)
# ---------------------------------------------------------------------------

_ACT_MID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def _act_plan(direct_level="direct", transitive_level="transitive"):
    """A two-package plan: a graph-root (direct) and a dependency (transitive), each stamped with a
    provenance level, so the rendered kebabs/cards carry data-rl-act."""
    def _pkg(purl, level, rec="REJECT"):
        return {
            "purl": purl, "manifest_id": _ACT_MID, "recommendation": rec, "effective_status": rec,
            "license": "MIT", "published": "2025-01-01T00:00:00+00:00", "report_url": "",
            "dependencies": [], "governance": [], "classifications": [], "overrides": [],
            "policy_violations": {}, "provenance": {"level": level, "reason": "test"},
            "findings": [{
                "id": "CVE-2099-1", "type": "vulnerability", "priority": 1, "label": "test cve",
                "assessment": {"status": "fail", "cvss": {"version": 3, "score": 7.5, "vector": None},
                               "exploit": ["EXISTS"], "reachability": {"state": "in_triage"}},
                "triage": None, "remediation": None, "investigation": None,
            }],
        }
    return {"analysis": {"report": {
        "project": "/work/p", "triaged_at": None, "remediated_at": None,
        "manifests": [{"id": _ACT_MID, "file": "requirements.txt", "report": "r.json",
                       "assessed_at": "2026-07-14T00:00:00+00:00"}]},
        "implementation": None,
        "packages": [_pkg("pkg:pypi/requests@2.33.1", direct_level),
                     _pkg("pkg:pypi/certifi@2024.1.1", transitive_level)]}}


class TestActionabilityMenus:
    def _render(self, plan):
        return _mr.render_report(plan, _mr._load_policy_violations(plan))

    def test_kebabs_carry_provenance_level(self):
        html = self._render(_act_plan())
        # The direct package's kebabs carry act=direct; the transitive one's carry act=transitive.
        assert 'data-rl-act="direct"' in html
        assert 'data-rl-act="transitive"' in html

    def test_card_root_carries_act(self):
        html = self._render(_act_plan())
        assert 'data-rl-act="transitive"' in html and 'data-rl-act="direct"' in html
        # both the live card root and (virtualization off here) the kebabs are stamped
        assert 'data-purl="pkg:pypi/certifi@2024.1.1" data-rl-act="transitive"' in html

    def test_empty_act_when_no_provenance(self):
        plan = _act_plan()
        for p in plan["analysis"]["packages"]:
            p.pop("provenance", None)
        html = self._render(plan)
        assert 'data-rl-act=""' in html          # fail-open: no level stamped -> empty attr

    def test_menuspec_does_not_hide_fix_for_transitive(self):
        # Consistent UX: Fix/Upgrade are NEVER hidden by provenance — the old menuSpec drop is gone.
        html = self._render(_act_plan())
        assert "['fix','upgrade','find-versions'].indexOf(it[0])<0" not in html
        assert "Fix/Upgrade are intentionally NOT hidden for transitive packages" in html

    def test_transitive_message_is_shared_and_clear(self):
        html = self._render(_act_plan())
        assert "var ACT_TRANSITIVE_MSG=" in html
        assert "Fix is not available for transitive dependencies" in html
        assert "Remediate the direct dependency that introduces it" in html

    def test_staged_task_problem_notifies_on_transitive_fix(self):
        # The button shows; acting on a transitive package surfaces the shared message (not silence).
        html = self._render(_act_plan())
        assert "function stagedTaskProblem(d,action){" in html
        assert "(action==='fix'||action==='upgrade'||action==='find-versions')&&d.act==='transitive'" in html
        assert "return ACT_TRANSITIVE_MSG;" in html

    def test_classify_never_routes_transitive_to_upgrade(self):
        # Auto-sort (automated staging) still avoids staging an impossible fix — that's routing, not a
        # hidden button, so it stays.
        html = self._render(_act_plan())
        assert "if(rec.act==='transitive') return {zone:'triage'};" in html

    def test_drop_handler_notifies_on_transitive(self):
        html = self._render(_act_plan())
        assert "(zone==='upgrade'||zone==='fix')&&d.act==='transitive'" in html
        assert "toast(ACT_TRANSITIVE_MSG,'err')" in html

    def test_dataof_reads_act(self):
        html = self._render(_act_plan())
        assert "act:btn.getAttribute('data-rl-act')||''" in html

    # --- Step 0 back-port canaries (find-versions plan-bar wiring + stagedTaskProblem) ---
    def test_find_versions_plan_bar_wiring(self):
        html = self._render(_act_plan())
        assert "'find-versions':window.RL_ICO.swap" in html          # TASK_ICON
        assert "'find-versions':'find versions'" in html             # ACT_LABEL
        assert "'find-versions':'Explored versions for'" in html     # SUMMARY_VERB
        assert ".rl-task-find-versions{color:var(--link);}" in html  # CSS
        assert "var order=['upgrade','find-versions','fix'" in html  # auto-sort order

    def test_staged_actions_list_includes_find_versions(self):
        html = self._render(_act_plan())
        assert "var STAGED_ACTIONS=['accept','triage','fix','upgrade','suppress','revert','find-versions'];" in html

    def test_no_th_downgrade_rule_backported(self):
        # Part 3 / delta a: the vendor's "TH findings cannot be downgraded" rule must NOT be in source.
        html = self._render(_act_plan())
        assert "TH findings cannot be downgraded" not in html

    def test_gear_editor_override_regex_accepts_th(self):
        # Part 3: the gear editor's client-side override-key validation accepts SQ and TH (not CVE).
        html = self._render(_act_plan())
        assert "/^(SQ|TH)\\d{3,6}$/i.test(id)" in html
        assert "/^SQ\\d{3,6}$/i.test(id)" not in html

    def test_not_applicable_status_rendered_amber(self):
        # Step 3: the plan bar renders a not_applicable resolution amber (advisory), settled, with note.
        html = self._render(_act_plan())
        assert "a.status==='not_applicable'" in html                 # pollTrack maps the bridge status
        assert "t.status='notapplicable'" in html
        assert "raw==='notapplicable'?'na'" in html                  # distinct chip state
        assert "\\u2014 not applicable" in html                      # status-line suffix
        assert ".rl-st-na .rl-ico{fill:var(--badge-warn-text)" in html  # amber, not red
        assert "raw==='done'||raw==='failed'||raw==='cancelled'||raw==='notapplicable'" in html  # counts as settled


# ---------------------------------------------------------------------------
# Card-only renderer — the `package-card` view (chat-package-card.md, this repo's part)
# ---------------------------------------------------------------------------

def _card_pkg(purl, findings=None, classifications=None, governance=None,
              safe_assessment=None, policy_violations=None, provenance=None, rec="APPROVE"):
    return {
        "purl": purl, "manifest_id": _ACT_MID, "recommendation": rec, "effective_status": rec,
        "license": "MIT", "published": "2025-01-01T00:00:00+00:00", "report_url": "",
        "dependencies": [], "governance": governance or [], "classifications": classifications or [],
        "overrides": [], "policy_violations": policy_violations or {},
        "safe_assessment": safe_assessment or {},
        "provenance": provenance, "findings": findings or [],
    }


def _card_plan(*pkgs):
    return {"analysis": {"report": {
        "project": "/work/p", "triaged_at": None, "remediated_at": None,
        "manifests": [{"id": _ACT_MID, "file": "requirements.txt", "report": "r.json",
                       "assessed_at": "2026-07-14T00:00:00+00:00"}]},
        "implementation": None, "packages": list(pkgs)}}


def _vuln(cve, score, exploit=None):
    return {"id": cve, "type": "vulnerability", "priority": 1, "label": "summary for " + cve,
            "assessment": {"status": "fail", "cvss": {"version": 3, "score": score, "vector": None},
                           "exploit": exploit or ["EXISTS"], "reachability": {"state": "in_triage"}},
            "triage": None, "remediation": None, "investigation": None}


def _card(plan, purl, theme="auto", interactive=False):
    return _mr.render_package_card(plan, {"schemaVersion": 1, "view": "package-card",
                                          "focus": {"purl": purl}, "theme": theme,
                                          "interactive": interactive})


class TestPackageCardRenderer:
    def test_no_findings_card(self):
        plan = _card_plan(_card_pkg("pkg:pypi/clean@1.0"))
        r = _card(plan, "pkg:pypi/clean@1.0")
        assert r["found"] is True
        assert r["resolved_purl"] == "pkg:pypi/clean@1.0"
        assert "pkg:pypi/clean@1.0" in r["html"]
        assert r["html"].startswith("<!DOCTYPE html>")

    def test_requested_purl_absent(self):
        plan = _card_plan(_card_pkg("pkg:pypi/other@1.0"))
        r = _card(plan, "pkg:pypi/ghost@9.9")
        assert r["found"] is False
        assert r["resolved_purl"] is None
        assert "Package not found" in r["html"]

    def test_base_purl_match_ignores_artifact(self):
        plan = _card_plan(_card_pkg("pkg:pypi/req@2.0?artifact=req-2.0-py3-none-any.whl"))
        r = _card(plan, "pkg:pypi/req@2.0")   # no artifact qualifier
        assert r["found"] is True
        assert r["resolved_purl"] == "pkg:pypi/req@2.0?artifact=req-2.0-py3-none-any.whl"

    def test_base_purl_match_is_encoding_insensitive(self):
        # The plan stores scoped-npm purls percent-encoded; a decoded request (the form a
        # chat may carry) must resolve the same card -- the Python side of the normP fix.
        plan = _card_plan(_card_pkg("pkg:npm/%40babel/core@7.0.0"))
        r = _card(plan, "pkg:npm/@babel/core@7.0.0")
        assert r["found"] is True
        assert r["resolved_purl"] == "pkg:npm/%40babel/core@7.0.0"
        tree = _mr.render_dependency_tree(plan, {"focus": {"purl": "pkg:npm/@babel/core@7.0.0"}})
        assert tree["found"] is True
        assert tree["resolved_purl"] == "pkg:npm/%40babel/core@7.0.0"

    def test_vulnerability_bands_render(self):
        plan = _card_plan(_card_pkg("pkg:pypi/vulnpkg@1.0", rec="REJECT",
                                    findings=[_vuln("CVE-2099-1", 9.8), _vuln("CVE-2099-2", 4.3)]))
        r = _card(plan, "pkg:pypi/vulnpkg@1.0")
        assert "CVE-2099-1" in r["html"] and "CVE-2099-2" in r["html"]
        assert "cve-table" in r["html"]

    def test_malware_card_renders_and_is_flagged(self):
        mal = _card_pkg(
            "pkg:npm/evil@0.1.0", rec="REJECT",
            classifications=[{"result": "Trojan.SupplyChain", "status": "Malicious",
                              "hashes": {"sha256": "abc"}}],
            findings=[{"id": "SQ30109", "type": "threats", "priority": 0, "label": "malware",
                       "assessment": {"status": "fail", "cvss": None, "exploit": [],
                                      "reachability": None},
                       "triage": None, "remediation": None, "investigation": None}])
        r = _card(_card_plan(mal), "pkg:npm/evil@0.1.0")
        assert r["found"] is True
        assert "pkg:npm/evil@0.1.0" in r["html"]

    def test_missing_optional_fields_ok(self):
        # A sparse package (no published/report_url/provenance) must still render.
        pkg = {"purl": "pkg:pypi/sparse@1.0", "manifest_id": _ACT_MID, "recommendation": "APPROVE",
               "effective_status": "APPROVE", "findings": []}
        r = _card(_card_plan(pkg), "pkg:pypi/sparse@1.0")
        assert r["found"] is True and "pkg:pypi/sparse@1.0" in r["html"]

    def test_dark_and_light_themes(self):
        plan = _card_plan(_card_pkg("pkg:pypi/x@1.0"))
        assert 'data-theme="dark"' in _card(plan, "pkg:pypi/x@1.0", theme="dark")["html"]
        assert 'data-theme="light"' in _card(plan, "pkg:pypi/x@1.0", theme="light")["html"]
        # auto carries the OS/sessionStorage detect script
        assert 'prefers-color-scheme:dark' in _card(plan, "pkg:pypi/x@1.0", theme="auto")["html"]

    def test_non_interactive_strips_controls(self):
        pkg = _card_pkg("pkg:pypi/vulnpkg@1.0", rec="REJECT",
                        findings=[_vuln("CVE-2099-1", 9.8)])
        pkg["version_options"] = {
            "current": {"version": "1.0"},
            "candidates": [{"role": "patch", "version": "1.0.1"}],
        }
        plan = _card_plan(pkg)
        html = _card(plan, "pkg:pypi/vulnpkg@1.0")["html"]
        # No action menus, no report-level controls, no bridge/plan-bar JS. Show-in-tree is
        # NOT report-level anymore: the card shell ships the dep-tree modal, so the link stays.
        assert 'class="rl-kebab"' not in html
        assert "rl-ask-pkg" not in html
        assert "pkg-tree-btn" in html
        assert "pkg-drag-surface" not in html
        assert "rl-cve-check" not in html and "rl-cve-all" not in html
        assert "RL_BRIDGE_PORT" not in html
        assert "rl-bar-exec" not in html          # plan bar
        assert 'id="summary"' not in html          # dashboard
        assert 'class="rl-sprite"' in html          # local definitions for icon <use> references
        assert "spectra-package-card-link" in html  # report links are delegated to the embedding host
        assert 'class="rl-kebab pkg-version-kebab"' not in html  # no inert upgrade action in a static card
        assert 'class="pkg-vsel-static"' in html                  # current version stays informative
        assert 'class="pkg-vsel-trigger"' not in html             # candidates cannot open a dead dropdown
        assert '<div class="pkg-vsel-menu"' not in html

    def test_interactive_true_keeps_kebabs(self):
        # interactive:true is an explicit opt-in — the same canonical card, with its kebabs back.
        plan = _card_plan(_card_pkg("pkg:pypi/vulnpkg@1.0", rec="REJECT",
                                    findings=[_vuln("CVE-2099-1", 9.8)]))
        html = _card(plan, "pkg:pypi/vulnpkg@1.0", interactive=True)["html"]
        assert 'class="rl-kebab"' in html

    def test_canonical_path_parity_with_full_report(self):
        # The card-only output and the full report render the SAME card (one _pkg_card path): a
        # distinctive finding marker appears in both.
        plan = _card_plan(_card_pkg("pkg:pypi/vulnpkg@1.0", rec="REJECT",
                                    findings=[_vuln("CVE-2099-1", 9.8)]))
        card_html = _card(plan, "pkg:pypi/vulnpkg@1.0")["html"]
        full_html = _mr.render_report(plan, _mr._load_policy_violations(plan))
        assert "CVE-2099-1" in card_html and "CVE-2099-1" in full_html
        assert "pkg-card" in card_html and "pkg-card" in full_html

    def test_interactive_flag_restored_after_card(self):
        # A card render sets _INTERACTIVE False in a finally-restore; a following full report must be
        # interactive again (module-global hygiene).
        plan = _card_plan(_card_pkg("pkg:pypi/vulnpkg@1.0", rec="REJECT",
                                    findings=[_vuln("CVE-2099-1", 9.8)]))
        _card(plan, "pkg:pypi/vulnpkg@1.0")                       # sets it False, restores in finally
        full = _mr.render_report(plan, _mr._load_policy_violations(plan))
        assert 'class="rl-kebab"' in full
        assert _mr._INTERACTIVE is True

    def test_height_estimate_scales_with_findings(self):
        plan = _card_plan(_card_pkg("pkg:pypi/vulnpkg@1.0", rec="REJECT",
                                    findings=[_vuln("CVE-2099-1", 9.8), _vuln("CVE-2099-2", 5.0)]))
        r = _card(plan, "pkg:pypi/vulnpkg@1.0")
        assert r["height_estimate"] == 360 + 50 * 2


class TestActionabilityGateCoverage:
    """Every staging entry point must carry `act` so the transitive show+notify gate fires (Fable
    review findings 2 & 3: chat-staged and the version-apply wrench previously bypassed it)."""

    def _render(self, plan):
        return _mr.render_report(plan, _mr._load_policy_violations(plan))

    def test_chat_staged_actions_carry_act(self):
        html = self._render(_act_plan())
        assert "function actForPurl(purl){" in html                 # DOM/template act lookup
        assert "act:actForPurl(s.purl)" in html                     # stageFromEnvelope threads it

    def test_vsel_apply_carries_act(self):
        html = self._render(_act_plan())
        # vselApply stages an upgrade with the card's provenance level (so a transitive apply is refused)
        assert "act:card.getAttribute('data-rl-act')||''" in html


class TestCardRendererFixes:
    """Fable review follow-ups on the card-only mode (findings 4 & 6)."""

    def test_interactive_ships_kebab_css_static_does_not(self):
        plan = _card_plan(_card_pkg("pkg:pypi/vulnpkg@1.0", rec="REJECT",
                                    findings=[_vuln("CVE-2099-1", 9.8)]))
        static = _card(plan, "pkg:pypi/vulnpkg@1.0", interactive=False)["html"]
        inter  = _card(plan, "pkg:pypi/vulnpkg@1.0", interactive=True)["html"]
        assert ".rl-kebab{" not in static      # kebab CSS (in _BRIDGE_CSS) omitted from the static card
        assert ".rl-kebab{" in inter           # shipped when interactive so the emitted kebabs are styled

    def test_drift_siblings_render_in_card(self):
        # Two versions of one package in the plan -> the card's version switcher lists the sibling.
        plan = _card_plan(_card_pkg("pkg:pypi/dup@1.0"), _card_pkg("pkg:pypi/dup@2.0"))
        html = _card(plan, "pkg:pypi/dup@1.0")["html"]
        assert "2.0" in html                   # the coexisting sibling version surfaces (drift row)

    def test_unknown_project_does_not_crash(self):
        # project "Unknown" with no manifest file -> project_root falls back to None, card still renders.
        plan = _card_plan(_card_pkg("pkg:pypi/x@1.0", rec="REJECT", findings=[_vuln("CVE-2099-1", 9.8)]))
        plan["analysis"]["report"]["project"] = "Unknown"
        plan["analysis"]["report"]["manifests"][0]["file"] = "unknown"
        r = _card(plan, "pkg:pypi/x@1.0")
        assert r["found"] is True and "pkg:pypi/x@1.0" in r["html"]


# ---------------------------------------------------------------------------
# Dependency-tree surfaces — the card's inline panel and the standalone
# `dependency-tree` view, both driven by the shared RL_DT core.
# ---------------------------------------------------------------------------

class TestDependencyTreeSurfaces:
    def _linked_plan(self, child_rec="APPROVE"):
        parent = _card_pkg("pkg:pypi/parent@1.0")
        parent["dependencies"] = ["pkg:pypi/child@2.0"]
        child = _card_pkg("pkg:pypi/child@2.0", rec=child_rec)
        return _card_plan(parent, child)

    def test_card_page_ships_the_report_dep_tree_modal(self):
        html = _card(self._linked_plan(), "pkg:pypi/parent@1.0")["html"]
        # The card keeps its own "Show in tree" link, and the shell ships the SAME modal the
        # report opens: markup, the shared RL_DT core, the modal wiring, and the scoped data.
        assert "pkg-tree-btn" in html and "Show in tree" in html
        assert 'id="dt-modal"' in html
        assert "window.RL_DT=" in html and "window.__dt=" in html and "window.RL_ICO=" in html
        assert "RL_DT.render(container" in html
        # Anchors are pre-stripped from the embed data: no deck to navigate in a single card.
        assert '"card": false' in html
        # The embed grows its iframe while the modal is open (rl-dt-modal lifecycle event).
        assert "rl-dt-modal" in html
        # The non-interactive shell recreates the header column layout the bridge CSS
        # normally provides, so the links column sits beside the header, not under it.
        assert "body.rl-card-only .pkg-header-main{display:flex" in html
        assert "body.rl-card-only .pkg-drag-zone{flex:1" in html

    def test_standalone_dependency_tree_view(self):
        r = _mr.render_dependency_tree(self._linked_plan(child_rec="REJECT"),
                                       {"schemaVersion": 1, "view": "dependency-tree",
                                        "focus": {"purl": "pkg:pypi/parent@1.0"}, "theme": "dark"})
        assert r["view"] == "dependency-tree" and r["found"] is True
        assert r["resolved_purl"] == "pkg:pypi/parent@1.0"
        html = r["html"]
        assert 'class="dt-standalone"' in html
        assert "Rejected only" in html and "Who uses this" in html
        assert "window.RL_DT=" in html and "window.__dtView=" in html
        assert 'data-theme="dark"' in html
        assert r["height_estimate"] >= 180

    def test_standalone_tree_not_found(self):
        r = _mr.render_dependency_tree(_card_plan(_card_pkg("pkg:pypi/x@1.0")),
                                       {"focus": {"purl": "pkg:pypi/ghost@9.9"}})
        assert r["found"] is False and r["resolved_purl"] is None
        assert "was found in this scan" in r["html"]

    def test_full_report_ships_shared_core_and_modal(self):
        plan = _card_plan(_card_pkg("pkg:pypi/x@1.0"))
        html = _mr.render_report(plan, _mr._load_policy_violations(plan))
        assert "window.RL_DT=" in html            # the shared core
        assert 'id="dt-modal"' in html            # the modal chrome
        assert "RL_DT.render(container" in html   # the modal delegates to the core


class TestImplementationTestBadge:
    """The Test-suite badge is a verdict about EXECUTED tests: Failed wins outright, Passed
    requires at least one executed test, and zero executed tests renders the warn-tinted
    "Not run" state instead of claiming a green pass the suite never earned."""

    def _plan(self, passed, failed, notes=""):
        return {"analysis": {"report": {
            "project": "/work/p", "triaged_at": None, "remediated_at": None,
            "manifests": [{"id": _ACT_MID, "file": "requirements.txt", "report": "r.json",
                           "assessed_at": "2026-07-14T00:00:00+00:00"}]},
            "implementation": {
                "files_changed": [{"path": "requirements.txt", "change": "pinned certifi>=2024.7.4"}],
                "test_results": {"suite": "pytest", "passed": passed, "failed": failed, "notes": notes},
            },
            "packages": []}}

    def _render(self, plan):
        return _mr.render_report(plan, _mr._load_policy_violations(plan))

    def test_failed_always_wins(self):
        html = self._render(self._plan(3, 2))
        assert 'badge badge-fail' in html
        assert "Failed" in html

    def test_passed_requires_an_executed_test(self):
        html = self._render(self._plan(5, 0))
        assert 'badge badge-pass' in html
        assert "Passed" in html

    def test_zero_executed_tests_is_not_a_verdict(self):
        html = self._render(self._plan(0, 0, notes="Not run: command policy rejected execution."))
        assert 'badge badge-warn' in html
        assert "Not run" in html
        assert 'badge badge-pass' not in html
        assert "command policy rejected execution" in html


# ---------------------------------------------------------------------------
# _manifest_rel_label — every manifest surface (dropdown, cards, dep tree) shows
# the path relative to the scan folder (e.g. `frontend/package.json`) so a
# monorepo's same-basename manifests are distinguishable, falling back to the
# basename when unresolvable. Labels always use forward slashes, matching every
# other relativized path in the report, and a relative stored path is used
# as-is -- NEVER resolved against the process CWD.
# ---------------------------------------------------------------------------

import os as _os


class TestManifestRelLabel:
    def _root(self):
        return _os.path.abspath(_os.path.join(_os.sep, "work", "proj"))

    def _join(self, *parts):
        return _os.path.join(self._root(), *parts)

    def test_nested_manifest_is_relative_to_scan_folder(self):
        assert _mr._manifest_rel_label(self._join("frontend", "package.json"), self._root()) \
            == "frontend/package.json"

    def test_root_manifest_is_bare_basename(self):
        assert _mr._manifest_rel_label(self._join("package.json"), self._root()) == "package.json"

    def test_deep_nested_manifest(self):
        assert _mr._manifest_rel_label(self._join("a", "b", "poetry.lock"), self._root()) \
            == "a/b/poetry.lock"

    def test_label_uses_forward_slashes_on_every_platform(self):
        # The report's other relativized paths (`_rel_site`, investigation callouts) are
        # as_posix; a Windows-run report must not mix `frontend\package.json` into them.
        label = _mr._manifest_rel_label(self._join("frontend", "package.json"), self._root())
        assert "\\" not in label

    def test_relative_stored_path_is_the_label_verbatim(self, tmp_path, monkeypatch):
        # plan.py stores `--manifest` verbatim, so a relative value is a documented input and
        # ALREADY the desired label. Resolving it against the CWD is the bug this pins: from a
        # subdirectory of the project the old code produced a nonexistent
        # `sub/frontend/package.json`; from outside the project it collapsed to the ambiguous
        # bare basename. The CWD must not matter at all.
        inside = tmp_path / "proj" / "sub"
        inside.mkdir(parents=True)
        monkeypatch.chdir(inside)
        assert _mr._manifest_rel_label("frontend/package.json", str(tmp_path / "proj")) \
            == "frontend/package.json"
        monkeypatch.chdir(tmp_path)  # outside the project root entirely
        assert _mr._manifest_rel_label("frontend/package.json", str(tmp_path / "proj")) \
            == "frontend/package.json"

    def test_relative_path_is_normalized_not_resolved(self):
        assert _mr._manifest_rel_label("./frontend/package.json", self._root()) \
            == "frontend/package.json"

    def test_relative_path_escaping_the_root_falls_back_to_basename(self):
        assert _mr._manifest_rel_label("../elsewhere/package.json", self._root()) == "package.json"

    def test_no_project_root_falls_back_to_basename(self):
        assert _mr._manifest_rel_label(self._join("frontend", "package.json"), None) == "package.json"

    def test_path_escaping_scan_folder_falls_back_to_basename(self):
        outside = _os.path.abspath(_os.path.join(_os.sep, "elsewhere", "package.json"))
        assert _mr._manifest_rel_label(outside, self._root()) == "package.json"

    def test_empty_and_unknown(self):
        assert _mr._manifest_rel_label("", self._root()) == "(unknown)"
        assert _mr._manifest_rel_label("unknown", self._root()) == "unknown"


class TestPackagesHeadingDropdown:
    def _manifests(self):
        root = _os.path.abspath(_os.path.join(_os.sep, "work", "proj"))
        return root, [
            {"id": "m1", "file": _os.path.join(root, "frontend", "package.json")},
            {"id": "m2", "file": _os.path.join(root, "backend", "package.json")},
        ]

    def test_dropdown_options_are_relative_paths(self):
        root, manifests = self._manifests()
        html = _mr._packages_heading(manifests, root)
        assert 'id="manifest-filter"' in html
        assert "frontend/package.json" in html
        assert "backend/package.json" in html
        # both basenames are identical -> the relative path is what disambiguates them
        assert "All manifests" in html

    def test_dropdown_label_is_html_escaped(self):
        root = _os.path.abspath(_os.path.join(_os.sep, "work", "proj"))
        manifests = [
            {"id": "m1", "file": _os.path.join(root, "a<b>", "package.json")},
            {"id": "m2", "file": _os.path.join(root, "backend", "package.json")},
        ]
        html = _mr._packages_heading(manifests, root)
        assert "a&lt;b&gt;/package.json" in html
        assert "a<b>/package.json" not in html

    def test_single_manifest_has_no_dropdown(self):
        root, manifests = self._manifests()
        html = _mr._packages_heading(manifests[:1], root)
        assert "manifest-filter" not in html

    def test_colliding_fallback_labels_take_their_parent_directory(self):
        # A manifest OUTSIDE the scan folder falls back to its bare basename, which can
        # collide with the root manifest's label -- two identical <option> texts telling the
        # user nothing. Colliding labels each take their parent directory instead.
        root = _os.path.abspath(_os.path.join(_os.sep, "work", "proj"))
        manifests = [
            {"id": "m1", "file": _os.path.join(root, "package.json")},
            {"id": "m2", "file": _os.path.abspath(_os.path.join(_os.sep, "elsewhere", "package.json"))},
        ]
        labels = _mr._manifest_label_map(manifests, root)
        assert labels["m1"] == "proj/package.json"
        assert labels["m2"] == "elsewhere/package.json"
        assert len(set(labels.values())) == 2
        html = _mr._packages_heading(manifests, root)
        assert "proj/package.json" in html and "elsewhere/package.json" in html

    def test_distinct_relative_labels_are_untouched_by_the_collision_guard(self):
        root, manifests = self._manifests()
        labels = _mr._manifest_label_map(manifests, root)
        assert labels == {"m1": "frontend/package.json", "m2": "backend/package.json"}


# ---------------------------------------------------------------------------
# artifact-selection target: the global chip + the per-package miss marker
# ---------------------------------------------------------------------------

_TGT_MID = "33333333-3333-3333-3333-333333333333"


def _tgt_plan(target=None, miss=None):
    """Minimal renderable plan with an optional recipe target and target_miss stamp."""
    pkg = {
        "manifest_id": _TGT_MID, "purl": "pkg:pypi/requests@2.33.1",
        "recommendation": "APPROVE", "effective_status": "APPROVE", "license": "Apache-2.0",
        "published": "2026-01-01T00:00:00+00:00", "removed": False, "quarantined": False,
        "report_url": "", "dependencies": [], "governance": [], "classifications": [],
        "overrides": [], "safe_assessment": {}, "policy_violations": {}, "indicators": [],
        "version_options": None, "op_risk": None, "provenance": {"level": "direct", "reason": ""},
        # An OPEN finding is required: the ⓘ rides in the packages-table filter bar, and that bar
        # (package count included) is omitted entirely when nothing is flagged.
        "findings": [{"id": "CVE-2026-0001", "type": "vulnerability", "priority": 1,
                      "label": "test", "assessment": {"status": "fail",
                                                      "cvss": {"version": 3, "score": 7.5, "vector": None},
                                                      "exploit": []},
                      "triage": None, "remediation": None, "investigation": None}],
    }
    pkg["recommendation"] = "REJECT"
    pkg["effective_status"] = "REJECT"
    if miss is not None:
        pkg["target_miss"] = miss
    recipe = {"check_deps": "release", "transitive_depth": None}
    if target is not None:
        recipe["target"] = target
    return {"analysis": {
        "report": {"project": "/work/p", "triaged_at": None, "remediated_at": None,
                   "manifests": [{"id": _TGT_MID, "file": "requirements.txt", "report": "r.json",
                                  "assessed_at": "2026-07-28T00:00:00+00:00"}]},
        "implementation": None, "recipe": recipe, "packages": [pkg]}}


class TestScanInfoTip:
    """Scan provenance is an ⓘ beside the PACKAGE COUNT, not a chip in the pipeline header: it
    describes the package list, not a pipeline stage."""

    def _render(self, plan):
        return _mr.render_report(plan, _mr._load_policy_violations(plan))

    def test_nothing_without_a_target(self):
        # An untargeted plan renders exactly as before this feature.
        assert 'class="warn-info scan-info"' not in self._render(_tgt_plan())

    def test_lives_next_to_the_package_count_not_the_header(self):
        html = self._render(_tgt_plan({"python": "3.12", "os": "linux", "arch": "x86_64",
                                       "libc": "glibc", "source": "detected"}))
        assert 'id="pkg-count"></span><span class="warn-info scan-info"' in html
        assert "pl-target" not in html                   # the old header chip is gone entirely

    def test_tip_names_platform_and_python(self):
        html = self._render(_tgt_plan({"python": "3.12", "os": "linux", "arch": "x86_64",
                                       "libc": "glibc", "source": "detected"}))
        assert "Scanned for linux/x86_64/glibc" in html and "Python 3.12" in html

    def test_detected_target_cites_its_evidence(self):
        html = self._render(_tgt_plan({"python": "3.12", "os": "linux", "arch": "x86_64",
                                       "source": "detected", "evidence": "Dockerfile"}))
        assert "Detected from Dockerfile" in html

    def test_fallback_target_says_the_project_stated_none(self):
        # This machine's platform is a guess about the project -- it must not read as a stated fact.
        html = self._render(_tgt_plan({"python": "3.12", "os": "windows", "arch": "x86_64",
                                       "source": "fallback"}))
        assert "The project states no platform" in html

    def test_tip_gives_no_cli_instructions(self):
        # The user asks the agent to change the target and it runs the command -- a hover box is not
        # the place to teach CLI verbs.
        html = self._render(_tgt_plan({"python": "3.12", "os": "windows", "arch": "x86_64",
                                       "source": "fallback"}, miss=True))
        tip = html.split('class="warn-info scan-info" data-tip="')[1].split('"')[0]
        for noise in ("set-target", "plan.py", "rl-protect"):
            assert noise not in tip, f"tooltip should not mention {noise}"

    def test_tip_names_the_off_target_packages(self):
        # NOT "marked on their cards": an off-target package can be APPROVE, and the default
        # "All issues" filter hides approved cards -- so the marker may be off screen. Name them.
        html = self._render(_tgt_plan({"python": "3.12", "os": "linux", "arch": "x86_64"}, miss=True))
        assert "1 package was assessed on a different artifact: requests." in html
        # No claim about what the registry offers -- the report never lists the candidates.
        assert "no matching distribution" not in html and "marked on their cards" not in html

    def test_long_miss_list_is_capped(self):
        plan = _tgt_plan({"python": "3.12", "os": "linux", "arch": "x86_64"}, miss=True)
        base = plan["analysis"]["packages"][0]
        plan["analysis"]["packages"] = [
            {**base, "purl": f"pkg:pypi/pkg{i}@1.0", "target_miss": True} for i in range(9)]
        tip = self._render(plan).split('class="warn-info scan-info" data-tip="')[1].split('"')[0]
        assert "9 packages were assessed on a different artifact" in tip
        assert "and 3 more." in tip                     # 6 named, 3 summarised

    def test_libc_version_floor_is_trimmed_in_the_label(self):
        html = self._render(_tgt_plan({"python": "3.12", "os": "linux", "arch": "x86_64",
                                       "libc": "glibc:2.34", "source": "user"}))
        assert "Scanned for linux/x86_64/glibc " in html and "glibc:2.34" not in html


class TestTargetMissMarker:
    """The miss is a property of the PURL (the absent `artifact=` qualifier), so it is flagged on the
    purl itself -- amber underline + a row in the purl tooltip -- not as a badge in the meta line."""

    def _render(self, plan):
        return _mr.render_report(plan, _mr._load_policy_violations(plan))

    def test_purl_note_quotes_the_assessed_artifact(self):
        plan = _tgt_plan({"python": "3.12", "os": "linux", "arch": "x86_64"}, miss=True)
        plan["analysis"]["packages"][0]["artifact"] = "requests-2.33.1-py3-none-any.whl"
        html = self._render(plan)
        assert "assessed requests-2.33.1-py3-none-any.whl" in html
        assert "does not match the scan target (linux/x86_64" in html

    def test_purl_note_survives_a_plan_with_no_artifact_recorded(self):
        # Pre-upgrade plans have no artifact column; the note degrades instead of vanishing.
        html = self._render(_tgt_plan({"python": "3.12", "os": "linux", "arch": "x86_64"}, miss=True))
        note = html.split('data-tmiss="')[1].split('"')[0]
        assert note.startswith("does not match the scan target")   # no invented filename

    def test_wrong_os_build_is_called_out(self):
        # The strongest case: a linux wheel under a windows target usually means the package has no
        # build for the target platform at all -- phrased as a possibility, since we cannot see the
        # candidate list to prove it.
        plan = _tgt_plan({"python": "3.12", "os": "windows", "arch": "x86_64"}, miss=True)
        plan["analysis"]["packages"][0]["artifact"] = "uvloop-0.22.1-cp314-manylinux_2_17_x86_64.whl"
        html = self._render(plan)
        assert "That is a linux build" in html and "may have no windows distribution" in html

    def test_sdist_makes_no_os_claim(self):
        # An sdist is platform-agnostic -- there is nothing to contradict, so no OS sentence.
        plan = _tgt_plan({"python": "3.12", "os": "windows", "arch": "x86_64"}, miss=True)
        plan["analysis"]["packages"][0]["artifact"] = "PyYAML-5.3.1.tar.gz"
        html = self._render(plan)
        assert "assessed PyYAML-5.3.1.tar.gz" in html and "build, so this package" not in html

    def test_no_flag_when_the_target_was_honoured(self):
        html = self._render(_tgt_plan({"python": "3.12", "os": "linux", "arch": "x86_64"}, miss=False))
        assert 'data-tmiss="1"' not in html      # CSS/JS always ship the name; the ATTR must not

    def test_no_flag_without_a_target(self):
        assert 'data-tmiss="1"' not in self._render(_tgt_plan(miss=None))

    def test_no_standalone_badge_in_the_meta_line(self):
        # The old execution was a loud amber pill floating in the card meta line, far from the purl.
        html = self._render(_tgt_plan({"python": "3.12", "os": "linux", "arch": "x86_64"}, miss=True))
        assert "pkg-tmiss" not in html and "Off-target artifact" not in html

    def test_tooltip_explains_that_cves_are_unaffected(self):
        # The distinction that keeps this from reading as "these findings are wrong".
        html = self._render(_tgt_plan({"python": "3.12", "os": "linux", "arch": "x86_64"}, miss=True))
        assert "CVEs are unaffected" in html


# ---------------------------------------------------------------------------
# Scan diff (report-native diff mode, --diff-baseline)
# ---------------------------------------------------------------------------

def _cap_row(manifest, purl, fid, status="WARN", severity=None, summary="captured finding",
             category="vuln"):
    base = purl.split("?")[0].rsplit("@", 1)[0]
    return {"manifest": manifest, "purl": purl, "id": fid, "category": category,
            "severity": severity, "summary": summary, "status": status,
            "key": f"{manifest}|{base}|{fid}"}


class TestScanDiff:
    """The report-native diff mode: THE APP PICKS, THE REPORT SHOWS. One baseline per
    document; no flag = byte-identical output; annotations in owned voices only
    (approved proposals/report-diff-mode.html)."""

    MANIFEST = "requirements.txt"
    REQUESTS = "pkg:pypi/requests@2.33.1"
    UAPARSER = "pkg:npm/ua-parser-js@0.7.29"

    def _current_rows(self):
        """The fixture plan's own finding rows in capture shape (an identical baseline)."""
        return [
            _cap_row(self.MANIFEST, self.REQUESTS, "CVE-2024-39689", status="WARN"),
            _cap_row(self.MANIFEST, self.UAPARSER, "SQ30109", status="REJECT", category="malware"),
        ]

    def _render(self, plan=None, baseline=None, meta=None):
        plan = plan or json.loads(json.dumps(_PLAN))
        return _mr.render_report(plan, _mr._load_policy_violations(plan),
                                 diff_baseline=baseline,
                                 diff_meta=meta or {"completedAt": "2026-05-01T02:00:00+02:00"})

    # ---- the byte-identity pin: the safety net for the whole feature ----

    def test_no_flag_render_is_byte_identical_and_diff_free(self):
        plain_before = self._render(baseline=None, meta=None)
        diffed = self._render(baseline=self._current_rows())
        plain_after = self._render(baseline=None, meta=None)
        # A diff render between two plain renders leaves NO residue (the _DIFF global clears).
        assert plain_before == plain_after
        # No diff CHROME in a plain render. (The shared filter pipeline consults
        # window.__diffScope defensively in every render -- that mention is the pipeline,
        # not chrome; the OBJECT is only ever created by the diff JS block.)
        for marker in ("rl-diffbar", "rl-diff-css", "rl-diff-js", "rl-diff-new",
                       "rl-diff-quiet", "rl-diff-resolved", "rl-diff-removed",
                       "rl-diff-flip", "rl-diff-backface", "rl-flipped",
                       "window.__diffScope={"):
            assert marker not in plain_before
        assert "rl-diffbar" in diffed

    def test_findings_empty_state(self):
        """The approved Findings empty state (variant A, proposals/report-findings-empty-state
        .html): one hidden cause-free shell inside #rl-pkgs, revealed by the ONE pipeline's
        _syncDeckEmpty when every card hides; the diff render bakes the changed/ghost counts
        the state reads; both cause voices ship in the always-on JS (the filter-composition
        case exists without a diff)."""
        plain = self._render(baseline=None, meta=None)
        # The id is the JS hook AND the class is the recipe root - the first cut shipped
        # id-only markup beside class-keyed CSS and rendered unstyled (user screenshot
        # 2026-07-31); the shell string binds both so they can never diverge again.
        shell = ('<div id="rl-deck-empty" class="rl-deck-empty" hidden>'
                 '<p class="rl-de-t"></p><p class="rl-de-d"></p></div>')
        assert plain.count(shell) == 1
        pkgs_at = plain.index('<section id="rl-pkgs">')
        assert pkgs_at < plain.index(shell) < plain.index('</section>', pkgs_at)
        assert '.rl-deck-empty{' in plain and '.rl-deck-empty .rl-de-act{' in plain
        # The recipes carry the approved quiet-centered anatomy and the link-voiced action
        # (never the UA button box the unstyled cut showed).
        assert re.search(r'\.rl-deck-empty\{[^}]*text-align:center\}', plain)
        assert re.search(r'\.rl-deck-empty \.rl-de-act\{[^}]*background:none[^}]*text-decoration:underline', plain)
        assert 'function _syncDeckEmpty' in plain and '_syncDeckEmpty(cardsVisible,mid);' in plain
        # Both cause voices: the diff's AFFIRMATIVE zero-change reading, and the named-reducer
        # sentence for filter compositions.
        assert "t.textContent='No changes between these scans'" in plain
        assert "t.textContent='No packages match this view'" in plain
        # Guards: any visible card, any ghost (removals the pipeline never hides), or a
        # zero-package document keep the block hidden. Ghosts are read via the __diffScope
        # consultation the pipeline already makes - never a diff class name in a plain
        # render (the no-flag marker test above pins that).
        assert 'if(cardsVisible>0||(ds&&ds.ghosts)||!total){ box.hidden=true; return; }' in plain
        # The diff render bakes the counts the empty state reads.
        diffed = self._render(baseline=self._current_rows())
        assert 'window.__diffScope={on:true,changedTotal:D.anchors.length,ghosts:D.ghosts||0,' in diffed
        assert '"ghosts":' in diffed

    # ---- classification matrix (per version-independent key) ----

    def test_classification_matrix(self):
        plan = json.loads(json.dumps(_PLAN))
        baseline = [
            # same key, status moved -> retriaged
            _cap_row(self.MANIFEST, self.REQUESTS, "CVE-2024-39689", status="REJECT"),
            # key only in baseline, package survives -> resolved (ghost row)
            _cap_row(self.MANIFEST, self.REQUESTS, "CVE-2020-0001", status="REJECT",
                     severity="critical", summary="an old resolved CVE"),
            # every key of this purl-base gone -> removed package
            _cap_row(self.MANIFEST, "pkg:pypi/leftpad@1.0.0", "CVE-2020-0002", status="REJECT",
                     summary="finding on a removed package"),
        ]
        diff = _mr.compute_scan_diff(plan, baseline, {"completedAt": "2026-05-01T02:00:00+02:00"})
        assert f"{self.MANIFEST}|pkg:pypi/requests|CVE-2024-39689" in diff["retriaged"]
        assert f"{self.MANIFEST}|pkg:pypi/requests|CVE-2020-0001" not in diff["new"]
        assert (self.MANIFEST, "pkg:pypi/requests") in diff["resolved_by_pkg"]
        assert (self.MANIFEST, "pkg:pypi/leftpad") in diff["removed_pkg"]
        # ua-parser-js is absent from the baseline -> a NEW package; its finding is new too.
        assert (self.MANIFEST, "pkg:npm/ua-parser-js") in diff["new_pkg"]
        assert f"{self.MANIFEST}|pkg:npm/ua-parser-js|SQ30109" in diff["new"]
        assert diff["added_n"] == 1 and diff["resolved_n"] == 2

    def test_diff_nav_walks_only_visible_anchors_and_bar_overhangs(self):
        diffed = self._render(baseline=self._current_rows())
        # Navigation covers only the anchors the user can SEE: deck records expose
        # rec.hidden after every setVisible pass, live elements expose el.hidden - the
        # default All-issues filter hides clean packages, and stepping into a hidden
        # card read as a dead arrow (user 2026-07-30). The counter re-syncs on filter
        # activity and once at load (never idling on the baked total).
        assert "function visAnchors()" in diffed
        assert "if(!rec.hidden) out.push(id)" in diffed
        assert "if(el&&!el.hidden) out.push(id)" in diffed
        assert "function syncCount()" in diffed
        assert ".assess-seg-btn,#rl-diff-showall" in diffed
        # The FIRST count is DEFERRED past the synchronous inits + deck layout: an inline
        # read ran before the filter pipeline hid the clean changed cards, so it saw the
        # baked total and only the first arrow corrected it (user 2026-07-30).
        assert "syncCount(); requestAnimationFrame(syncCount);" in diffed
        assert "window.addEventListener('load',function(){requestAnimationFrame(syncCount);});" in diffed
        # The bar overhangs the content column slightly (-14px inside the .report
        # container's 16px side padding - wider than the header, never a horizontal
        # scrollbar) with the elevated shadow: it reads ON TOP of the report.
        assert "margin:0 -14px 14px" in diffed
        assert "box-shadow:0 2px 8px var(--shadow-md)" in diffed

    def test_diff_baseline_moment_prefers_the_scan_clock(self):
        plan = json.loads(json.dumps(_PLAN))
        # The bar's "vs" operand and the before-card head speak the baseline's SCAN
        # moment (scannedAt = the plan's assessed_at at capture) - the same clock as the
        # current operand's assessed_at and the app's picker; completedAt (the capture
        # moment, minutes later) is only the fallback for pre-field captures.
        both = _mr.compute_scan_diff(plan, [], {"scannedAt": "2026-05-01T01:55:00+02:00",
                                                "completedAt": "2026-05-01T02:00:00+02:00"})
        assert both["baseline_at"] == "2026-05-01T01:55:00+02:00"
        legacy = _mr.compute_scan_diff(plan, [], {"completedAt": "2026-05-01T02:00:00+02:00"})
        assert legacy["baseline_at"] == "2026-05-01T02:00:00+02:00"

    def test_severity_move_requires_both_sides_recorded(self):
        plan = json.loads(json.dumps(_PLAN))
        # The fixture's requests CVE derives severity "high" (triage-less side would be null).
        # Baseline null severity + same status -> NOT retriaged (missing data, not a move);
        # baseline recorded severity that differs -> a real retriage.
        base_null = [
            _cap_row(self.MANIFEST, self.REQUESTS, "CVE-2024-39689", status="WARN", severity=None),
            _cap_row(self.MANIFEST, self.UAPARSER, "SQ30109", status="REJECT"),
        ]
        diff = _mr.compute_scan_diff(plan, base_null, {})
        assert not diff["retriaged"] and (self.MANIFEST, "pkg:pypi/requests") not in diff["changed"]
        base_moved = [
            _cap_row(self.MANIFEST, self.REQUESTS, "CVE-2024-39689", status="WARN", severity="critical"),
            _cap_row(self.MANIFEST, self.UAPARSER, "SQ30109", status="REJECT"),
        ]
        # Baseline recorded "critical" but the current side has NO triage CVSS -> still
        # missing data on one side, still not a retriage.
        diff = _mr.compute_scan_diff(plan, base_moved, {})
        assert not diff["retriaged"]
        # Both sides recorded and different -> a real severity retriage.
        plan["analysis"]["packages"][0]["findings"][0]["triage"]["cvss"] = {"score": 7.5}
        diff = _mr.compute_scan_diff(plan, base_moved, {})
        assert f"{self.MANIFEST}|pkg:pypi/requests|CVE-2024-39689" in diff["retriaged"]

    def test_upgrade_same_findings_counts_as_changed(self):
        plan = json.loads(json.dumps(_PLAN))
        baseline = [
            _cap_row(self.MANIFEST, "pkg:pypi/requests@2.30.0", "CVE-2024-39689", status="WARN"),
            _cap_row(self.MANIFEST, self.UAPARSER, "SQ30109", status="REJECT"),
        ]
        diff = _mr.compute_scan_diff(plan, baseline, {})
        # Version moved (2.30.0 -> 2.33.1), findings identical: changed, but no chip classes.
        assert (self.MANIFEST, "pkg:pypi/requests") in diff["changed"]
        assert not diff["new"] and not diff["retriaged"] and not diff["resolved_by_pkg"]

    # ---- the bar: placement, clusters, voices ----

    def test_bar_placement_and_anatomy(self):
        html = self._render(baseline=[
            _cap_row(self.MANIFEST, self.REQUESTS, "CVE-2024-39689", status="WARN"),
            _cap_row(self.MANIFEST, self.UAPARSER, "SQ30109", status="REJECT"),
            _cap_row(self.MANIFEST, self.REQUESTS, "CVE-2020-0001", summary="resolved one"),
        ])
        # Directly after the report header band, before the pipeline strip and the risk hero
        # (markup order, not raw index -- the base CSS mentions .risk-hero long before the body).
        assert re.search(r'<div class="report-header">.*?<div class="rl-diffbar"', html, re.S)
        bar = re.search(r'<div class="rl-diffbar".*?</span>\s*</div>', html, re.S).group(0)
        assert html.index('<div class="rl-diffbar"') < html.index('<div class="risk-hero')
        # Four clusters split by hairlines; the title; the STATIC comparison identity.
        assert bar.count('db-sep') == 2 and 'db-nav' in bar
        assert '<span class="db-title">Scan diff</span>' in bar
        # DATE VOICE: absolute moments, middot-split, on both sides of "vs".
        assert re.search(r'\d{4}-\d{2}-\d{2} &middot; \d{2}:\d{2} vs <b>2026-05-01 &middot; 02:00</b>', bar)
        # DELTA VOICE: the shipped slash pair, judgmental colours (+0 dim here, -1 green).
        assert '<span class="dim">+0</span>' in bar and '&minus;1</span>' in bar
        assert '<span class="dim">/</span>' in bar and 'findings' in bar
        # Scope + Show all + change navigation.
        assert re.search(r'\d+ of \d+ packages changed &middot; \d+ unchanged hidden', bar)
        assert 'id="rl-diff-showall"' in bar and 'id="rl-diff-prev"' in bar and 'id="rl-diff-next"' in bar

    # ---- one annotation assertion per category (owned voices only) ----

    def test_cve_row_new_chip(self):
        html = self._render(baseline=[
            _cap_row(self.MANIFEST, self.UAPARSER, "SQ30109", status="REJECT"),
            _cap_row(self.MANIFEST, self.REQUESTS, "CVE-1999-0000", summary="keeps requests non-new"),
        ])
        assert re.search(r'cve-summary">[^<]*Certifi[^<]*<span class="rl-diff-new">New</span>', html)

    def _baseline_retriaged(self):
        return [
            _cap_row(self.MANIFEST, self.REQUESTS, "CVE-2024-39689", status="REJECT"),
            _cap_row(self.MANIFEST, self.UAPARSER, "SQ30109", status="REJECT"),
        ]

    def test_cve_row_retriaged_quiets_cvss(self):
        html = self._render(baseline=self._baseline_retriaged())
        row = re.search(r'<tr class="sev-h cve-row rl-diff-retriaged">.*?</tr>', html, re.S).group(0)
        # The chip SAYS the move (baseline REJECT -> current WARN), never a bare "Retriaged".
        assert '<span class="rl-diff-quiet">Retriaged &middot; REJECT &rarr; WARN</span>' in row
        assert 'rl-diff-new' not in row

    def test_cve_ghost_row_from_capture(self):
        baseline = [
            _cap_row(self.MANIFEST, self.REQUESTS, "CVE-2024-39689", status="WARN"),
            _cap_row(self.MANIFEST, self.REQUESTS, "CVE-2020-0001", status="REJECT",
                     severity="critical", summary="an old resolved CVE"),
            _cap_row(self.MANIFEST, self.UAPARSER, "SQ30109", status="REJECT"),
        ]
        html = self._render(baseline=baseline)
        ghost = re.search(r'<tr class="sev-c cve-row rl-diff-resolved">.*?</tr>', html, re.S).group(0)
        assert "CVE-2020-0001" in ghost and "an old resolved CVE" in ghost
        assert '<span class="rl-diff-quiet">Resolved</span>' in ghost
        # FULL ROW ANATOMY (user 2026-07-30: "checkboxes and chevrons" - the ghost row
        # aligns with its live neighbours): the checkbox is DISABLED (a resolved finding
        # can never be staged - the box keeps the column rhythm), never a live target.
        assert '<input type="checkbox" class="rl-cve-check" disabled' in ghost
        assert "data-rl-target" not in ghost
        # WITHOUT baseline package data there is nothing to expand: no chevron, no detail
        # (the CSS still names the ghost-note class - the markup is what must be absent).
        assert "cve-toggle" not in ghost
        assert '<div class="cvd-row-body rl-diff-ghostnote">' not in html
        # WITH the baseline capture's full finding dict the chevron renders and expands
        # the REAL detail row - the finding AS IT WAS, led by the labeled "Resolved"
        # provenance row in the detail's own label/body grammar (user 2026-07-31; the
        # earlier floating uppercase ghost-note read as a stray section header).
        baseline_packages = json.loads(json.dumps(_PLAN))["analysis"]["packages"]
        old_dict = json.loads(json.dumps(baseline_packages[0]["findings"][0]))
        old_dict["id"] = "CVE-2020-0001"
        old_dict["label"] = "an old resolved CVE"
        baseline_packages[0]["findings"].append(old_dict)
        plan = json.loads(json.dumps(_PLAN))
        html2 = _mr.render_report(plan, _mr._load_policy_violations(plan),
                                  diff_baseline=baseline,
                                  diff_meta={"completedAt": "2026-05-01T02:00:00+02:00", "report": True},
                                  diff_baseline_packages=baseline_packages)
        ghost2 = re.search(r'<tr class="sev-c cve-row rl-diff-resolved">.*?</tr>', html2, re.S).group(0)
        assert '<span class="cve-toggle">' in ghost2
        after = html2[html2.index(ghost2) + len(ghost2):]
        detail = re.match(r'<tr class="sev-c cve-detail-row" hidden>.*?</tr>', after, re.S)
        assert detail is not None
        assert ('<div class="cvd-row"><div class="cvd-row-label">Resolved</div>'
                '<div class="cvd-row-body rl-diff-ghostnote">No longer present in the '
                'current scan; details below are from the baseline capture.</div></div>'
                ) in detail.group(0)

    def test_policy_row_new_chip_and_ghost(self):
        plan = json.loads(json.dumps(_PLAN))
        # Give the SQ code a findings-capture identity on the current side.
        plan["analysis"]["packages"][0]["findings"].append({
            "id": "SQ31104", "type": "policy", "priority": 5,
            "label": "Detected presence of critical severity vulnerabilities.",
            "assessment": {"status": "fail", "cvss": None, "exploit": []},
            "triage": None, "remediation": None, "investigation": None,
        })
        html = self._render(plan, baseline=[
            _cap_row(self.MANIFEST, self.REQUESTS, "CVE-2024-39689", status="WARN"),
            _cap_row(self.MANIFEST, self.UAPARSER, "SQ30109", status="REJECT"),
            _cap_row(self.MANIFEST, self.REQUESTS, "SQ14125", status="REJECT",
                     summary="Detected presence of unsafe loading."),
        ])
        # SQ31104 arrived since the baseline -> New chip after the description text.
        assert re.search(r'critical severity vulnerabilities\.<span class="rl-diff-new">New</span>', html)
        # SQ14125 left since the baseline and is NOT rendered live -> policy ghost row.
        pghost = re.search(r'<tr class="rl-diff-resolved">.*?</tr>', html, re.S).group(0)
        assert "SQ14125" in pghost and '<span class="rl-diff-quiet">Resolved</span>' in pghost
        assert 'class="pol-row' not in pghost   # ghosts are outside the status filter

    def test_policy_ghost_skips_codes_still_rendered_live(self):
        html = self._render(baseline=[
            _cap_row(self.MANIFEST, self.REQUESTS, "CVE-2024-39689", status="WARN"),
            _cap_row(self.MANIFEST, self.UAPARSER, "SQ30109", status="REJECT"),
            # SQ31104 is in the baseline capture; the card still renders it live (fixture
            # policy_violations) -- ghosting it would duplicate a visible row.
            _cap_row(self.MANIFEST, self.REQUESTS, "SQ31104", status="REJECT",
                     summary="Detected presence of critical severity vulnerabilities."),
        ])
        plain = json.loads(json.dumps(_PLAN))
        assert html.count("SQ31104") == _mr.render_report(
            plain, _mr._load_policy_violations(plain)).count("SQ31104")

    def test_malware_callout_new_chip_on_existing_package(self):
        html = self._render(baseline=[
            _cap_row(self.MANIFEST, self.REQUESTS, "CVE-2024-39689", status="WARN"),
            # ua-parser-js existed at the baseline (so not a new package) WITHOUT the threat.
            _cap_row(self.MANIFEST, self.UAPARSER, "CVE-1999-0001", summary="pre-existing"),
        ])
        assert re.search(r'<strong>Malware</strong><span class="rl-diff-new">New</span>', html)

    def test_new_package_chip_rides_the_card_head_not_rows(self):
        html = self._render(baseline=[
            _cap_row(self.MANIFEST, self.REQUESTS, "CVE-2024-39689", status="WARN"),
        ])
        # ua-parser-js is wholly new: the chip sits in the h3 beside the badge...
        head = re.search(r'<h3>.*?ua-parser-js.*?</h3>', html, re.S).group(0)
        assert '<span class="rl-diff-new">New</span>' in head
        # ...and its finding rows carry NO row chips (they are new WITH the card).
        assert '<strong>Malware</strong><span' not in html

    def test_removed_package_ghost_head(self):
        html = self._render(baseline=self._current_rows() + [
            _cap_row(self.MANIFEST, "pkg:pypi/leftpad@1.0.0", "CVE-2020-0002",
                     status="REJECT", summary="finding on a removed package"),
        ])
        ghost = re.search(r'<div class="pkg-card rl-diff-removed rl-diff-changed".*?rl-diff-removed-copy.*?</div>',
                          html, re.S).group(0)
        assert "leftpad" in ghost and '<span class="rl-diff-quiet">Removed</span>' in ghost
        assert 'badge-fail">REJECT' in ghost
        assert "Facts from the previous scan" in html
        # Head only: no version switcher, no card body surfaces.
        assert "pkg-card-body" not in ghost and "rl-cve-block" not in ghost
        # The "Was in <manifest> at the baseline scan" sentence is ONE inline flex item
        # (the .dc-line span), so the <code> is not a direct flex child of .dep-chain -
        # a bare chip blockifies and centres off the prose baseline, and the container
        # gap widens every word (user 2026-07-30). The code chip lives INSIDE dc-line.
        line = re.search(r'<span class="dc-line">(.*?)</span>\s*</span>', ghost, re.S).group(1)
        assert line.startswith("Was in ") and line.rstrip().endswith("at the baseline scan")
        assert "<code>" in line

    def test_previous_card_flips_from_baseline_data(self):
        meta = {"completedAt": "2026-05-01T02:00:00+02:00",
                "runId": "20260501T020000-aaaaaaaa", "report": True}
        baseline = [
            _cap_row(self.MANIFEST, self.REQUESTS, "CVE-2024-39689", status="REJECT"),
            _cap_row(self.MANIFEST, self.UAPARSER, "SQ30109", status="REJECT"),
        ]
        # The baseline PACKAGE DATA: the fixture's own packages with the requests card in its
        # previous (REJECT) state - the before-card renders from DATA through the real card
        # renderer, never from scraped markup.
        baseline_packages = json.loads(json.dumps(_PLAN))["analysis"]["packages"]
        baseline_packages[0]["effective_status"] = "REJECT"
        baseline_packages[0]["recommendation"] = "REJECT"
        plan = json.loads(json.dumps(_PLAN))
        html = _mr.render_report(plan, _mr._load_policy_violations(plan),
                                 diff_baseline=baseline, diff_meta=meta,
                                 diff_baseline_packages=baseline_packages)
        # The changed card's WINDOW (its start to the next top-level card marker) carries
        # THE FLIP (user-directed 2026-07-30): the trigger is the LAST item of the
        # right-hand links column (after Show in tree - the CSS pins it to the column's
        # bottom), and the back face follows the card body; the embedded root never
        # matches the card marker.
        start = html.index('<div class="pkg-card pkg-card-warn rl-diff-changed"')
        # The Findings empty-state shell (#rl-deck-empty) is section chrome trailing the
        # cards, never card content - it bounds the window like the next card marker does.
        bounds = [i for i in (html.find('<div class="pkg-card ', start + 10),
                              html.find('<div id="rl-deck-empty"', start),
                              html.find('</section>', start)) if i != -1]
        window = html[start:min(bounds)]
        assert '<button class="pkg-link rl-diff-flip" aria-pressed="false"' in window
        assert ' Previous scan</button>' in window
        assert window.index('Show in tree') < window.index('rl-diff-flip')
        assert '<div class="rl-diff-backface">' in window
        panel = window[window.index('<div class="rl-diff-backface"'):]
        # The back face: absolute date voice + the read-only marker; the body is the
        # BASELINE card: old REJECT tint, read-only (no checkboxes), root neutralized
        # (never .pkg-card / data-purl / data-manifest - invisible to the Deck and the
        # filter pipeline), every id stripped, and no diff chips of its own.
        assert "Previous scan &middot; 2026-05-01 &middot; 02:00 &middot; read-only" in panel
        # The identity strip is CENTERED across the back face (user 2026-07-30).
        assert re.search(r'\.rl-diff-prevhead\{[^}]*text-align:center\}', html)
        assert 'class="rl-diff-prevroot pkg-card-reject' in panel
        root_tag = panel[panel.index('<div class="rl-diff-prevroot'):]
        root_tag = root_tag[:root_tag.index('>')]
        assert ' data-prev-purl="' in root_tag and ' data-prev-manifest="' in root_tag
        assert ' data-purl="' not in root_tag and ' data-manifest="' not in root_tag
        # Nothing Deck-collectable and no id collisions anywhere in the embedded card
        # (inner purl-tip/tree-button data attributes are fine - the Deck and the filter
        # pipeline key on the `.pkg-card` root, which no longer exists here).
        assert '<div class="pkg-card ' not in panel
        assert ' id="' not in panel
        assert "rl-cve-check" not in panel and "rl-diff-new" not in panel
        # The flip-back lives INSIDE the embedded card's OWN links column - the exact
        # corner the front trigger occupies, so the control never moves through a flip
        # (user 2026-07-30: "current scan is below the card?" - never below the frame).
        links_at = panel.index('<div class="pkg-header-links">')
        links_col = panel[links_at:panel.index('</div>', links_at)]
        assert 'aria-pressed="true"' in links_col and ' Current scan</button>' in links_col
        # Flip mechanics ship with the render: bottom-pinned trigger, face-swap recipes,
        # the half-turn motion with its reduced-motion escape, the delegated listener,
        # and navigation landing FRONT (unflip before reveal/flash).
        assert '.pkg-header-links .rl-diff-flip{margin-top:auto' in html
        assert '.pkg-card.rl-flipped>.rl-diff-backface{display:block}' in html
        assert '.pkg-card.rl-flipped>:not(.rl-diff-backface){display:none}' in html
        assert 'prefers-reduced-motion' in html and 'rl-flip-mid' in html
        assert "e.target.closest('.rl-diff-flip')" in html
        assert "classList.remove('rl-flipped','rl-flip-anim','rl-flip-mid')" in html
        # The retired header-toggle + inline-panel anatomy never returns.
        assert "rl-diff-prevtoggle" not in html and "rl-diff-prevpanel" not in html
        # A NEW package gets no flip; no baseline data = no flip anywhere.
        solo = [_cap_row(self.MANIFEST, self.REQUESTS, "CVE-2024-39689", status="REJECT")]
        html_new = _mr.render_report(json.loads(json.dumps(_PLAN)), {},
                                     diff_baseline=solo, diff_meta=meta,
                                     diff_baseline_packages=[baseline_packages[0]])
        ua_start = html_new.index('data-purl="pkg:npm/ua-parser-js')
        assert "rl-diff-flip" not in html_new[ua_start:ua_start + 4000]
        no_data = self._render(baseline=baseline, meta=meta)
        # No baseline data -> no flip TRIGGERS or back faces (the diff CSS/JS still name
        # the classes - the markup is what must be absent).
        assert '<button class="pkg-link rl-diff-flip"' not in no_data
        assert '<div class="rl-diff-backface"' not in no_data

    def test_removed_ghost_carries_the_previous_card_flip(self):
        # ua-parser-js exists in the baseline data but not in the current plan -> the ghost
        # head flips to its previous card (the only card it has). The ghost wears the SAME
        # right-hand links column as a changed card - the trigger rides that hairline rail
        # in the header, never a loose foot at the card's bottom edge (user 2026-07-30:
        # "I like the ghost look, but not the placement of the card flip button").
        baseline_packages = json.loads(json.dumps(_PLAN))["analysis"]["packages"]
        plan = json.loads(json.dumps(_PLAN))
        plan["analysis"]["packages"] = [plan["analysis"]["packages"][0]]
        html = _mr.render_report(plan, _mr._load_policy_violations(plan),
                                 diff_baseline=self._current_rows(),
                                 diff_meta={"completedAt": "2026-05-01T02:00:00+02:00", "report": True},
                                 diff_baseline_packages=baseline_packages)
        ghost = html[html.index('<div class="pkg-card rl-diff-removed rl-diff-changed"'):]
        head = ghost[:ghost.index('rl-diff-removed-copy')]
        links_at = head.index('<div class="pkg-header-links">')
        links_col = head[links_at:head.index('</div>', links_at)]
        assert '<button class="pkg-link rl-diff-flip" aria-pressed="false"' in links_col
        assert ' Previous scan</button>' in links_col
        copy = ghost[ghost.index('rl-diff-removed-copy'):ghost.index('</div>', ghost.index('rl-diff-removed-copy'))]
        assert 'rl-diff-flip' not in copy
        assert 'rl-flip-foot' not in ghost
        # The lone trigger drops the column's separator hairline.
        assert '.pkg-card.rl-diff-removed .pkg-header-links .rl-diff-flip{border-top:0' in html
        assert '<div class="rl-diff-backface">' in ghost
        panel = ghost[ghost.index('<div class="rl-diff-backface"'):]
        assert "ua-parser-js" in panel and 'class="rl-diff-prevroot pkg-card-reject' in panel

    def test_removed_ghost_before_card_pins_the_removed_version(self):
        # The baseline held TWO versions of ONE base: a pinned idna@3.4 WITH a finding and
        # a transitive idna@3.18 that is CLEAN. idna@3.4 is removed; idna@3.18 survives. The
        # ghost's before-card must render idna@3.4 (its finding), NOT the base-key survivor
        # idna@3.18 (user 2026-07-30: "2 recorded findings" over a clean idna@3.18 card).
        src = json.loads(json.dumps(_PLAN))["analysis"]["packages"][0]
        def _idna(version, findings, status):
            p = json.loads(json.dumps(src))
            p["purl"] = f"pkg:pypi/idna@{version}"
            p["recommendation"] = status
            p["effective_status"] = status
            p["policy_violations"] = {}
            p["findings"] = findings
            return p
        removed = _idna("3.4", src["findings"], "REJECT")     # the removed pin, WITH its finding
        survivor = _idna("3.18", [], "APPROVE")               # the clean transitive survivor
        # Baseline packages list the survivor FIRST so a base-key last-wins would pick 3.4
        # and a first-wins would pick 3.18 - only the exact-version index is correct here.
        baseline_packages = [survivor, removed]
        # Current plan has NEITHER idna finding -> idna base reads removed; keep requests live.
        plan = json.loads(json.dumps(_PLAN))
        baseline_rows = self._current_rows() + [
            _cap_row(self.MANIFEST, "pkg:pypi/idna@3.4", "CVE-2024-39689", status="REJECT"),
        ]
        html = _mr.render_report(plan, _mr._load_policy_violations(plan),
                                 diff_baseline=baseline_rows,
                                 diff_meta={"completedAt": "2026-05-01T02:00:00+02:00", "report": True},
                                 diff_baseline_packages=baseline_packages)
        ghost = html[html.index('<div class="pkg-card rl-diff-removed rl-diff-changed"'):]
        assert "idna@3.4" in ghost   # the ghost head is the removed version
        panel = ghost[ghost.index('<div class="rl-diff-backface"'):ghost.index('<div class="rl-diff-backface"') + 8000]
        # The before-card is the REMOVED version with its finding, never the clean survivor.
        assert "idna@3.4" in panel and "idna@3.18" not in panel
        assert "CVE-2024-39689" in panel

    # ---- scoping + navigation plumbing ----

    def test_scope_classes_and_nav_payload(self):
        html = self._render(baseline=self._baseline_retriaged())
        # requests is changed (retriaged) -> rl-diff-changed; ua-parser-js is unchanged -> not.
        assert re.search(r'pkg-card pkg-card-warn rl-diff-changed"[^>]*\n?[^>]*data-purl="pkg:pypi/requests', html)
        assert not re.search(r'rl-diff-changed"[^>]*data-purl="pkg:npm/ua-parser-js', html)
        # The nav payload lists the changed card's anchor; the JS wires scope + Show all.
        payload = re.search(r'var D=(\{.*?\});', html).group(1)
        anchors = json.loads(payload)["anchors"]
        assert any("requests" in a for a in anchors) and len(anchors) == 1
        assert "window.__diffScope" in html and 'id="rl-diff-js"' in html
        assert "__rlApplyFilters" in html
        # LIVE-deck contract (regression: an 83-package report renders live cards, and live
        # deck records carry anchors:'' -- the anchors-only predicate hid EVERY card and the
        # nav arrows walked invisible targets; user screenshots 2026-07-29): the predicate's
        # authority is the element's own baked class whenever the record has an element, with
        # anchors serving only inert template records.
        assert "rec.el.classList.contains('rl-diff-changed')" in html

    def test_virt_templates_carry_annotations(self, monkeypatch):
        monkeypatch.setattr(_mr, "_VIRT_PKGS", 1)   # force the virtualized deck
        html = self._render(baseline=self._baseline_retriaged())
        tpl = re.search(r'<template class="rl-card-tpl"[^>]*data-purl="pkg:pypi/requests[^>]*>.*?</template>',
                        html, re.S).group(0)
        # The annotation survives the Deck: baked INSIDE the inert template's card HTML.
        assert "rl-diff-retriaged" in tpl and "rl-diff-quiet" in tpl
        assert "rl-diff-changed" in tpl
