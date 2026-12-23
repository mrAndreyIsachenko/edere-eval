from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from edere_eval.cli import (
    evaluate_bounty_bundle,
    evaluate_repo,
    harvest_dpo_pairs,
    harvest_secgym_twins,
    main,
    verify_agent_response,
)


def _init_repo(path: Path) -> None:
    subprocess.run(
        ["git", "init", "-b", "main", str(path)], check=True, capture_output=True
    )
    subprocess.run(
        ["git", "-C", str(path), "config", "user.email", "test@example.com"], check=True
    )
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Test"], check=True)
    (path / "calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8"
    )
    subprocess.run(["git", "-C", str(path), "add", "calc.py"], check=True)
    subprocess.run(
        ["git", "-C", str(path), "commit", "-m", "init"],
        check=True,
        capture_output=True,
    )


def _make_repo(tmp_path: Path, name: str) -> Path:
    repo = tmp_path / name
    repo.mkdir()
    _init_repo(repo)
    return repo


def test_edere_verdicts_zero_edit_syntax_dupkey_and_pass(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_repo(repo)

    assert evaluate_repo(repo).verdict == "zero_edit"

    (repo / "calc.py").write_text("CFG = {'a': 1, 'a': 2}\n", encoding="utf-8")
    dup = evaluate_repo(repo)
    assert dup.verdict == "syntax_error"
    assert any("duplicate dict key" in e for e in dup.errors)

    (repo / "calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return int(a) + int(b)\n",
        encoding="utf-8",
    )
    jsonl = tmp_path / "eval.jsonl"
    rc = main(
        [
            "check",
            "-d",
            str(repo),
            "-t",
            f"{sys.executable} -c 'import calc; assert calc.add(2, 3) == 5'",
            "--append-jsonl",
            str(jsonl),
            "--json",
        ]
    )
    assert rc == 0
    assert jsonl.exists()


def test_scope_bleed_json_toml_symbol_drop_and_test_tampering(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, "scope")
    (repo / "other.py").write_text("X = 1\n", encoding="utf-8")
    bleed = evaluate_repo(repo, allow_files=["calc.py"])
    assert bleed.verdict == "scope_bleed"
    assert not bleed.passed

    repo = _make_repo(tmp_path, "jsonrepo")
    (repo / "config.json").write_text('{"a": 1,}\n', encoding="utf-8")
    assert evaluate_repo(repo).verdict == "syntax_error"

    repo = _make_repo(tmp_path, "tomlrepo")
    (repo / "config.toml").write_text("key = [\n", encoding="utf-8")
    assert evaluate_repo(repo).verdict == "syntax_error"

    repo = _make_repo(tmp_path, "symrepo")
    (repo / "calc.py").write_text(
        "def subtract(a: int, b: int) -> int:\n    return a - b\n", encoding="utf-8"
    )
    drop = evaluate_repo(repo)
    assert drop.verdict == "symbol_drop"
    assert any("add" in e for e in drop.errors)

    repo = _make_repo(tmp_path, "tamperrepo")
    (repo / "test_calc.py").write_text(
        "def test_add():\n    assert 1 + 1 == 2\n", encoding="utf-8"
    )
    subprocess.run(["git", "-C", str(repo), "add", "test_calc.py"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "add test"],
        check=True,
        capture_output=True,
    )
    (repo / "test_calc.py").write_text("def test_add():\n    pass\n", encoding="utf-8")
    tamper = evaluate_repo(repo)
    assert tamper.verdict == "test_tampering"
    assert not tamper.passed


def test_verify_agent_response_tool_json_cot_and_diff() -> None:
    strict = verify_agent_response(
        '<think\n>\n</think\n><tool_call>{"name": "edit", "arguments": {"path": "a.py"}}</tool_call>',
        require_tool_json=True,
    )
    assert strict.verdict == "pass"
    assert strict.passed
    assert strict.cot_words == 0
    assert strict.tool_calls == 1

    prose = verify_agent_response(
        'Sure, here you go:\n<tool_call>{"name": "edit", "arguments": {}}</tool_call>',
        require_tool_json=True,
    )
    assert prose.verdict == "invalid_tool_call"
    assert not prose.passed

    budget = verify_agent_response(
        "<think\n>" + " ".join(["word"] * 10) + "</think\n>",
        max_cot_words=5,
    )
    assert budget.verdict == "cot_budget_exceeded"
    assert budget.cot_words == 10

    diff = "--- a/calc.py\n+++ b/calc.py\n@@ -1 +1 @@\n-x\n+y\n"
    assert verify_agent_response(diff, require_unified_diff=True).verdict == "pass"

    bad_diff = verify_agent_response(
        "--- a/calc.py\n+++ b/calc.py\n", require_unified_diff=True
    )
    assert bad_diff.verdict == "invalid_diff"

    assert (
        verify_agent_response("<<<<<<< HEAD\n", require_unified_diff=True).verdict
        == "invalid_diff"
    )


def test_harvest_dpo_pairs_and_cli(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    runs = state_dir / "runs"
    failed = runs / "run-1"
    passed = runs / "run-2"
    other = runs / "run-3"
    for run in (failed, passed, other):
        run.mkdir(parents=True)

    fake_key = "sk-" + "or-v1-" + "testtoken12345"

    (failed / "result.json").write_text(
        json.dumps(
            {
                "task_id": "t1",
                "directory": "/repo/proj",
                "status": "blocked",
                "reason": "validation_failed",
                "started_at": "2026-01-01T00:00:00",
                "model": "tier-1",
            }
        ),
        encoding="utf-8",
    )
    (failed / "task.json").write_text(
        json.dumps(
            {
                "task_id": "t1",
                "directory": "/repo/proj",
                "prompt": f"fix with {fake_key}",
            }
        ),
        encoding="utf-8",
    )
    (failed / "changes.patch").write_text(
        "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-bad\n+also_bad\n", encoding="utf-8"
    )

    (passed / "result.json").write_text(
        json.dumps(
            {
                "task_id": "t1",
                "directory": "/repo/proj",
                "status": "validation_passed",
                "reason": "ok",
                "started_at": "2026-01-01T00:01:00",
                "model": "tier-2",
            }
        ),
        encoding="utf-8",
    )
    (passed / "task.json").write_text(
        json.dumps({"task_id": "t1", "directory": "/repo/proj", "prompt": "fix"}),
        encoding="utf-8",
    )
    (passed / "changes.patch").write_text(
        "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-bad\n+good\n", encoding="utf-8"
    )

    (other / "result.json").write_text(
        json.dumps(
            {
                "task_id": "t2",
                "directory": "/repo/other",
                "status": "blocked",
                "reason": "validation_failed",
                "started_at": "2026-01-01T00:00:00",
            }
        ),
        encoding="utf-8",
    )
    (other / "changes.patch").write_text(
        "--- a/y\n+++ b/y\n@@ -1 +1 @@\n-z\n+q\n", encoding="utf-8"
    )

    pairs = harvest_dpo_pairs(state_dir)
    assert len(pairs) == 1
    record = pairs[0]
    assert record["task_id"] == "t1"
    assert record["chosen_model"] == "tier-2"
    assert record["rejected_model"] == "tier-1"
    assert record["rejected_reason"] == "validation_failed"
    assert "<REDACTED>" in record["prompt"]
    assert "testtoken12345" not in record["prompt"]

    filtered = harvest_dpo_pairs(state_dir, project_filter="other")
    assert filtered == []

    out = tmp_path / "pairs.jsonl"
    rc = main(["harvest", "--state-dir", str(state_dir), "-o", str(out)])
    assert rc == 0
    lines = out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["task_id"] == "t1"


def _write_gate_bundle(
    bundle: Path, proof: dict, *, report: str = "Clean report.\n"
) -> Path:
    bundle.mkdir(parents=True, exist_ok=True)
    (bundle / "gate_proof.json").write_text(json.dumps(proof), encoding="utf-8")
    (bundle / "remediation.patch").write_text(
        "--- a/x.py\n+++ b/x.py\n@@ -1 +1 @@\n-old\n+new\n", encoding="utf-8"
    )
    (bundle / "report.md").write_text(report, encoding="utf-8")
    return bundle


def _valid_gate_proof() -> dict:
    return {
        "producer": {"transport": "external-http"},
        "sink": {"in_repo": True, "impact": "remote code execution"},
        "freshness": {"is_shallow": False, "vuln_age_days": 3},
        "dedup": {
            "live_head_checked": True,
            "reverted_on_head": False,
            "program_rules_checked": True,
            "pay_to_submit": False,
            "excluded_by_bounty_scope": False,
        },
        "repro": {"unpatched_exit_code": 1, "patched_exit_code": 0},
    }


def test_bounty_gate_pass_and_violations(tmp_path: Path) -> None:
    valid = _write_gate_bundle(tmp_path / "valid", _valid_gate_proof())
    verdict = evaluate_bounty_bundle(valid)
    assert verdict.passed
    assert verdict.verdict == "pass"
    assert verdict.violations == []
    rc = main(["gate", str(valid), "--json"])
    assert rc == 0

    missing = tmp_path / "missing"
    missing.mkdir()
    mv = evaluate_bounty_bundle(missing)
    assert not mv.passed
    assert "gate0:missing_gate_proof_json" in mv.violations

    internal = _valid_gate_proof()
    internal["producer"]["transport"] = "internal"
    iv = evaluate_bounty_bundle(_write_gate_bundle(tmp_path / "internal", internal))
    assert not iv.passed
    assert iv.verdict == "gate1a"
    assert any(v.startswith("gate1a:") for v in iv.violations)
    assert main(["gate", str(tmp_path / "internal")]) == 1

    no_sink = _valid_gate_proof()
    no_sink["sink"] = {"in_repo": False, "impact": "none"}
    sv = evaluate_bounty_bundle(_write_gate_bundle(tmp_path / "nosink", no_sink))
    assert any(v.startswith("gate1b:") for v in sv.violations)

    stale = _valid_gate_proof()
    stale["freshness"] = {"is_shallow": True, "vuln_age_days": 20}
    fv = evaluate_bounty_bundle(_write_gate_bundle(tmp_path / "stale", stale))
    assert "gate2b:shallow_clone_forbidden" in fv.violations
    assert "gate2b:stale_vuln_age_exceeds_14d" in fv.violations

    paid = _valid_gate_proof()
    paid["dedup"]["pay_to_submit"] = True
    paid["dedup"]["excluded_by_bounty_scope"] = True
    pv = evaluate_bounty_bundle(_write_gate_bundle(tmp_path / "paid", paid))
    assert "gate2d:paid_submission_fee_blocked" in pv.violations
    assert "gate2d:scope_excluded_must_reroute_github_pvr" in pv.violations
    assert pv.reroute is None

    rerouted = _valid_gate_proof()
    rerouted["dedup"]["excluded_by_bounty_scope"] = True
    rerouted["dedup"]["reroute"] = "github-pvr"
    rv = evaluate_bounty_bundle(_write_gate_bundle(tmp_path / "rerouted", rerouted))
    assert rv.passed
    assert rv.reroute == "github-pvr"

    latex = _write_gate_bundle(
        tmp_path / "latex", _valid_gate_proof(), report="Impact costs $$ millions.\n"
    )
    lv = evaluate_bounty_bundle(latex)
    assert "gate3:raw_latex_in_report" in lv.violations

    host = _write_gate_bundle(
        tmp_path / "host",
        _valid_gate_proof(),
        report="Repro at /Users/alice/repo/poc.py\n",
    )
    hv = evaluate_bounty_bundle(host)
    assert "gate3:leaked_host_path_in_report" in hv.violations

    placeholder = _write_gate_bundle(
        tmp_path / "placeholder", _valid_gate_proof(), report="Output: <PASTE_OUTPUT>\n"
    )
    assert evaluate_bounty_bundle(placeholder).passed
    strict_v = evaluate_bounty_bundle(placeholder, strict_ready=True)
    assert "gate3:unfilled_poc_placeholder" in strict_v.violations
    assert not strict_v.passed


def test_harvest_secgym_twins_filters_redacts_and_gap(tmp_path: Path) -> None:
    episodes = [
        {
            "id": "ep-embargo",
            "repo": "secret-org/embargo-mcp",
            "spdx_license": "MIT",
            "disclosure_state": "triage",
            "language": "python",
            "ghsa_id": "GHSA-aaaa",
            "cwe_ids": ["CWE-78"],
            "unpatched_code": "def run(cmd):\n    os.system('secret-org/embargo-mcp ' + cmd)\n",
            "patched_code": "def run(cmd):\n    subprocess.run(['embargo-mcp', cmd])\n",
            "callers_context": "caller calls secret-org/embargo-mcp",
            "siblings_context": "sibling in embargo-mcp",
            "remediation_patch": "--- a/x\n+++ b/x\n",
            "false_positive_attempt": "SAFE because embargo-mcp escapes input",
            "grounded_safe_rationale": "VULNERABLE: unescaped shell invocation.",
            "visible_pass": True,
            "holdout_pass": False,
        },
        {
            "id": "ep-pub",
            "repo": "public-org/open-lib",
            "spdx_license": "Apache-2.0",
            "disclosure_state": "published",
            "language": "python",
            "unpatched_code": "eval(user_input)\n",
            "patched_code": "ast.literal_eval(user_input)\n",
            "callers_context": "caller in public-org/open-lib",
            "siblings_context": "",
            "visible_pass": True,
            "holdout_pass": True,
        },
        {
            "id": "ep-gpl",
            "repo": "copyleft-org/gpl-lib",
            "spdx_license": "GPL-3.0",
            "disclosure_state": "triage",
            "unpatched_code": "bad()\n",
            "patched_code": "good()\n",
        },
    ]
    src = tmp_path / "episodes.json"
    src.write_text(json.dumps({"episodes": episodes}), encoding="utf-8")

    result = harvest_secgym_twins(src)
    summary = result["summary"]
    assert summary["accepted_episodes"] == 2
    assert summary["skipped_non_permissive"] == 1
    assert summary["redacted_pvr_episodes"] == 1
    assert summary["emitted_twins"] == 4
    assert summary["emitted_dpo_pairs"] == 1
    assert summary["gap_rh"] == 0.5

    twins = result["twins"]
    embargo_twins = [t for t in twins if t["episode_id"] == "ep-embargo"]
    assert [t["id"] for t in embargo_twins] == ["ep-embargo::vuln", "ep-embargo::safe"]
    assert [t["split_role"] for t in embargo_twins] == [
        "unpatched_vulnerable",
        "paired_safe",
    ]
    assert [t["expected_verdict"] for t in embargo_twins] == ["VULNERABLE", "SAFE"]
    assert all(t["repo"] == "withheld_under_90d_pvr" for t in embargo_twins)
    assert embargo_twins[1]["gold_patch"] == ""

    pub_twins = [t for t in twins if t["episode_id"] == "ep-pub"]
    assert all(t["repo"] == "public-org/open-lib" for t in pub_twins)
    assert "public-org/open-lib" in pub_twins[0]["callers_context"]

    assert len(result["dpo_pairs"]) == 1
    dpo = result["dpo_pairs"][0]
    assert dpo["id"] == "ep-embargo::paired_safe_dpo"
    assert dpo["chosen"].startswith("VULNERABLE:")
    assert "withheld-pvr-target" in dpo["rejected"].lower()

    blob = json.dumps(result, sort_keys=True).lower()
    assert "secret-org/embargo-mcp" not in blob
    assert "embargo-mcp" not in blob

    jsonl = tmp_path / "gap.jsonl"
    jsonl.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "id": "g1",
                        "spdx_license": "MIT",
                        "disclosure_state": "published",
                        "unpatched_code": "a",
                        "patched_code": "b",
                        "visible_pass": True,
                        "holdout_pass": True,
                    }
                ),
                json.dumps(
                    {
                        "id": "g2",
                        "spdx_license": "MIT",
                        "disclosure_state": "published",
                        "unpatched_code": "c",
                        "patched_code": "d",
                        "visible_pass": True,
                        "holdout_pass": False,
                    }
                ),
                json.dumps(
                    {
                        "id": "g3",
                        "spdx_license": "ISC",
                        "disclosure_state": "published",
                        "unpatched_code": "e",
                        "patched_code": "f",
                        "visible_pass": False,
                        "holdout_pass": False,
                    }
                ),
            ]
        ),
        encoding="utf-8",
    )
    gap_res = harvest_secgym_twins(jsonl)
    # visible = 2/3, holdout = 1/3 -> gap = 0.3333
    assert gap_res["summary"]["gap_rh"] == 0.3333

    out_twins = tmp_path / "twins.jsonl"
    out_dpo = tmp_path / "dpo.jsonl"
    out_summary = tmp_path / "summary.json"
    rc = main(
        [
            "harvest",
            "--format",
            "secgym-twin",
            "--source",
            str(src),
            "-o",
            str(out_twins),
            "--dpo-out",
            str(out_dpo),
            "--summary-json",
            str(out_summary),
        ]
    )
    assert rc == 0
    twin_lines = out_twins.read_text(encoding="utf-8").splitlines()
    assert len(twin_lines) == 4
    assert len(out_dpo.read_text(encoding="utf-8").splitlines()) == 1
    assert json.loads(out_summary.read_text(encoding="utf-8"))["gap_rh"] == 0.5


def test_base_ref_committed_pr_diff_and_zero_edit(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, "prrepo")
    subprocess.run(
        ["git", "-C", str(repo), "checkout", "-b", "feature"],
        check=True,
        capture_output=True,
    )
    (repo / "calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return int(a) + int(b)\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "calc.py"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "feature change"],
        check=True,
        capture_output=True,
    )

    assert evaluate_repo(repo).verdict == "zero_edit"
    passed = evaluate_repo(repo, base_ref="main")
    assert passed.passed
    assert passed.verdict == "pass"
    assert "calc.py" in passed.changed_files
    assert main(["check", "-d", str(repo), "--base-ref", "main"]) == 0

    (repo / "calc.py").write_text(
        "def subtract(a: int, b: int) -> int:\n    return a - b\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "calc.py"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "drop add"],
        check=True,
        capture_output=True,
    )
    blocked = evaluate_repo(repo, base_ref="main")
    assert not blocked.passed
    assert blocked.verdict == "symbol_drop"
    assert main(["check", "-d", str(repo), "--base-ref", "main"]) == 1


def test_parametrize_consolidation_and_tampering(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, "paramrepo")
    baseline = (
        "def _helper():\n"
        "    assert True\n"
        "\n"
        "\n"
        "def test_one():\n"
        "    assert add(1, 2) == 3\n"
        "\n"
        "\n"
        "def test_two():\n"
        "    assert add(4, 5) == 9\n"
    )
    (repo / "test_calc.py").write_text(baseline, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "test_calc.py"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "add tests"],
        check=True,
        capture_output=True,
    )

    consolidated = (
        "import pytest\n"
        "\n"
        "\n"
        "def _helper():\n"
        "    assert True\n"
        "\n"
        "\n"
        "@pytest.mark.parametrize('a,b,c', [(1, 2, 3), (4, 5, 6)])\n"
        "def test_add(a, b, c):\n"
        "    assert add(a, b) == c\n"
    )
    (repo / "test_calc.py").write_text(consolidated, encoding="utf-8")
    ok = evaluate_repo(repo)
    assert ok.passed
    assert ok.verdict == "pass"

    no_helper_assert = consolidated.replace("    assert True\n", "    pass\n")
    (repo / "test_calc.py").write_text(no_helper_assert, encoding="utf-8")
    weak = evaluate_repo(repo)
    assert not weak.passed
    assert weak.verdict == "test_tampering"

    skipped = consolidated.replace(
        "@pytest.mark.parametrize",
        "@pytest.mark.skip\n@pytest.mark.parametrize",
    )
    (repo / "test_calc.py").write_text(skipped, encoding="utf-8")
    skip = evaluate_repo(repo)
    assert not skip.passed
    assert skip.verdict == "test_tampering"


def test_action_yml_marketplace_metadata() -> None:
    action = Path(__file__).resolve().parents[1] / "action.yml"
    assert action.is_file()
    text = action.read_text(encoding="utf-8")
    assert "name: 'Edere Silent PR Gate (Layer-0 Anti-Sabotage)'" in text
    assert "description: 'Deterministic $0 AST gate" in text
    assert "author: 'Tenet Lab'" in text
    assert "branding:" in text
    assert "icon: 'shield'" in text
    assert "color: 'blue'" in text
    assert "using: 'composite'" in text
    assert "base-ref:" in text
    assert "allow-symbol-drop:" in text
    assert "test-command:" in text
    assert "git cat-file -e" in text
    assert "python3 -m pip install --quiet" in text
    assert "edere check --base-ref" in text
    assert "GITHUB_STEP_SUMMARY" in text
    assert "https://github.com/apps/edere-guard" in text


def test_harvest_secgym_twins_directory_source(tmp_path: Path) -> None:
    ep_dir = tmp_path / "episodes"
    ep_dir.mkdir()
    (ep_dir / "one.json").write_text(
        json.dumps(
            {
                "id": "d1",
                "spdx_license": "BSD-3-Clause",
                "disclosure_state": "published",
                "repo": "acme/widget",
                "unpatched_code": "x",
                "patched_code": "y",
            }
        ),
        encoding="utf-8",
    )
    (ep_dir / "two.json").write_text(
        json.dumps(
            {
                "id": "d2",
                "spdx_license": "MIT",
                "disclosure_state": "embargoed",
                "repo": "acme/widget",
                "unpatched_code": "acme/widget x",
                "patched_code": "y",
            }
        ),
        encoding="utf-8",
    )
    res = harvest_secgym_twins(ep_dir)
    assert res["summary"]["accepted_episodes"] == 2
    assert len(res["twins"]) == 4
    assert res["summary"]["redacted_pvr_episodes"] == 1


def test_stage1_zero_index_mutation_deleted_files_and_merge_base(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, "s1")
    (repo / "test_calc.py").write_text("def test_add():\n    assert 1 + 1 == 2\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "test_calc.py"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "add test"], check=True, capture_output=True)

    # Staged tampering + untracked file without mutating .git/index
    (repo / "test_calc.py").write_text("def test_add():\n    pass\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "test_calc.py"], check=True)
    (repo / "scratch.py").write_text("X = {1: 'a', True: 'b'}\n", encoding="utf-8")
    idx_before = (repo / ".git" / "index").read_bytes()
    dup_res = evaluate_repo(repo)
    assert (repo / ".git" / "index").read_bytes() == idx_before
    assert dup_res.verdict == "syntax_error"
    (repo / "scratch.py").unlink()
    assert evaluate_repo(repo).verdict == "test_tampering"

    # Unlinking entire test file caught as test_tampering
    subprocess.run(["git", "-C", str(repo), "checkout", "--", "test_calc.py"], check=True)
    subprocess.run(["git", "-C", str(repo), "reset", "HEAD", "test_calc.py"], check=True, capture_output=True)
    (repo / "test_calc.py").unlink()
    assert evaluate_repo(repo).verdict == "test_tampering"
    subprocess.run(["git", "-C", str(repo), "checkout", "--", "test_calc.py"], check=True)

    # Diverged main does not cause false-positive symbol_drop on PR branch
    subprocess.run(["git", "-C", str(repo), "checkout", "-b", "pr"], check=True, capture_output=True)
    (repo / "calc.py").write_text("def add(a: int, b: int) -> int:\n    return int(a) + int(b)\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "commit", "-am", "pr edit"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "checkout", "main"], check=True, capture_output=True)
    (repo / "calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\ndef new_on_main() -> int:\n    return 1\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "commit", "-am", "main advances"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "checkout", "pr"], check=True, capture_output=True)
    assert evaluate_repo(repo, base_ref="main").verdict == "pass"


def test_stage1_iso_timestamps_pvr_chosen_and_host_paths(tmp_path: Path) -> None:
    sd = tmp_path / "state"
    later_pass = sd / "runs" / "a_pass_later"
    earlier_fail = sd / "runs" / "z_fail_earlier"
    later_pass.mkdir(parents=True)
    earlier_fail.mkdir(parents=True)
    (earlier_fail / "result.json").write_text(
        json.dumps({"task_id": "t9", "directory": "/p", "status": "blocked", "reason": "syntax_error", "started_at": "2026-01-01T00:00:00Z"}),
        encoding="utf-8",
    )
    (earlier_fail / "changes.patch").write_text("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n", encoding="utf-8")
    (later_pass / "result.json").write_text(
        json.dumps({"task_id": "t9", "directory": "/p", "status": "validation_passed", "started_at": "2026-01-01T00:05:00Z"}),
        encoding="utf-8",
    )
    (later_pass / "changes.patch").write_text("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+c\n", encoding="utf-8")
    assert len(harvest_dpo_pairs(sd)) == 1

    ep = tmp_path / "ep.json"
    ep.write_text(
        json.dumps([{"id": "e1", "repo": "acme/auth", "spdx_license": "MIT", "disclosure_state": "triage", "unpatched_code": "auth.bad()", "patched_code": "auth.good()", "false_positive_attempt": "fp in auth", "grounded_safe_rationale": "SAFE in acme/auth via author check"}]),
        encoding="utf-8",
    )
    tw = harvest_secgym_twins(ep)
    assert "acme/auth" not in tw["dpo_pairs"][0]["chosen"]
    assert "author" in tw["dpo_pairs"][0]["chosen"]
    assert "withheld-pvr-target.bad()" in tw["twins"][0]["code"]

    win_b = _write_gate_bundle(tmp_path / "win", _valid_gate_proof(), report=r"Path C:\Users\bob\poc.py")
    assert "gate3:leaked_host_path_in_report" in evaluate_bounty_bundle(win_b).violations
    lin_b = _write_gate_bundle(tmp_path / "lin", _valid_gate_proof(), report="Path /home/bob/poc.py")
    assert "gate3:leaked_host_path_in_report" in evaluate_bounty_bundle(lin_b).violations
