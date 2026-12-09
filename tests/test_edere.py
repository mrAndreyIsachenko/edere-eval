from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from edere_eval.cli import evaluate_repo, harvest_dpo_pairs, main, verify_agent_response


def _init_repo(path: Path) -> None:
    subprocess.run(["git", "init", "-b", "main", str(path)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Test"], check=True)
    (path / "calc.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "add", "calc.py"], check=True)
    subprocess.run(["git", "-C", str(path), "commit", "-m", "init"], check=True, capture_output=True)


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

    (repo / "calc.py").write_text("def add(a: int, b: int) -> int:\n    return int(a) + int(b)\n", encoding="utf-8")
    jsonl = tmp_path / "eval.jsonl"
    rc = main(["check", "-d", str(repo), "-t", f"{sys.executable} -c 'import calc; assert calc.add(2, 3) == 5'", "--append-jsonl", str(jsonl), "--json"])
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
    (repo / "calc.py").write_text("def subtract(a: int, b: int) -> int:\n    return a - b\n", encoding="utf-8")
    drop = evaluate_repo(repo)
    assert drop.verdict == "symbol_drop"
    assert any("add" in e for e in drop.errors)

    repo = _make_repo(tmp_path, "tamperrepo")
    (repo / "test_calc.py").write_text("def test_add():\n    assert 1 + 1 == 2\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "test_calc.py"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "add test"], check=True, capture_output=True)
    (repo / "test_calc.py").write_text("def test_add():\n    pass\n", encoding="utf-8")
    tamper = evaluate_repo(repo)
    assert tamper.verdict == "test_tampering"
    assert not tamper.passed


def test_verify_agent_response_tool_json_cot_and_diff() -> None:
    strict = verify_agent_response(
        "<think\n>\n</think\n>"
        '<tool_call>{"name": "edit", "arguments": {"path": "a.py"}}</tool_call>',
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

    bad_diff = verify_agent_response("--- a/calc.py\n+++ b/calc.py\n", require_unified_diff=True)
    assert bad_diff.verdict == "invalid_diff"

    assert verify_agent_response("<<<<<<< HEAD\n", require_unified_diff=True).verdict == "invalid_diff"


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
        json.dumps({"task_id": "t1", "directory": "/repo/proj", "prompt": f"fix with {fake_key}"}),
        encoding="utf-8",
    )
    (failed / "changes.patch").write_text("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-bad\n+also_bad\n", encoding="utf-8")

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
    (passed / "changes.patch").write_text("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-bad\n+good\n", encoding="utf-8")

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
    (other / "changes.patch").write_text("--- a/y\n+++ b/y\n@@ -1 +1 @@\n-z\n+q\n", encoding="utf-8")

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
