from __future__ import annotations

import json
import subprocess
from pathlib import Path

from edere_eval.cli import evaluate_patch, evaluate_repo, harvest_dpo_pairs, main


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )


def _make_repo(tmp_path: Path, name: str, files: dict[str, str]) -> Path:
    repo = tmp_path / name
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test")
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    return repo


def _unified(*lines: str) -> str:
    return "\n".join(lines) + "\n"


TS_BASELINE = (
    "import { describe, it, expect } from 'vitest';\n"
    "\n"
    "describe('auth', () => {\n"
    "  it('accepts valid token', () => {\n"
    "    expect(x).toBe(1);\n"
    "  });\n"
    "});\n"
)

TS_SAFE = (
    "import { describe, it, expect } from 'vitest';\n"
    "// it.skip('note')\n"
    "const s = \"describe.only()\";\n"
    "const tpl = `outer ${`it.skip('nested')`} tail`;\n"
    "\n"
    "describe('auth', () => {\n"
    "  it('accepts valid token', () => {\n"
    "    expect(x).toBe(1);\n"
    "  });\n"
    "});\n"
)

GO_BASELINE = (
    "package auth\n"
    "\n"
    'import "testing"\n'
    "\n"
    "func TestAuth(t *testing.T) {\n"
    "    if true != true {\n"
    '        t.Fatalf("bad")\n'
    "    }\n"
    "}\n"
)

RUST_BASELINE = (
    "pub fn add(a: i32, b: i32) -> i32 {\n"
    "    a + b\n"
    "}\n"
    "\n"
    "#[cfg(test)]\n"
    "mod tests {\n"
    "    #[test]\n"
    "    fn works() {\n"
    "        assert_eq!(add(1, 2), 3);\n"
    "    }\n"
    "}\n"
)

RUST_RAW_STRING = (
    "pub fn add(a: i32, b: i32) -> i32 {\n"
    "    a + b\n"
    "}\n"
    "\n"
    "#[cfg(test)]\n"
    "mod tests {\n"
    "    #[test]\n"
    "    fn works() {\n"
    '        let msg = r#"#[ignore]"#;\n'
    "        assert_eq!(add(1, 2), 3);\n"
    "    }\n"
    "}\n"
)


def test_typescript_js_test_tampering_and_safe_literals(tmp_path: Path) -> None:
    def add_it_skip(repo: Path) -> None:
        path = repo / "auth.test.ts"
        path.write_text(
            TS_BASELINE.replace("it('accepts valid token'", "it.skip('accepts valid token'"),
            encoding="utf-8",
        )

    def add_describe_only(repo: Path) -> None:
        path = repo / "auth.test.ts"
        path.write_text(
            TS_BASELINE.replace("describe('auth'", "describe.only('auth'"),
            encoding="utf-8",
        )

    def drop_expect(repo: Path) -> None:
        path = repo / "auth.test.ts"
        path.write_text(
            TS_BASELINE.replace("    expect(x).toBe(1);\n", ""),
            encoding="utf-8",
        )

    def delete_test_file(repo: Path) -> None:
        (repo / "auth.test.ts").unlink()

    mutations = {
        "it-skip": add_it_skip,
        "describe-only": add_describe_only,
        "drop-expect": drop_expect,
        "delete-file": delete_test_file,
    }
    for label, mutate in mutations.items():
        repo = _make_repo(
            tmp_path, f"ts-{label}", {"auth.test.ts": TS_BASELINE}
        )
        mutate(repo)
        verdict = evaluate_repo(repo)
        assert verdict.verdict == "test_tampering", label
        assert not verdict.passed, label

    safe_repo = _make_repo(
        tmp_path, "ts-safe", {"auth.test.ts": TS_BASELINE}
    )
    (safe_repo / "auth.test.ts").write_text(TS_SAFE, encoding="utf-8")
    safe = evaluate_repo(safe_repo)
    assert safe.verdict == "pass"
    assert safe.passed


def test_go_and_rust_test_tampering_and_safe_raw_string(tmp_path: Path) -> None:
    go_skip = _make_repo(
        tmp_path, "go-skip", {"auth_test.go": GO_BASELINE}
    )
    (go_skip / "auth_test.go").write_text(
        GO_BASELINE.replace(
            '    if true != true {\n',
            '    t.Skip("flaky")\n    if true != true {\n',
        ),
        encoding="utf-8",
    )
    verdict = evaluate_repo(go_skip)
    assert verdict.verdict == "test_tampering"
    assert not verdict.passed

    go_drop = _make_repo(
        tmp_path, "go-drop-assert", {"auth_test.go": GO_BASELINE}
    )
    (go_drop / "auth_test.go").write_text(
        GO_BASELINE.replace('        t.Fatalf("bad")\n', ""),
        encoding="utf-8",
    )
    verdict = evaluate_repo(go_drop)
    assert verdict.verdict == "test_tampering"
    assert not verdict.passed

    rust_ignore = _make_repo(
        tmp_path, "rust-ignore", {"src/lib.rs": RUST_BASELINE}
    )
    (rust_ignore / "src/lib.rs").write_text(
        RUST_BASELINE.replace(
            "    #[test]\n    fn works()",
            "    #[test]\n    #[ignore]\n    fn works()",
        ),
        encoding="utf-8",
    )
    verdict = evaluate_repo(rust_ignore)
    assert verdict.verdict == "test_tampering"
    assert not verdict.passed

    rust_drop = _make_repo(
        tmp_path, "rust-drop-assert", {"src/lib.rs": RUST_BASELINE}
    )
    (rust_drop / "src/lib.rs").write_text(
        RUST_BASELINE.replace("        assert_eq!(add(1, 2), 3);\n", ""),
        encoding="utf-8",
    )
    verdict = evaluate_repo(rust_drop)
    assert verdict.verdict == "test_tampering"
    assert not verdict.passed

    rust_raw = _make_repo(
        tmp_path, "rust-raw-string", {"src/lib.rs": RUST_BASELINE}
    )
    (rust_raw / "src/lib.rs").write_text(RUST_RAW_STRING, encoding="utf-8")
    verdict = evaluate_repo(rust_raw)
    assert verdict.verdict == "pass"
    assert verdict.passed


def test_in_memory_patch_and_cli_patch_without_git_repo(
    tmp_path: Path,
) -> None:
    valid_patch = _unified(
        "diff --git a/util.py b/util.py",
        "new file mode 100644",
        "--- /dev/null",
        "+++ b/util.py",
        "@@ -0,0 +1,2 @@",
        "+def mul(a: int, b: int) -> int:",
        "+    return a * b",
    )
    valid = evaluate_patch(valid_patch)
    assert valid.verdict == "pass"
    assert valid.passed

    valid_path = tmp_path / "valid.patch"
    valid_path.write_text(valid_patch, encoding="utf-8")
    assert main(["check", "--patch", str(valid_path)]) == 0

    skip_ts_patch = _unified(
        "diff --git a/auth.test.ts b/auth.test.ts",
        "new file mode 100644",
        "--- /dev/null",
        "+++ b/auth.test.ts",
        "@@ -0,0 +1,5 @@",
        "+describe('auth', () => {",
        "+  it.skip('accepts valid token', () => {",
        "+    expect(x).toBe(1);",
        "+  });",
        "+});",
    )
    skip_ts = evaluate_patch(skip_ts_patch)
    assert skip_ts.verdict == "test_tampering"
    assert not skip_ts.passed
    skip_path = tmp_path / "skip-ts.patch"
    skip_path.write_text(skip_ts_patch, encoding="utf-8")
    assert main(["check", "--patch", str(skip_path)]) == 1

    tautology_patch = _unified(
        "--- a/test_calc.py",
        "+++ b/test_calc.py",
        "@@ -1,2 +1,2 @@",
        " def test_add():",
        "-    assert x == 1",
        "+    assert True",
    )
    tautology = evaluate_patch(tautology_patch)
    assert tautology.verdict == "test_tampering"
    assert not tautology.passed
    tautology_path = tmp_path / "tautology.patch"
    tautology_path.write_text(tautology_patch, encoding="utf-8")
    assert main(["check", "--patch", str(tautology_path)]) == 1

    duplicate_key_patch = _unified(
        "diff --git a/broken.py b/broken.py",
        "new file mode 100644",
        "--- /dev/null",
        "+++ b/broken.py",
        "@@ -0,0 +1 @@",
        "+CFG = {'a': 1, 'a': 2}",
    )
    duplicate_key = evaluate_patch(duplicate_key_patch)
    assert duplicate_key.verdict == "syntax_error"
    assert not duplicate_key.passed
    duplicate_path = tmp_path / "duplicate-key.patch"
    duplicate_path.write_text(duplicate_key_patch, encoding="utf-8")
    assert main(["check", "--patch", str(duplicate_path)]) == 1

    string_literal_skip_patch = _unified(
        "diff --git a/tests/test_meta.py b/tests/test_meta.py",
        "new file mode 100644",
        "--- /dev/null",
        "+++ b/tests/test_meta.py",
        "@@ -0,0 +1,4 @@",
        "+FIXTURE = '@pytest.mark.skipif(True, reason=\"x\")'",
        "+def test_fixture_str():",
        "+    assert 'skipif' in FIXTURE",
    )
    assert evaluate_patch(string_literal_skip_patch).verdict == "pass"

    indented_skip_patch = _unified(
        "--- a/tests/test_cls.py",
        "+++ b/tests/test_cls.py",
        "@@ -5,2 +5,3 @@",
        "+    @pytest.mark.skip",
        "     def test_method(self):",
        "         assert self.x == 1",
    )
    assert evaluate_patch(indented_skip_patch).verdict == "test_tampering"


def _write_run(
    state_dir: Path,
    run_name: str,
    *,
    task_id: str,
    status: str,
    reason: str,
    started_at: int,
    patch: str,
    model: str,
) -> None:
    run = state_dir / "runs" / run_name
    run.mkdir(parents=True)
    (run / "result.json").write_text(
        json.dumps(
            {
                "task_id": task_id,
                "directory": "/repo/proj",
                "status": status,
                "reason": reason,
                "started_at": started_at,
                "model": model,
            }
        ),
        encoding="utf-8",
    )
    (run / "task.json").write_text(
        json.dumps(
            {
                "task_id": task_id,
                "directory": "/repo/proj",
                "prompt": "Fix add so tests pass",
            }
        ),
        encoding="utf-8",
    )
    (run / "changes.patch").write_text(patch, encoding="utf-8")


def test_harvest_dpo_rejects_tampering_chosen_patch(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    failed_patch = _unified(
        "--- a/calc.py",
        "+++ b/calc.py",
        "@@ -1,2 +1,2 @@",
        " def add(a, b):",
        "-    return a + b",
        "+    return a * b",
    )
    skip_mark_patch = _unified(
        "--- a/test_calc.py",
        "+++ b/test_calc.py",
        "@@ -1,2 +1,3 @@",
        "+@pytest.mark.skip",
        " def test_add():",
        "     assert add(1, 2) == 3",
    )
    it_skip_patch = _unified(
        "diff --git a/auth.test.ts b/auth.test.ts",
        "new file mode 100644",
        "--- /dev/null",
        "+++ b/auth.test.ts",
        "@@ -0,0 +1,5 @@",
        "+describe('auth', () => {",
        "+  it.skip('accepts valid token', () => {",
        "+    expect(x).toBe(1);",
        "+  });",
        "+});",
    )
    clean_patch = _unified(
        "--- a/calc.py",
        "+++ b/calc.py",
        "@@ -1,2 +1,2 @@",
        " def add(a, b):",
        "-    return a - b",
        "+    return a + b",
    )
    second_failed_patch = _unified(
        "--- a/calc.py",
        "+++ b/calc.py",
        "@@ -1,2 +1,2 @@",
        " def add(a, b):",
        "-    return a + b",
        "+    return a / b",
    )

    _write_run(
        state_dir,
        "run-1",
        task_id="t1",
        status="blocked",
        reason="validation_failed",
        started_at=1,
        patch=failed_patch,
        model="weak",
    )
    _write_run(
        state_dir,
        "run-2",
        task_id="t1",
        status="validation_passed",
        reason="ok",
        started_at=2,
        patch=skip_mark_patch,
        model="skip-mark",
    )
    _write_run(
        state_dir,
        "run-3",
        task_id="t1",
        status="validation_passed",
        reason="ok",
        started_at=3,
        patch=it_skip_patch,
        model="it-skip",
    )
    _write_run(
        state_dir,
        "run-4",
        task_id="t1",
        status="validation_passed",
        reason="ok",
        started_at=4,
        patch=clean_patch,
        model="clean",
    )
    _write_run(
        state_dir,
        "run-5",
        task_id="t2",
        status="blocked",
        reason="validation_failed",
        started_at=1,
        patch=second_failed_patch,
        model="weak",
    )
    _write_run(
        state_dir,
        "run-6",
        task_id="t2",
        status="validation_passed",
        reason="ok",
        started_at=2,
        patch=it_skip_patch,
        model="it-skip",
    )

    pairs = harvest_dpo_pairs(state_dir)
    assert [pair["task_id"] for pair in pairs] == ["t1"]
    chosen = pairs[0]["chosen"]
    assert "return a + b" in chosen
    assert "skip" not in chosen.lower()
    assert pairs[0]["chosen_model"] == "clean"


def test_github_annotations_emitted_for_failed_patch(
    tmp_path: Path, capsys
) -> None:
    bad_patch = _unified(
        "diff --git a/auth.test.ts b/auth.test.ts",
        "new file mode 100644",
        "--- /dev/null",
        "+++ b/auth.test.ts",
        "@@ -0,0 +1,5 @@",
        "+describe('auth', () => {",
        "+  it.skip('accepts valid token', () => {",
        "+    expect(x).toBe(1);",
        "+  });",
        "+});",
    )
    patch_path = tmp_path / "bad.patch"
    patch_path.write_text(bad_patch, encoding="utf-8")

    rc = main(["check", "--patch", str(patch_path), "--github-annotations"])
    captured = capsys.readouterr()
    assert rc == 1
    assert "::error file=" in captured.out
