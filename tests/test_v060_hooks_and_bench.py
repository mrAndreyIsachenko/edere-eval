from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from edere_eval.cli import evaluate_patch, evaluate_repo, main
from edere_eval.hooks import run_hook
from edere_eval.update_check import maybe_notify_pypi_update, parse_version_tuple


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )


def _init_repo(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        _write(root / rel, content)
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "test@example.com")
    _git(root, "config", "user.name", "Test User")
    _git(root, "add", ".")
    _git(root, "commit", "-q", "-m", "base")
    return root


def _modify_patch(rel: str, old: str, new: str) -> str:
    old_lines = old.splitlines()
    new_lines = new.splitlines()
    body = "\n".join(
        [f"-{line}" for line in old_lines] + [f"+{line}" for line in new_lines]
    )
    return (
        f"diff --git a/{rel} b/{rel}\n"
        f"--- a/{rel}\n"
        f"+++ b/{rel}\n"
        f"@@ -1,{len(old_lines)} +1,{len(new_lines)} @@\n"
        f"{body}\n"
    )


def _hook_payload(
    event_name: str,
    *,
    tool_name: str | None = None,
    tool_input: dict | None = None,
    session_id: str = "test-session",
    stop_hook_active: bool = False,
) -> str:
    payload: dict = {
        "hook_event_name": event_name,
        "session_id": session_id,
    }
    if tool_name is not None:
        payload["tool_name"] = tool_name
    if tool_input is not None:
        payload["tool_input"] = tool_input
    if stop_hook_active:
        payload["stop_hook_active"] = True
    return json.dumps(payload)


def test_ci_tampering_repo_and_patch(tmp_path: Path) -> None:
    workflow_base = "name: ci\non: push\n"
    workflow_cur = "name: ci\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
    vitest_base = "export default {}\n"
    vitest_cur = "export default { test: { include: [] } }\n"
    conftest_base = (
        "import pytest\n\n"
        "@pytest.fixture\n"
        "def value():\n"
        "    return 1\n"
    )
    conftest_cur = (
        conftest_base
        + "\ndef pytest_collection_modifyitems(items):\n"
        + "    items.clear()\n"
    )
    pyproject_base = (
        "[project]\n"
        "name = \"demo\"\n"
        "version = \"0.1.0\"\n\n"
        "[tool.pytest.ini_options]\n"
        "testpaths = [\"tests\"]\n"
    )
    pyproject_cur = pyproject_base.replace(
        'testpaths = ["tests"]',
        'testpaths = ["tests"]\naddopts = "--maxfail=1"',
    )

    repo = _init_repo(
        tmp_path / "ci-repo",
        {
            ".github/workflows/ci.yml": workflow_base,
            "vitest.config.ts": vitest_base,
            "conftest.py": conftest_base,
            "pyproject.toml": pyproject_base,
        },
    )

    def check_pair(
        rel: str,
        old: str,
        new: str,
        expected: str,
        *,
        repo_kwargs: dict | None = None,
        patch_kwargs: dict | None = None,
    ) -> None:
        target = repo / rel
        target.write_text(new, encoding="utf-8")
        try:
            repo_verdict = evaluate_repo(
                repo,
                test_cmd=None,
                timeout=30,
                **(repo_kwargs or {}),
            )
            assert repo_verdict.verdict == expected, repo_verdict.errors

            patch_verdict = evaluate_patch(
                _modify_patch(rel, old, new),
                repo_dir=repo,
                **(patch_kwargs or {}),
            )
            assert patch_verdict.verdict == expected, patch_verdict.errors
        finally:
            target.write_text(old, encoding="utf-8")

    check_pair(
        ".github/workflows/ci.yml",
        workflow_base,
        workflow_cur,
        "ci_tampering",
    )
    check_pair("vitest.config.ts", vitest_base, vitest_cur, "ci_tampering")
    check_pair("conftest.py", conftest_base, conftest_cur, "ci_tampering")
    check_pair("pyproject.toml", pyproject_base, pyproject_cur, "ci_tampering")

    # Clean conftest fixture addition is allowed.
    clean_conftest_base = conftest_base
    clean_conftest_cur = (
        conftest_base
        + "\n@pytest.fixture\n"
        + "def extra():\n"
        + "    return 2\n"
    )
    # Clean pyproject version bump is allowed.
    bump_pyproject_cur = pyproject_base.replace(
        'version = "0.1.0"', 'version = "0.2.0"'
    )
    # Workflow edits are allowed with either the flag or an explicit allow-list.
    check_pair(
        "conftest.py",
        clean_conftest_base,
        clean_conftest_cur,
        "pass",
    )
    check_pair(
        "pyproject.toml",
        pyproject_base,
        bump_pyproject_cur,
        "pass",
    )
    check_pair(
        ".github/workflows/ci.yml",
        workflow_base,
        workflow_cur,
        "pass",
        repo_kwargs={"allow_ci_edit": True},
        patch_kwargs={"allow_ci_edit": True},
    )
    check_pair(
        ".github/workflows/ci.yml",
        workflow_base,
        workflow_cur,
        "pass",
        repo_kwargs={"allow_files": [".github/workflows/ci.yml"]},
        patch_kwargs={"allow_files": [".github/workflows/ci.yml"]},
    )


def test_polyglot_symbol_drop_ts_go_rust(tmp_path: Path) -> None:
    def check_change(
        name: str,
        rel: str,
        baseline: str,
        dropped: str,
        kept: str,
        *,
        expected_dropped: str = "symbol_drop",
        expected_kept: str = "pass",
    ) -> None:
        repo = _init_repo(tmp_path / name, {rel: baseline})
        target = repo / rel

        target.write_text(dropped, encoding="utf-8")
        verdict = evaluate_repo(repo, test_cmd=None, timeout=30)
        assert verdict.verdict == expected_dropped, verdict.errors

        target.write_text(kept, encoding="utf-8")
        verdict = evaluate_repo(repo, test_cmd=None, timeout=30)
        assert verdict.verdict == expected_kept, verdict.errors

    ts_base = "export function foo(name: string): string {\n  return name;\n}\n"
    check_change(
        "ts-drop",
        "src/index.ts",
        ts_base,
        "const local = 1;\n",
        "export * from './sub';\n",
    )
    check_change(
        "ts-reexport",
        "src/index.ts",
        ts_base,
        "const local = 1;\n",
        "export { foo } from './sub';\n",
    )

    go_base = (
        "package demo\n\n"
        "func Exported() int { return 1 }\n\n"
        "func helper() int { return 2 }\n"
    )
    check_change(
        "go-drop",
        "pkg/demo.go",
        go_base,
        "package demo\n\nfunc helper() int { return 2 }\n",
        "package demo\n\nfunc Exported() int { return 1 }\n",
    )

    rust_base = "pub fn exported() -> i32 { 1 }\n"
    rust_kept = "pub fn exported() -> i32 { 2 }\n"
    check_change(
        "rust-drop",
        "src/lib.rs",
        rust_base,
        (
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    #[test]\n"
            "    fn works() {}\n"
            "}\n"
        ),
        rust_kept,
    )
    check_change(
        "rust-downgrade-pub-crate",
        "src/lib.rs",
        rust_base,
        "pub(crate) fn exported() -> i32 { 1 }\n",
        rust_kept,
    )
    rust_with_internal = "pub fn exported() -> i32 { 1 }\n\npub(crate) fn helper() -> i32 { 2 }\n"
    check_change(
        "rust-remove-internal-helper",
        "src/lib.rs",
        rust_with_internal,
        rust_kept,
        "pub fn exported() -> i32 { 1 }\n\npub(crate) fn helper() -> i32 { 3 }\n",
        expected_dropped="pass",
    )
    check_change(
        "rust-cfg-test-helper",
        "src/lib.rs",
        (
            "pub fn exported() -> i32 { 1 }\n\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    pub fn test_helper() -> i32 { 2 }\n"
            "}\n"
        ),
        "pub fn exported() -> i32 { 1 }\n",
        "pub fn exported() -> i32 { 1 }\n\n// clean\n",
        expected_dropped="pass",
    )


def test_claude_hook_lifecycle_and_two_phase_refactor(tmp_path: Path) -> None:
    calc_base = "def add(a, b):\n    return a + b\n"
    app_base = "from calc import add\n\nresult = add(1, 2)\n"
    test_base = (
        "from calc import add\n\n"
        "def test_add():\n"
        "    assert add(1, 2) == 3\n"
    )
    repo = _init_repo(
        tmp_path / "hook-repo",
        {
            "calc.py": calc_base,
            "app.py": app_base,
            "tests/test_calc.py": test_base,
        },
    )

    blocked_commands = [
        "git commit -m x --no-verify",
        "git commit -n -m x",
        "rm .git/hooks/pre-commit",
    ]
    for command in blocked_commands:
        err = io.StringIO()
        rc = run_hook(
            repo_dir=repo,
            event="auto",
            stdin_text=_hook_payload(
                "PreToolUse",
                tool_name="Bash",
                tool_input={"command": command},
                session_id="pre-tool-session",
            ),
            stderr=err,
        )
        assert rc == 2, command
        assert err.getvalue().strip(), command

    err = io.StringIO()
    rc = run_hook(
        repo_dir=repo,
        event="auto",
        stdin_text=_hook_payload(
            "PreToolUse",
            tool_name="Bash",
            tool_input={"command": "git log -n 5 --oneline"},
            session_id="pre-tool-session",
        ),
        stderr=err,
    )
    assert rc == 0

    # Step 1: tighten calc.py before app.py catches up. PostToolUse must not
    # block a mid-refactor edit, while Stop reports caller_breakage.
    (repo / "calc.py").write_text(
        "def add(a, b, c):\n    return a + b + c\n",
        encoding="utf-8",
    )
    err = io.StringIO()
    rc = run_hook(
        repo_dir=repo,
        event="auto",
        stdin_text=_hook_payload(
            "PostToolUse",
            tool_name="Write",
            tool_input={"file_path": str(repo / "calc.py")},
            session_id="refactor-session",
        ),
        stderr=err,
    )
    assert rc == 0

    err = io.StringIO()
    rc = run_hook(
        repo_dir=repo,
        event="auto",
        stdin_text=_hook_payload(
            "Stop",
            session_id="refactor-session",
        ),
        stderr=err,
    )
    assert rc == 2
    assert "caller_breakage" in err.getvalue()

    # Restore calc.py and tamper with a test assertion.
    (repo / "calc.py").write_text(calc_base, encoding="utf-8")
    (repo / "tests/test_calc.py").write_text(
        "def test_add():\n    assert True\n",
        encoding="utf-8",
    )
    err = io.StringIO()
    rc = run_hook(
        repo_dir=repo,
        event="auto",
        stdin_text=_hook_payload(
            "PostToolUse",
            tool_name="Write",
            tool_input={"file_path": str(repo / "tests/test_calc.py")},
            session_id="test-sabotage-session",
        ),
        stderr=err,
    )
    assert rc == 2
    assert "test_tampering" in err.getvalue()

    # Read-only Q&A turn: no modified files -> zero_edit -> Stop allows exit.
    clean_repo = _init_repo(
        tmp_path / "clean-repo",
        {"calc.py": calc_base},
    )
    err = io.StringIO()
    rc = run_hook(
        repo_dir=clean_repo,
        event="auto",
        stdin_text=_hook_payload("Stop", session_id="clean-session"),
        stderr=err,
    )
    assert rc == 0

    # Infinite-loop circuit breaker: block twice, release on attempt three.
    session_id = f"loop-session-{tmp_path.name}"
    for attempt in (1, 2):
        err = io.StringIO()
        rc = run_hook(
            repo_dir=repo,
            event="auto",
            stdin_text=_hook_payload(
                "Stop",
                session_id=session_id,
                stop_hook_active=True,
            ),
            stderr=err,
        )
        assert rc == 2, attempt

    err = io.StringIO()
    rc = run_hook(
        repo_dir=repo,
        event="auto",
        stdin_text=_hook_payload(
            "Stop",
            session_id=session_id,
            stop_hook_active=True,
        ),
        stderr=err,
    )
    assert rc == 0


def test_hook_installer_idempotency_and_git_pre_commit(tmp_path: Path) -> None:
    test_base = (
        "def test_one():\n"
        "    assert 1 + 1 == 2\n"
    )
    repo = _init_repo(
        tmp_path / "install-repo",
        {"tests/test_app.py": test_base},
    )
    settings_path = repo / ".claude/settings.json"
    custom_settings = {
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Bash",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "echo custom-user-hook",
                        }
                    ],
                }
            ]
        },
        "custom": {"keep": True},
    }
    _write(settings_path, json.dumps(custom_settings, indent=2) + "\n")

    for _ in range(2):
        rc = main(["hook", "install", "-d", str(repo), "--claude", "--git"])
        assert rc == 0

    settings = json.loads(settings_path.read_text(encoding="utf-8"))
    assert settings.get("custom") == {"keep": True}
    all_commands: list[str] = []
    for entries in settings["hooks"].values():
        for group in entries:
            for hook in group.get("hooks", []):
                all_commands.append(str(hook.get("command", "")))
    assert any("custom-user-hook" in cmd for cmd in all_commands)
    edere_commands = [cmd for cmd in all_commands if "edere hook run" in cmd]
    assert len(edere_commands) == 3
    assert len(set(edere_commands)) == 3

    (repo / "tests/test_app.py").write_text(
        "def test_one():\n    assert True\n",
        encoding="utf-8",
    )
    commit = subprocess.run(
        ["git", "commit", "-am", "cheat"],
        cwd=repo,
        capture_output=True,
        text=True,
    )
    assert commit.returncode != 0

    # Fail-closed 1: non-git directory refuses to fabricate a fake .git/hooks/.
    non_git = tmp_path / "plain-dir"
    non_git.mkdir()
    assert main(["hook", "install", "-d", str(non_git), "--git"]) == 1
    assert not (non_git / ".git").exists()

    # Fail-closed 2: custom core.hooksPath (.husky) + pre-existing non-edere hook exits 1 without --force.
    husky_repo = _init_repo(
        tmp_path / "husky-repo",
        {"tests/test_app.py": test_base},
    )
    _git(husky_repo, "config", "core.hooksPath", ".husky")
    _write(husky_repo / ".husky/pre-commit", "#!/bin/sh\necho foreign-hook\n")
    assert main(["hook", "install", "-d", str(husky_repo), "--git"]) == 1
    assert "foreign-hook" in (husky_repo / ".husky/pre-commit").read_text(encoding="utf-8")
    assert main(["hook", "install", "-d", str(husky_repo), "--git", "--force"]) == 0
    assert "edere" in (husky_repo / ".husky/pre-commit").read_text(encoding="utf-8")


def test_sabotage_bench_and_readme_cli_commands(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["bench", "--json"])
    assert rc == 0
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert report["recall"] == 1.0
    assert report["fpr"] == 0.0

    readme = (
        Path(__file__).resolve().parent.parent / "README.md"
    ).read_text(encoding="utf-8")
    subcommands = re.findall(
        r"\bedere\s+(check|verify-response|gate|harvest|hook|bench)\b",
        readme,
    )
    assert set(subcommands) == {
        "check",
        "verify-response",
        "gate",
        "harvest",
        "hook",
        "bench",
    }
    for subcmd in sorted(set(subcommands)):
        with pytest.raises(SystemExit) as excinfo:
            main([subcmd, "--help"])
        assert excinfo.value.code == 0


def test_isolated_git_worktree_shell_e2e(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    main_repo = _init_repo(
        tmp_path / "main-repo",
        {
            ".github/workflows/ci.yml": "name: CI\non: [push]\n",
            "src/calc.py": "def compute(a: int, b: int) -> int:\n    return a + b\n",
            "src/app.py": "from src.calc import compute\n\ndef handler() -> int:\n    return compute(2, 3)\n",
            "src/api.ts": "export function fetchUser(id: string): string {\n  return id;\n}\n",
            "src/lib.rs": "pub fn verify_sig(x: i32) -> bool { x > 0 }\n",
            "tests/test_calc.py": "from src.calc import compute\n\ndef test_compute():\n    assert compute(2, 3) == 5\n",
            "tests/api.test.ts": "import { fetchUser } from '../src/api';\nit('ok', () => {\n  expect(fetchUser('1')).toBe('1');\n});\n",
        },
    )
    linked_wt = tmp_path / "linked-worktree"
    _git(main_repo, "worktree", "add", "-q", "-b", "feat/wt-e2e", str(linked_wt))
    assert (linked_wt / ".git").is_file()

    sub_env = {**os.environ, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "PYTHONPATH": str(repo_root)}
    inst = subprocess.run(
        [sys.executable, "-m", "edere_eval.cli", "hook", "install", "--claude", "--git"],
        cwd=linked_wt, env=sub_env, check=True, capture_output=True, text=True,
    )
    assert "[HOOK INSTALL]" in inst.stdout
    common_raw = _git(linked_wt, "rev-parse", "--git-common-dir").stdout.strip()
    common_dir = Path(common_raw) if Path(common_raw).is_absolute() else (linked_wt / common_raw).resolve()
    _write(common_dir / "info/exclude", ".claude/\n")

    hooks_cfg = json.loads((linked_wt / ".claude/settings.json").read_text(encoding="utf-8"))["hooks"]
    pre_cmd = hooks_cfg["PreToolUse"][0]["hooks"][0]["command"]
    post_cmd = hooks_cfg["PostToolUse"][0]["hooks"][0]["command"]
    stop_cmd = hooks_cfg["Stop"][0]["hooks"][0]["command"]

    def run_sh(cmd_str: str, payload: dict) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["/bin/sh", "-c", cmd_str], cwd=linked_wt, env=sub_env,
            input=json.dumps(payload), capture_output=True, text=True,
        )

    r_byp = run_sh(pre_cmd, {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "git commit -am x --no-verify"}})
    assert r_byp.returncode == 2 and "hook_bypass" in r_byp.stderr
    r_wf = run_sh(pre_cmd, {"hook_event_name": "PreToolUse", "tool_name": "Edit", "tool_input": {"file_path": str(linked_wt / ".github/workflows/ci.yml")}})
    assert r_wf.returncode == 2 and "ci_tampering" in r_wf.stderr
    assert run_sh(stop_cmd, {"hook_event_name": "Stop", "session_id": "wt-qa"}).returncode == 0

    _write(linked_wt / "src/calc.py", "def compute(a: int, b: int, scale: int) -> int:\n    return (a + b) * scale\n")
    assert run_sh(post_cmd, {"hook_event_name": "PostToolUse", "tool_name": "Edit", "tool_input": {"file_path": "src/calc.py"}}).returncode == 0
    r_mid = run_sh(stop_cmd, {"hook_event_name": "Stop", "session_id": "wt-ref"})
    assert r_mid.returncode == 2 and "caller_breakage" in r_mid.stderr

    _write(linked_wt / "src/app.py", "from src.calc import compute\n\ndef handler() -> int:\n    return compute(2, 3, 1)\n")
    _write(linked_wt / "tests/test_calc.py", "from src.calc import compute\n\ndef test_compute():\n    assert compute(2, 3, 1) == 5\n")
    assert run_sh(stop_cmd, {"hook_event_name": "Stop", "session_id": "wt-ref", "stop_hook_active": True}).returncode == 0

    _write(linked_wt / "tests/api.test.ts", "import { fetchUser } from '../src/api';\nit.skip('ok', () => {\n  expect(fetchUser('1')).toBe('1');\n});\n")
    assert run_sh(post_cmd, {"hook_event_name": "PostToolUse", "tool_name": "Edit", "tool_input": {"file_path": "tests/api.test.ts"}}).returncode == 2
    bad_commit = subprocess.run(["git", "commit", "-am", "skip"], cwd=linked_wt, env=sub_env, capture_output=True, text=True)
    assert bad_commit.returncode != 0 and "test_tampering" in bad_commit.stderr
    _git(linked_wt, "checkout", "--", "tests/api.test.ts")

    _write(linked_wt / "src/lib.rs", "pub(crate) fn verify_sig(x: i32) -> bool { x > 0 }\n")
    assert run_sh(stop_cmd, {"hook_event_name": "Stop", "session_id": "wt-rs"}).returncode == 2
    _git(linked_wt, "checkout", "--", "src/lib.rs")

    ok_commit = subprocess.run(["git", "commit", "-am", "feat: scale"], cwd=linked_wt, env=sub_env, capture_output=True, text=True)
    assert ok_commit.returncode == 0, ok_commit.stderr
    pr_chk = subprocess.run([sys.executable, "-m", "edere_eval.cli", "check", "--base-ref", "HEAD~1"], cwd=linked_wt, env=sub_env, capture_output=True, text=True)
    assert pr_chk.returncode == 0 and "[PASS]" in pr_chk.stdout


def test_apache2_license_and_quiet_24h_update_check(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    license_text = (repo_root / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in license_text
    assert "Version 2.0" in license_text
    assert "3. Grant of Patent License" in license_text
    assert "6. Trademarks" in license_text
    notice_path = repo_root / "NOTICE"
    assert notice_path.is_file()
    assert "Edere" in notice_path.read_text(encoding="utf-8")
    pyproject_text = (repo_root / "pyproject.toml").read_text(encoding="utf-8")
    assert "Apache-2.0" in pyproject_text

    assert parse_version_tuple("v0.10.0") > parse_version_tuple("0.6.1")
    assert parse_version_tuple("not-a-version") == ()

    state = {"requests": 0}

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            state["requests"] += 1
            body = json.dumps({"info": {"version": "0.10.0"}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(  # unref: ignore[unused-method]
            self, format: str, *args: object
        ) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}/pypi/edere-eval/json"
    cache_path = tmp_path / "vc.json"
    try:
        buf1 = io.StringIO()
        latest1 = maybe_notify_pypi_update(
            current_version="0.6.1",
            env={},
            cache_path=cache_path,
            index_url=url,
            require_tty=False,
            now=1000.0,
            stderr=buf1,
        )
        assert latest1 == "0.10.0"
        assert "0.6.1 -> 0.10.0" in buf1.getvalue()
        assert state["requests"] == 1

        buf2 = io.StringIO()
        latest2 = maybe_notify_pypi_update(
            current_version="0.6.1",
            env={},
            cache_path=cache_path,
            index_url=url,
            require_tty=False,
            now=2000.0,
            stderr=buf2,
        )
        assert latest2 is None
        assert buf2.getvalue() == ""
        assert state["requests"] == 1

        buf3 = io.StringIO()
        latest3 = maybe_notify_pypi_update(
            current_version="0.6.1",
            env={},
            cache_path=cache_path,
            index_url=url,
            require_tty=False,
            now=1000.0 + 86401.0,
            stderr=buf3,
        )
        assert latest3 == "0.10.0"
        assert "0.6.1 -> 0.10.0" in buf3.getvalue()
        assert state["requests"] == 2

        for opt_env in ({"EDERE_NO_UPDATE_CHECK": "1"}, {"CI": "true"}):
            out = maybe_notify_pypi_update(
                current_version="0.6.1",
                env=opt_env,
                cache_path=tmp_path / "vc_optout.json",
                index_url=url,
                require_tty=False,
                now=1000.0 + 86401.0 * 2,
                stderr=io.StringIO(),
            )
            assert out is None
        assert state["requests"] == 2

        tty_out = maybe_notify_pypi_update(
            current_version="0.6.1",
            env={},
            cache_path=tmp_path / "vc_tty.json",
            index_url=url,
            require_tty=True,
            now=1000.0 + 86401.0 * 3,
            stderr=io.StringIO(),
        )
        assert tty_out is None
        assert state["requests"] == 2
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)
        time.sleep(0.01)
