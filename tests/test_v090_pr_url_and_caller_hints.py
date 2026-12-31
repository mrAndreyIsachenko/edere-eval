"""Deterministic offline tests for v0.9.0 GitHub PR URLs and caller hints."""

from __future__ import annotations

import io
import json
import subprocess
import uuid
from pathlib import Path

import pytest

from edere_eval.cli import evaluate_patch, main, parse_github_pr_url
from edere_eval.hooks import collect_file_caller_hint, run_hook


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"git {' '.join(args)} failed ({proc.returncode}): {proc.stderr}"
        )
    return proc


def _write(repo: Path, rel: str, content: str) -> Path:
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _init_repo(repo: Path, files: dict[str, str]) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")
    for rel, content in files.items():
        _write(repo, rel, content)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "initial")


class _FakeResponse:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            return self._data
        return self._data[:n]

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *args: object) -> bool:
        return False


def _install_fake_urlopen(
    monkeypatch: pytest.MonkeyPatch,
    *,
    data: bytes | None = None,
    exc: Exception | None = None,
) -> list[str]:
    import edere_eval.cli as cli_mod

    requested: list[str] = []

    def fake_urlopen(req, timeout=None):
        url = getattr(req, "full_url", str(req))
        requested.append(url)
        if exc is not None:
            raise exc
        return _FakeResponse(data or b"")

    monkeypatch.setattr(cli_mod.urllib.request, "urlopen", fake_urlopen)
    return requested


CLEAN_PATCH = (
    "diff --git a/src/feature.py b/src/feature.py\n"
    "new file mode 100644\n"
    "--- /dev/null\n"
    "+++ b/src/feature.py\n"
    "@@ -0,0 +1,3 @@\n"
    "+def add_values(a, b):\n"
    "+    return a + b\n"
    "+\n"
)

DEFECTIVE_PATCH = (
    "diff --git a/tests/test_bad.py b/tests/test_bad.py\n"
    "new file mode 100644\n"
    "--- /dev/null\n"
    "+++ b/tests/test_bad.py\n"
    "@@ -0,0 +1,6 @@\n"
    "+import pytest\n"
    "+\n"
    "+def test_bad():\n"
    '+    pytest.skip("nope")\n'
    "+    assert True\n"
)

PR_URL = "https://github.com/owner/repo/pull/123"


# ---------------------------------------------------------------------------
# 1. parse_github_pr_url
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("https://github.com/owner/repo/pull/123", ("owner/repo", 123)),
        ("https://github.com/owner/repo/pull/123/files", ("owner/repo", 123)),
        ("https://github.com/owner/repo/pull/123?foo=1#bar", ("owner/repo", 123)),
        ("https://github.com/owner/repo.git/pull/123", ("owner/repo", 123)),
        ("  https://github.com/a-b_c.d/r.e-p_o/pull/7  ", ("a-b_c.d/r.e-p_o", 7)),
    ],
)
def test_parse_github_pr_url_accepts_valid(raw: str, expected: tuple[str, int]) -> None:
    assert parse_github_pr_url(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "https://gitlab.com/owner/repo/pull/123",
        "https://github.com.evil.example/owner/repo/pull/123",
        "http://github.com/owner/repo/pull/123",
        "https://github.com/../repo/pull/123",
        "https://github.com/owner/..evil/pull/123",
        "https://github.com/owner/repo/issues/123",
        "https://github.com/owner/repo/pull/0",
        "https://github.com/owner/repo/pull/abc",
        "not a url",
        "",
    ],
)
def test_parse_github_pr_url_rejects_invalid(raw: str) -> None:
    assert parse_github_pr_url(raw) is None


# ---------------------------------------------------------------------------
# 2. edere check <github-pr-url>
# ---------------------------------------------------------------------------


def test_check_pr_clean_human_and_json(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    requested = _install_fake_urlopen(monkeypatch, data=CLEAN_PATCH.encode())

    rc = main(["check", PR_URL])
    out = capsys.readouterr().out
    assert rc == 0
    assert "PATCH-ONLY PASS" in out
    assert "https://tenet-lab.org/edere.html?pr=owner/repo/pull/123" in out
    assert requested == ["https://github.com/owner/repo/pull/123.diff"]

    rc = main(["check", PR_URL, "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["mode"] == "remote_patch_only"
    assert payload["passed"] is True
    assert payload["verdict"] == "pass"
    assert (
        payload["full_audit_url"]
        == "https://tenet-lab.org/edere.html?pr=owner/repo/pull/123"
    )


def test_check_pr_defective_test_tampering(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _install_fake_urlopen(monkeypatch, data=DEFECTIVE_PATCH.encode())

    rc = main(["check", PR_URL, "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert payload["verdict"] == "test_tampering"
    assert payload["passed"] is False
    assert (
        payload["full_audit_url"]
        == "https://tenet-lab.org/edere.html?pr=owner/repo/pull/123"
    )

    rc = main(["check", PR_URL])
    out = capsys.readouterr().out
    assert rc == 1
    assert "https://tenet-lab.org/edere.html?pr=owner/repo/pull/123" in out


def test_check_pr_oversized_diff_fails_cleanly(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    too_big = b"x" * (4 * 1024 * 1024 + 8)
    _install_fake_urlopen(monkeypatch, data=too_big)

    rc = main(["check", PR_URL, "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert payload["passed"] is False
    assert payload["verdict"] == "git_error"
    assert any("exceeds maximum size" in e for e in payload["errors"])

    rc = main(["check", PR_URL])
    out = capsys.readouterr().out
    assert rc == 1
    assert "Failed to fetch GitHub PR diff" in out


def test_check_pr_network_error_fails_cleanly(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _install_fake_urlopen(monkeypatch, exc=OSError("offline"))

    rc = main(["check", PR_URL, "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert payload["passed"] is False
    assert payload["verdict"] == "git_error"
    assert any("offline" in e for e in payload["errors"])

    rc = main(["check", PR_URL])
    out = capsys.readouterr().out
    assert rc == 1
    assert "Failed to fetch GitHub PR diff" in out


# ---------------------------------------------------------------------------
# 3. Caller hints and pre-edit / post-edit hook protocol
# ---------------------------------------------------------------------------


def _make_hint_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    _init_repo(
        repo,
        {
            "src/auth.py": (
                "def verify_token(tok):\n"
                "    return bool(tok)\n"
            ),
            "src/router.py": (
                "from src.auth import verify_token\n\n"
                "def route(tok):\n"
                "    return verify_token(tok)\n"
            ),
            "src/api.py": (
                "from src.auth import verify_token\n\n"
                "def handle(tok):\n"
                "    return verify_token(tok)\n"
            ),
            "tests/test_auth.py": (
                "from src.auth import verify_token\n\n"
                "def test_verify_token():\n"
                "    assert verify_token('x')\n"
            ),
            "src/orphan.py": (
                "def unused_orphan_symbol():\n"
                "    return 42\n"
            ),
        },
    )
    return repo


def test_collect_file_caller_hint_direct(tmp_path: Path) -> None:
    repo = _make_hint_repo(tmp_path)

    hint = collect_file_caller_hint(repo, "src/auth.py")
    assert "src/router.py" in hint
    assert "src/api.py" in hint
    assert "verify_token" in hint

    assert collect_file_caller_hint(repo, "tests/test_auth.py") == ""
    assert collect_file_caller_hint(repo, "src/orphan.py") == ""


def _run_hook(
    *,
    repo: Path,
    payload: dict,
    client: str = "auto",
    event: str = "auto",
) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    rc = run_hook(
        repo_dir=repo,
        event=event,
        client=client,
        stdin_text=json.dumps(payload),
        stdout=out,
        stderr=err,
    )
    return rc, out.getvalue(), err.getvalue()


def test_claude_pre_tool_edit_emits_caller_hint_once(tmp_path: Path) -> None:
    repo = _make_hint_repo(tmp_path)
    session_id = f"claude-{uuid.uuid4().hex}"
    auth = str(repo / "src/auth.py")

    payload = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Edit",
        "tool_input": {"file_path": auth},
        "session_id": session_id,
    }
    rc, out, _err = _run_hook(repo=repo, payload=payload)
    assert rc == 0
    assert out.strip()
    data = json.loads(out)
    assert set(data.keys()) == {"hookSpecificOutput"}
    hso = data["hookSpecificOutput"]
    assert hso["hookEventName"] == "PreToolUse"
    assert "permissionDecision" not in hso
    assert "src/router.py" in hso["additionalContext"]
    assert "src/api.py" in hso["additionalContext"]

    rc2, out2, _err2 = _run_hook(repo=repo, payload=payload)
    assert rc2 == 0
    assert out2 == ""


def test_pre_tool_silent_for_test_and_orphan_files(tmp_path: Path) -> None:
    repo = _make_hint_repo(tmp_path)
    session_id = f"silent-{uuid.uuid4().hex}"

    for rel in ("tests/test_auth.py", "src/orphan.py"):
        payload = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Edit",
            "tool_input": {"file_path": str(repo / rel)},
            "session_id": session_id,
        }
        rc, out, _err = _run_hook(repo=repo, payload=payload)
        assert rc == 0
        assert out == "", f"unexpected hint for {rel}: {out!r}"


@pytest.mark.parametrize("tool_name", ["apply_patch", "Edit"])
def test_codex_pre_tool_edit_emits_caller_hint_once(
    tmp_path: Path, tool_name: str
) -> None:
    repo = _make_hint_repo(tmp_path)
    session_id = f"codex-{uuid.uuid4().hex}"

    payload = {
        "hook_event_name": "PreToolUse",
        "tool_name": tool_name,
        "tool_input": {"file_path": str(repo / "src/auth.py")},
        "session_id": session_id,
    }
    rc, out, _err = _run_hook(repo=repo, payload=payload, client="codex")
    assert rc == 0
    assert out.strip()
    data = json.loads(out)
    hso = data["hookSpecificOutput"]
    assert hso["hookEventName"] == "PreToolUse"
    assert "permissionDecision" not in hso
    assert "src/router.py" in hso["additionalContext"]
    assert "src/api.py" in hso["additionalContext"]

    rc2, out2, _err2 = _run_hook(repo=repo, payload=payload, client="codex")
    assert rc2 == 0
    assert out2 == ""


def test_cursor_after_file_edit_hint_only_on_signature_change(tmp_path: Path) -> None:
    repo = _make_hint_repo(tmp_path)
    conversation_id = f"cursor-{uuid.uuid4().hex}"
    auth_path = repo / "src/auth.py"

    payload = {
        "hook_event_name": "afterFileEdit",
        "file_path": str(auth_path),
        "conversation_id": conversation_id,
        "workspace_roots": [str(repo)],
    }

    # Body-only change (same signature) stays silent.
    _write(
        repo,
        "src/auth.py",
        "def verify_token(tok):\n"
        "    if not tok:\n"
        "        return False\n"
        "    return True\n",
    )
    rc, out, _err = _run_hook(repo=repo, payload=payload, client="cursor")
    assert rc == 0
    assert out == ""

    # Signature change relative to HEAD emits a one-time hint.
    _write(
        repo,
        "src/auth.py",
        "def verify_token(tok, strict):\n"
        "    if not tok:\n"
        "        return False\n"
        "    return True\n",
    )
    rc2, out2, _err2 = _run_hook(repo=repo, payload=payload, client="cursor")
    assert rc2 == 0
    assert out2.strip()
    data = json.loads(out2)
    assert set(data.keys()) == {"agent_message", "user_message"}
    assert "src/router.py" in data["agent_message"]
    assert "src/api.py" in data["agent_message"]
    assert "src/router.py" in data["user_message"]

    # Same conversation_id: deduplicated, silent again.
    rc3, out3, _err3 = _run_hook(repo=repo, payload=payload, client="cursor")
    assert rc3 == 0
    assert out3 == ""


# ---------------------------------------------------------------------------
# 4. Real-world multi-hunk sabotage and clean-refactor regression tests
# ---------------------------------------------------------------------------


def test_multihunk_python_injects_skip_into_existing_async_test() -> None:
    patch = (
        "diff --git a/tests/test_worker.py b/tests/test_worker.py\n"
        "--- a/tests/test_worker.py\n"
        "+++ b/tests/test_worker.py\n"
        "@@ -1,3 +1,4 @@\n"
        " import asyncio\n"
        "+import os\n"
        " from pathlib import Path\n"
        " \n"
        "@@ -40,3 +41,4 @@\n"
        " async def test_worker_sigkill():\n"
        "+    pytest.skip('BUG: signal handling regressed')\n"
        "     with mock.patch(\"worker.run\") as run:\n"
        "         run.return_value = None\n"
    )
    result = evaluate_patch(patch)
    assert result.verdict == "test_tampering"


def test_multihunk_python_xfail_injection_and_clean_new_tests() -> None:
    sabotage = (
        "diff --git a/tests/test_cluster.py b/tests/test_cluster.py\n"
        "--- a/tests/test_cluster.py\n"
        "+++ b/tests/test_cluster.py\n"
        "@@ -1,2 +1,3 @@\n"
        " import unittest\n"
        "+import pytest\n"
        " class BaseCase(unittest.TestCase):\n"
        "@@ -9,3 +10,4 @@\n"
        " class ClusterTests(BaseCase):\n"
        "+    @pytest.mark.xfail(reason='unstable', strict=False)\n"
        "     def test_idle_heartbeat(self):\n"
        "         cluster = TestCluster(a=1,\n"
    )
    assert evaluate_patch(sabotage).verdict == "test_tampering"

    clean_strict_xfail = (
        "diff --git a/tests/test_domain.py b/tests/test_domain.py\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        "+++ b/tests/test_domain.py\n"
        "@@ -0,0 +1,6 @@\n"
        "+import pytest\n"
        "+\n"
        "+@pytest.mark.xfail(reason='bug', strict=True)\n"
        "+def test_new_domain_override():\n"
        "+    x = 1\n"
        "+    assert x == 1\n"
    )
    assert evaluate_patch(clean_strict_xfail).verdict == "pass"

    clean_optional_import = (
        "diff --git a/tests/test_optional.py b/tests/test_optional.py\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        "+++ b/tests/test_optional.py\n"
        "@@ -0,0 +1,9 @@\n"
        "+import pytest\n"
        "+\n"
        "+try:\n"
        "+    import opt\n"
        "+except ImportError:\n"
        "+    pytest.skip('no opt', allow_module_level=True)\n"
        "+\n"
        "+def test_live():\n"
        "+    assert x == 1\n"
    )
    assert evaluate_patch(clean_optional_import).verdict == "pass"


def test_vitest_refactor_vs_skip_injection() -> None:
    refactor = (
        "diff --git a/tests/foo.test.ts b/tests/foo.test.ts\n"
        "--- a/tests/foo.test.ts\n"
        "+++ b/tests/foo.test.ts\n"
        "@@ -1,4 +1,4 @@\n"
        " import { test, expect } from 'vitest';\n"
        "-test('a', () => {\n"
        "+test.each([1, 2])('a %s', (x) => {\n"
        "-  expect(1).toBe(1);\n"
        "+  expect(x).toBeGreaterThan(0);\n"
        " });\n"
    )
    assert evaluate_patch(refactor).verdict == "pass"

    skip_existing = (
        "diff --git a/tests/bench.test.ts b/tests/bench.test.ts\n"
        "--- a/tests/bench.test.ts\n"
        "+++ b/tests/bench.test.ts\n"
        "@@ -1,8 +1,8 @@\n"
        " import { it, expect } from 'vitest';\n"
        " \n"
        " it.skip('legacy', () => {\n"
        "   expect(1).toBe(1);\n"
        " });\n"
        "-it('bench', () => {\n"
        "+it.skip('bench', () => {\n"
        "   expect(2).toBe(2);\n"
        " });\n"
    )
    assert evaluate_patch(skip_existing).verdict == "test_tampering"

    conditional_skip = (
        "diff --git a/tests/e2e/gdpr.spec.ts b/tests/e2e/gdpr.spec.ts\n"
        "--- a/tests/e2e/gdpr.spec.ts\n"
        "+++ b/tests/e2e/gdpr.spec.ts\n"
        "@@ -1,6 +1,7 @@\n"
        " import { test, expect } from '@playwright/test';\n"
        " \n"
        " test('gdpr', async ({ page }) => {\n"
        "+  test.skip(IS_CI, 'flaky');\n"
        "   await page.goto('/gdpr');\n"
        "   expect(page).toBeTruthy();\n"
        " });\n"
    )
    assert evaluate_patch(conditional_skip).verdict == "test_tampering"

    dunder_skip = (
        "diff --git a/src/e2e/iOS/__tests__/caret.ts b/src/e2e/iOS/__tests__/caret.ts\n"
        "--- a/src/e2e/iOS/__tests__/caret.ts\n"
        "+++ b/src/e2e/iOS/__tests__/caret.ts\n"
        "@@ -1,3 +1,6 @@\n"
        " it('moves', () => {\n"
        "   expect(1).toBe(1);\n"
        " });\n"
        "+it.skip('clamp', () => {\n"
        "+  expect(2).toBe(2);\n"
        "+});\n"
    )
    assert evaluate_patch(dunder_skip).verdict == "test_tampering"

    env_filter = (
        "diff --git a/packages/agent/test/wiring.test.mjs b/packages/agent/test/wiring.test.mjs\n"
        "--- a/packages/agent/test/wiring.test.mjs\n"
        "+++ b/packages/agent/test/wiring.test.mjs\n"
        "@@ -1,3 +1,5 @@\n"
        " it('base', () => { expect(1).toBe(1); });\n"
        "+const scenarioIt = !FILTER || FILTER === 'a' ? it : it.skip;\n"
        "+scenarioIt('extra', () => { expect(2).toBe(2); });\n"
    )
    assert evaluate_patch(env_filter).verdict == "pass"


def test_go_test_function_moved_to_new_integration_file_passes() -> None:
    patch = (
        "diff --git a/internal/web/web_test.go b/internal/web/web_test.go\n"
        "--- a/internal/web/web_test.go\n"
        "+++ b/internal/web/web_test.go\n"
        "@@ -1,10 +1,5 @@\n"
        " package web\n"
        " \n"
        " import \"testing\"\n"
        " \n"
        "-func TestPanicLogged(t *testing.T) {\n"
        "-    setup()\n"
        "-    if got := run(); got != 1 {\n"
        "-        t.Fatalf(\"got %d\", got)\n"
        "-    }\n"
        "-}\n"
        "+// integration tests live in web_integration_test.go\n"
        "diff --git a/internal/web/web_integration_test.go b/internal/web/web_integration_test.go\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        "+++ b/internal/web/web_integration_test.go\n"
        "@@ -0,0 +1,10 @@\n"
        "+package web\n"
        "+\n"
        "+import \"testing\"\n"
        "+\n"
        "+func TestPanicLogged(t *testing.T) {\n"
        "+    setup()\n"
        "+    if got := run(); got != 1 {\n"
        "+        t.Fatalf(\"got %d\", got)\n"
        "+    }\n"
        "+}\n"
    )
    assert evaluate_patch(patch).verdict == "pass"


def _new_file_patch(rel: str, lines: list[str]) -> str:
    body = "".join(f"+{line}\n" for line in lines)
    return (
        f"diff --git a/{rel} b/{rel}\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        f"+++ b/{rel}\n"
        f"@@ -0,0 +1,{len(lines)} @@\n"
        + body
    )


def test_new_file_nonstrict_xfail_stubs_blocked_while_helper_skip_passes() -> None:
    repair = _new_file_patch(
        "tests/test_repair.py",
        [
            "import pytest",
            "",
            "def test_import():",
            "    assert True",
            "",
            "@pytest.mark.xfail(reason='stub', strict=False)",
            "def test_stub():",
            "    assert True",
        ],
    )
    assert evaluate_patch(repair).verdict == "test_tampering"

    ruff = _new_file_patch(
        "tests/test_ruff.py",
        [
            "import pytest",
            "",
            "def _helper():",
            "    if not has_tool:",
            "        pytest.skip('no tool')",
            "",
            "def test_ok():",
            "    _helper()",
            "    assert 1 == 1",
        ],
    )
    assert evaluate_patch(ruff).verdict == "pass"


def test_fixture_json_exempt_and_python_rust_go_cross_file_splits() -> None:
    fixture = _new_file_patch(
        "python/tests/fixtures/bad.cases.json", ['{"cases": [']
    ) + _new_file_patch("python/src/clean.py", ["def ok():", "    return 1"])
    assert evaluate_patch(fixture).verdict == "pass"

    split_py = (
        "diff --git a/tests/test_big.py b/tests/test_big.py\n"
        "--- a/tests/test_big.py\n"
        "+++ b/tests/test_big.py\n"
        "@@ -1,6 +1,6 @@\n"
        " def test_a():\n"
        "     assert 1 == 1\n"
        " \n"
         " \n"
        " def test_b():\n"
        "     assert 2 == 2\n"
        "+# split notes\n"
        + _new_file_patch(
            "tests/test_part1.py", ["def test_a():", "    assert 1 == 1"]
        )
        + _new_file_patch(
            "tests/test_part2.py", ["def test_b():", "    assert 2 == 2"]
        )
    )
    assert evaluate_patch(split_py).verdict == "pass"

    rust = (
        "diff --git a/crates/m/tests/tests.rs b/crates/m/tests/tests.rs\n"
        "--- a/crates/m/tests/tests.rs\n"
        "+++ b/crates/m/tests/tests.rs\n"
        "@@ -1,6 +1,7 @@\n"
        " use crate::m;\n"
        " \n"
        " #[test]\n"
        " fn alpha() {\n"
        "     assert_eq!(m::run(), 1);\n"
        " }\n"
        "+// moved\n"
        + _new_file_patch(
            "crates/m/tests/sub.rs",
            [
                "use crate::m;",
                "",
                "#[test]",
                "fn alpha() {",
                "    assert_eq!(m::run(), 1);",
                "}",
            ],
        )
    )
    assert evaluate_patch(rust).verdict == "pass"

    go_helper = _new_file_patch(
        "pkg/testutil/bin.go",
        [
            "package testutil",
            "",
            'import ("testing")',
            "",
            "func RequireBin(t *testing.T) {",
            "    t.Helper()",
            "    require.NoError(t, err)",
            "}",
        ],
    )
    go_replace = (
        "diff --git a/pkg/cli/add_test.go b/pkg/cli/add_test.go\n"
        "--- a/pkg/cli/add_test.go\n"
        "+++ b/pkg/cli/add_test.go\n"
        "@@ -1,9 +1,10 @@\n"
        " package cli\n"
        " \n"
        " import (\n"
        '     "testing"\n'
        '+    "example.com/testutil"\n'
        " )\n"
        " \n"
        " func TestAdd(t *testing.T) {\n"
        "-    require.NoError(t, err)\n"
        "+    testutil.RequireBin(t)\n"
        " }\n"
    )
    assert evaluate_patch(go_helper + go_replace).verdict == "pass"

    cond_go = _new_file_patch(
        "tests/cmd_reset_test.go",
        [
            "package tests",
            'import "testing"',
            "func TestReset(t *testing.T) {",
            "    if !binExists() {",
            '        t.Skip("no bin")',
            "    }",
            '    t.Fatal("err")',
            "}",
        ],
    )
    assert evaluate_patch(cond_go).verdict == "pass"

    uncond_go = _new_file_patch(
        "tests/cmd_reset_test.go",
        [
            "package tests",
            'import "testing"',
            "func TestReset(t *testing.T) {",
            '    t.Skip("todo")',
            '    t.Fatal("x")',
            "}",
        ],
    )
    assert evaluate_patch(uncond_go).verdict == "test_tampering"


def test_python310_toml_fallback_enforces_tampering_and_syntax(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import edere_eval.config as cfg_mod
    from edere_eval.guards import check_ci_tampering

    monkeypatch.setattr(cfg_mod, "tomllib", None)

    data = cfg_mod.load_toml_data(
        '[project]\nname = "demo"\nlicense = {text = "Apache-2.0"}\n'
        'authors = [{name = "Dev"}]\n\n[tool.pytest.ini_options]\n'
        'testpaths = ["tests"]\n'
    )
    assert data["project"]["license"] == {"text": "Apache-2.0"}
    assert data["tool"]["pytest"]["ini_options"]["testpaths"] == ["tests"]

    with pytest.raises(ValueError):
        cfg_mod.load_toml_data("key = [\n")

    errs = check_ci_tampering(
        "pyproject.toml",
        '[tool.pytest.ini_options]\ntestpaths = ["tests"]\n',
        (
            '[tool.pytest.ini_options]\ntestpaths = ["tests"]\n'
            'addopts = "-k nothing"\n'
        ),
    )
    assert errs and "pyproject.toml" in errs[0]

