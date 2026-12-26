"""Deterministic offline tests for v0.9.0 GitHub PR URLs and caller hints."""

from __future__ import annotations

import io
import json
import os
import subprocess
import uuid
from pathlib import Path

import pytest

from edere_eval.cli import main, parse_github_pr_url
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

    def __enter__(self) -> "_FakeResponse":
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
