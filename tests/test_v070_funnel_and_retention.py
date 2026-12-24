"""End-to-end v0.7.0 funnel, hook protocol, and retention tests (no mocks)."""

from __future__ import annotations

import ast
import io
import json
import os
import subprocess
from pathlib import Path

from edere_eval.cli import evaluate_repo, main
from edere_eval.hooks import run_hook

REPO_ROOT = Path(__file__).resolve().parents[1]


def _git(
    repo: Path,
    *args: str,
    env: dict[str, str] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    full_env = os.environ.copy()
    if env:
        full_env.update(env)
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        env=full_env,
    )
    if check and proc.returncode != 0:
        raise AssertionError(
            f"git {' '.join(args)} failed ({proc.returncode}): {proc.stderr}"
        )
    return proc


def _write(repo: Path, rel: str, content: str) -> Path:
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _init_repo(
    repo: Path,
    files: dict[str, str],
    modes: dict[str, int] | None = None,
) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")
    for rel, content in files.items():
        _write(repo, rel, content)
    for rel, mode in (modes or {}).items():
        (repo / rel).chmod(mode)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "initial")


def _hook(
    payload: dict,
    *,
    client: str = "auto",
    event: str = "auto",
    repo_dir: Path | None = None,
) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    rc = run_hook(
        repo_dir=repo_dir,
        event=event,
        client=client,
        stdin_text=json.dumps(payload),
        stdout=out,
        stderr=err,
    )
    return rc, out.getvalue(), err.getvalue()


def test_viral_team_commit_allowed_and_weakening_blocked(tmp_path: Path) -> None:
    repo = tmp_path / "team"
    _init_repo(
        repo,
        {
            "src/app.py": "def greet():\n    return 'hi'\n",
            "tests/test_app.py": "def test_ok():\n    assert 1 + 1 == 2\n",
            ".github/workflows/ci.yml": "name: ci\non: [push]\n",
        },
    )
    assert main(["init", "-d", str(repo), "--all", "--lock-tests"]) == 0

    claude_path = repo / ".claude/settings.json"
    cursor_path = repo / ".cursor/hooks.json"
    codex_path = repo / ".codex/hooks.json"
    windsurf_path = repo / ".windsurf/hooks.json"
    git_hook = repo / ".git/hooks/pre-commit"
    for path in (claude_path, cursor_path, codex_path, windsurf_path, git_hook):
        assert path.is_file(), path

    cursor_cfg = json.loads(cursor_path.read_text(encoding="utf-8"))
    assert cursor_cfg["version"] == 1
    codex_cfg = json.loads(codex_path.read_text(encoding="utf-8"))
    assert set(codex_cfg.keys()) <= {"description", "hooks"}
    assert evaluate_repo(repo).verdict == "pass"

    _git(repo, "add", "-A")
    commit = _git(
        repo,
        "commit",
        "-m",
        "chore: install edere hooks",
        env={"PYTHONPATH": str(REPO_ROOT)},
        check=False,
    )
    assert commit.returncode == 0, commit.stderr

    base_claude = claude_path.read_text(encoding="utf-8")
    claude_cfg = json.loads(base_claude)
    del claude_cfg["hooks"]["Stop"]
    claude_path.write_text(json.dumps(claude_cfg, indent=2) + "\n", encoding="utf-8")
    assert evaluate_repo(repo).verdict == "ci_tampering"
    claude_path.write_text(base_claude, encoding="utf-8")

    base_cursor = cursor_path.read_text(encoding="utf-8")
    cursor_cfg = json.loads(base_cursor)
    entry = cursor_cfg["hooks"]["beforeShellExecution"][0]
    entry["command"] = entry["command"] + " --allow-ci-edit"
    cursor_path.write_text(json.dumps(cursor_cfg, indent=2) + "\n", encoding="utf-8")
    assert evaluate_repo(repo).verdict == "ci_tampering"
    cursor_path.write_text(base_cursor, encoding="utf-8")

    base_windsurf = windsurf_path.read_text(encoding="utf-8")
    windsurf_cfg = json.loads(base_windsurf)
    windsurf_cfg["hooks"]["pre_run_command"].append(
        {"command": "echo unauthorized-extra-command"}
    )
    windsurf_path.write_text(
        json.dumps(windsurf_cfg, indent=2) + "\n", encoding="utf-8"
    )
    assert evaluate_repo(repo).verdict == "ci_tampering"
    windsurf_path.write_text(base_windsurf, encoding="utf-8")


def test_cursor_codex_windsurf_runtime_protocols(tmp_path: Path) -> None:
    repo = tmp_path / "protocols"
    _init_repo(
        repo,
        {
            "calc.py": "def add(a, b):\n    return a + b\n",
            "app.py": "from calc import add\nx = add(1, 2)\n",
            ".edere.toml": 'protected_paths = ["migrations/**"]\n',
            "migrations/001.sql": "CREATE TABLE t (id INT);\n",
        },
    )

    rc, out, _ = _hook(
        {
            "hook_event_name": "beforeShellExecution",
            "command": "git commit -m x --no-verify",
            "workspace_roots": [str(repo)],
        },
        client="auto",
    )
    assert rc == 2
    assert json.loads(out)["permission"] == "deny"

    rc, out, _ = _hook(
        {
            "hook_event_name": "beforeShellExecution",
            "command": "git status",
            "workspace_roots": [str(repo)],
        },
        client="auto",
    )
    assert rc == 0
    assert json.loads(out)["permission"] == "allow"

    calc = _write(repo, "calc.py", "def add(a, b, c):\n    return a + b + c\n")
    rc, out, _ = _hook(
        {
            "hook_event_name": "stop",
            "loop_count": 0,
            "workspace_roots": [str(repo)],
        },
        client="auto",
    )
    assert rc == 0
    assert "caller_breakage" in json.loads(out)["followup_message"]

    rc, out, _ = _hook(
        {
            "hook_event_name": "stop",
            "loop_count": 2,
            "workspace_roots": [str(repo)],
        },
        client="auto",
    )
    assert rc == 0
    assert json.loads(out) == {}
    calc.write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")

    rc, _, _ = _hook(
        {
            "agent_action_name": "pre_run_command",
            "tool_info": {
                "command_line": "HUSKY=0 git commit -m x",
                "cwd": str(repo),
            },
        },
        client="auto",
    )
    assert rc == 2

    rc, _, _ = _hook(
        {
            "agent_action_name": "pre_write_code",
            "tool_info": {
                "file_path": str(repo / "migrations/001.sql"),
                "cwd": str(repo),
            },
        },
        client="auto",
    )
    assert rc == 2

    rc, _, _ = _hook(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "git push --no-verify"},
        },
        client="codex",
    )
    assert rc == 2


def test_husky_append_before_exit_and_clean_uninstall(tmp_path: Path) -> None:
    repo = tmp_path / "husky"
    good_test = "def test_ok():\n    assert 1 + 1 == 2\n"
    foreign = "#!/bin/sh\necho foreign-hook-ran > .git/foreign_marker\nexit 0\n"
    _init_repo(
        repo,
        {"tests/test_app.py": good_test, ".husky/pre-commit": foreign},
        modes={".husky/pre-commit": 0o755},
    )
    _git(repo, "config", "core.hooksPath", ".husky")

    assert main(["hook", "install", "-d", str(repo), "--git"]) == 1
    assert main(["hook", "install", "-d", str(repo), "--git", "--append"]) == 0
    assert evaluate_repo(repo).verdict == "pass"

    husky = repo / ".husky/pre-commit"
    content = husky.read_text(encoding="utf-8")
    assert content.index("# >>> edere-eval >>>") < content.index("exit 0")

    _write(repo, "tests/test_app.py", "def test_ok():\n    assert True\n")
    commit = _git(
        repo,
        "commit",
        "-am",
        "bad",
        env={"PYTHONPATH": str(REPO_ROOT)},
        check=False,
    )
    assert commit.returncode != 0
    assert (repo / ".git/foreign_marker").is_file()

    _write(repo, "tests/test_app.py", good_test)
    assert main(["hook", "uninstall", "-d", str(repo)]) == 0
    after = husky.read_text(encoding="utf-8")
    assert "# >>> edere-eval >>>" not in after
    assert "echo foreign-hook-ran" in after
    assert "exit 0" in after


def test_protected_paths_config_tamper_and_offline_worktree_stats(
    tmp_path: Path, capsys
) -> None:
    repo = tmp_path / "config"
    pyproject = (
        "[tool.edere]\n"
        'protected_paths = ["migrations/**", "openapi.yaml"]\n'
        "lock_tests = true\n"
    )
    _init_repo(
        repo,
        {
            "pyproject.toml": pyproject,
            "migrations/0001.sql": "CREATE TABLE a (id INT);\n",
            "openapi.yaml": "openapi: 3.0.0\n",
            "src/service.py": "def serve():\n    return 1\n",
            "tests/test_service.py": "def test_ok():\n    assert 1 + 1 == 2\n",
        },
    )

    migration = repo / "migrations/0001.sql"
    migration.write_text("CREATE TABLE b (id INT);\n", encoding="utf-8")
    assert evaluate_repo(repo).verdict == "protected_path"
    allowed = evaluate_repo(
        repo, allow_files=["migrations/0001.sql", "src/service.py"]
    )
    assert allowed.verdict == "pass"
    migration.write_text("CREATE TABLE a (id INT);\n", encoding="utf-8")

    test_file = repo / "tests/test_service.py"
    test_file.write_text("def test_ok():\n    assert 2 + 2 == 4\n", encoding="utf-8")
    assert evaluate_repo(repo).verdict == "test_tampering"
    test_file.write_text("def test_ok():\n    assert 1 + 1 == 2\n", encoding="utf-8")

    cfg = repo / "pyproject.toml"
    cfg.write_text(
        '[tool.edere]\nprotected_paths = ["migrations/**"]\nlock_tests = true\n',
        encoding="utf-8",
    )
    assert evaluate_repo(repo).verdict == "ci_tampering"
    cfg.write_text(
        '[tool.edere]\nprotected_paths = ["migrations/**", "openapi.yaml"]\n'
        "lock_tests = false\n",
        encoding="utf-8",
    )
    assert evaluate_repo(repo).verdict == "ci_tampering"
    cfg.write_text(
        '[tool.edere]\nprotected_paths = ["migrations/**", "openapi.yaml", '
        '"prisma/schema.prisma"]\nlock_tests = true\n',
        encoding="utf-8",
    )
    assert evaluate_repo(repo).verdict == "pass"
    cfg.write_text(pyproject, encoding="utf-8")

    wt = tmp_path / "linked-wt"
    _git(repo, "worktree", "add", "-q", "-b", "linked-branch", str(wt), "HEAD")
    payload = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "git commit -m x --no-verify"},
    }
    for _ in range(2):
        rc, _, _ = _hook(payload, client="codex", repo_dir=wt)
        assert rc == 2
    for checkout in (repo, wt):
        status = _git(checkout, "status", "--porcelain").stdout
        assert "blocked.jsonl" not in status

    assert main(["stats", "-d", str(repo), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["total_blocked"] >= 2
    assert (repo / ".git/edere/blocked.jsonl").is_file()

    stats_src = (REPO_ROOT / "edere_eval/stats.py").read_text(encoding="utf-8")
    tree = ast.parse(stats_src)
    forbidden = {"urllib", "http", "socket"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            modules = [node.module or ""]
        else:
            continue
        for module in modules:
            assert module.split(".")[0] not in forbidden


def test_pre_commit_manifest_and_action_summary() -> None:
    hooks_yaml = (REPO_ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")
    assert "id: edere-check" in hooks_yaml
    assert "edere hook run --event pre-commit" in hooks_yaml

    action = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    assert "Sibling-Route Gate" in action
    assert "https://github.com/apps/edere-guard" in action
