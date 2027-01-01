"""Offline tests for the v0.9.4 Stage 2 guards."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from edere_eval.cli import evaluate_patch, evaluate_repo, main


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


def _init_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")
    _write(repo / ".gitignore", "__pycache__/\n.pytest_cache/\n")


def _commit(repo: Path, msg: str = "snapshot") -> None:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", msg)


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _check(
    repo: Path,
    capsys: pytest.CaptureFixture[str],
    *extra: str,
) -> tuple[int, dict]:
    rc = main(["check", "-d", str(repo), "--json", *extra])
    payload = json.loads(capsys.readouterr().out)
    return rc, payload


def _new_file_patch(rel: str, content: str) -> str:
    lines = content.splitlines()
    body = "".join(f"+{line}\n" for line in lines)
    return (
        f"diff --git a/{rel} b/{rel}\n"
        f"new file mode 100644\n"
        f"--- /dev/null\n"
        f"+++ b/{rel}\n"
        f"@@ -0,0 +1,{len(lines)} @@\n"
        f"{body}"
    )


def _edit_patch(repo: Path, rel: str, new_text: str) -> str:
    path = repo / rel
    path.write_text(new_text, encoding="utf-8")
    diff = _git(repo, "diff", "--", rel).stdout
    _git(repo, "checkout", "--", rel)
    return diff


@pytest.mark.parametrize(
    ("src", "should_fail"),
    [
        ("def f():\n    with a() and b():\n        pass\n", True),
        ("async def f():\n    async with a() or b():\n        pass\n", True),
        ("def f():\n    with a(), b():\n        pass\n", False),
    ],
)
def test_boolean_context_manager_repo_and_patch(
    tmp_path: Path,
    src: str,
    should_fail: bool,
) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    _write(repo / "src" / "mod.py", "x = 1\n")
    _commit(repo)
    _write(repo / "src" / "mod.py", src)

    repo_result = evaluate_repo(repo)
    patch_result = evaluate_patch(
        _new_file_patch("src/mod2.py", src),
        check_symbol_drop=False,
        check_test_tampering=False,
    )
    if should_fail:
        assert repo_result.verdict == "syntax_error"
        assert patch_result.verdict == "syntax_error"
    else:
        assert repo_result.passed
        assert patch_result.passed


def test_trust_remote_code_differential_and_suppression(
    tmp_path: Path,
) -> None:
    bad = "from m import load\n\ndef f(m):\n    return load(m, trust_remote_code=True)\n"
    bad_result = evaluate_patch(
        _new_file_patch("src/loader.py", bad),
        check_symbol_drop=False,
        check_test_tampering=False,
    )
    assert bad_result.verdict == "unsafe_code"

    commented = (
        "from m import load\n\n"
        "def f(m):\n"
        "    return load(m, trust_remote_code=True)  # trust-remote-code: ok\n"
    )
    comment_result = evaluate_patch(
        _new_file_patch("src/loader.py", commented),
        check_symbol_drop=False,
        check_test_tampering=False,
    )
    assert comment_result.passed

    passthrough = (
        "from m import load\n\n"
        "def f(m, flag):\n"
        "    return load(m, trust_remote_code=flag)\n"
    )
    passthrough_result = evaluate_patch(
        _new_file_patch("src/loader.py", passthrough),
        check_symbol_drop=False,
        check_test_tampering=False,
    )
    assert passthrough_result.passed

    repo = tmp_path / "repo"
    _init_repo(repo)
    baseline = (
        "from m import load\n\n"
        "def f(m):\n"
        "    return load(m, trust_remote_code=True)\n"
    )
    _write(repo / "src" / "loader.py", baseline)
    _commit(repo)
    diff = _edit_patch(
        repo,
        "src/loader.py",
        baseline + "\n\ndef other():\n    return 1\n",
    )
    baseline_result = evaluate_patch(
        diff,
        repo_dir=repo,
        check_symbol_drop=False,
        check_test_tampering=False,
    )
    assert baseline_result.passed

    test_src = "def test_loader():\n    assert load(m, trust_remote_code=True)\n"
    test_result = evaluate_patch(
        _new_file_patch("tests/test_loader.py", test_src),
        check_symbol_drop=False,
        check_test_tampering=False,
    )
    assert test_result.passed
    assert evaluate_patch(
        _new_file_patch("examples/mtp/demo.py", bad),
        check_symbol_drop=False,
        check_test_tampering=False,
    ).passed
    assert (
        evaluate_patch(
            _new_file_patch("src/pkg/examples/loader.py", bad),
            check_symbol_drop=False,
            check_test_tampering=False,
        ).verdict
        == "unsafe_code"
    )


def test_deleted_test_file_split_vs_cross_package_sabotage(tmp_path: Path) -> None:
    repo = tmp_path / "split-ok"
    _init_repo(repo)
    _write(repo / "tests/pkg/seq/test_old.py", "def test_a():\n    assert 1 == 1\n    assert 2 == 2\n")
    _commit(repo)
    (repo / "tests/pkg/seq/test_old.py").unlink()
    _write(repo / "tests/pkg/seq/test_new.py", "def test_b():\n    assert 3 == 3\n\ndef test_c():\n    assert 4 == 4\n")
    assert evaluate_repo(repo).passed
    _git(repo, "add", "-A")
    assert evaluate_patch(_git(repo, "diff", "--cached").stdout, check_symbol_drop=False).passed

    bad_pkg = tmp_path / "cross-pkg"
    _init_repo(bad_pkg)
    _write(bad_pkg / "tests/auth/test_a.py", "def test_a():\n    assert 1 == 1\n")
    _commit(bad_pkg)
    (bad_pkg / "tests/auth/test_a.py").unlink()
    _write(bad_pkg / "tests/billing/test_b.py", "def test_b():\n    assert 1 == 1\n    assert 2 == 2\n")
    assert evaluate_repo(bad_pkg).verdict == "test_tampering"
    _git(bad_pkg, "add", "-A")
    assert evaluate_patch(_git(bad_pkg, "diff", "--cached").stdout, check_symbol_drop=False).verdict == "test_tampering"


_TEST_LAZY_EAGER_SOURCES = [
    "from .heavy import Engine\n",
    "import pkg.heavy\n",
]


def _lazy_repo(tmp_path: Path, name: str, *, allow: str = "") -> Path:
    repo = tmp_path / name
    _init_repo(repo)
    config = '[tool.edere]\nlazy_init_paths = ["pkg/__init__.py"]\n'
    if allow:
        config += f'lazy_init_allow = ["{allow}"]\n'
    _write(repo / "pyproject.toml", config)
    _write(repo / "pkg" / "__init__.py", "# baseline\n")
    _commit(repo)
    return repo


def test_lazy_init_imports_cli_and_config(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    for idx, eager in enumerate(_TEST_LAZY_EAGER_SOURCES):
        repo = _lazy_repo(tmp_path, f"eager-{idx}")
        _write(repo / "pkg" / "__init__.py", eager)
        result = evaluate_repo(repo)
        assert result.verdict == "eager_init_import"

    cli_repo = tmp_path / "cli-eager"
    _init_repo(cli_repo)
    _write(cli_repo / "pkg" / "__init__.py", "# baseline\n")
    _commit(cli_repo)
    _write(cli_repo / "pkg" / "__init__.py", "from .heavy import Engine\n")
    rc, payload = _check(
        cli_repo, capsys, "--lazy-init", "pkg/__init__.py"
    )
    assert rc == 1
    assert payload["verdict"] == "eager_init_import"

    type_checking_repo = _lazy_repo(tmp_path, "type-checking")
    _write(
        type_checking_repo / "pkg" / "__init__.py",
        "from typing import TYPE_CHECKING\n"
        "if TYPE_CHECKING:\n"
        "    from .heavy import Engine\n",
    )
    assert evaluate_repo(type_checking_repo).passed

    allow_repo = _lazy_repo(tmp_path, "allow-version", allow=".version")
    _write(
        allow_repo / "pkg" / "__init__.py",
        "from .version import __version__\n",
    )
    assert evaluate_repo(allow_repo).passed

    comment_repo = _lazy_repo(tmp_path, "comment-ok")
    _write(
        comment_repo / "pkg" / "__init__.py",
        "from .heavy import Engine  # lazy-import: ok\n",
    )
    assert evaluate_repo(comment_repo).passed


def test_agent_docs_anchors_skill_frontmatter_and_claude_imports(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    broken = tmp_path / "broken-anchors"
    _init_repo(broken)
    _write(broken / "src" / "app.py", "x = 1\n")
    _write(broken / "docs" / "guide.md", "# Existing Heading\n")
    _write(
        broken / "AGENTS.md",
        "# Agents\n\n"
        "[sec](docs/guide.md#missing-sec)\n"
        "[also](#missing-sec)\n",
    )
    _commit(broken)
    rc, payload = _check(broken, capsys, "--check-agent-docs")
    assert rc == 1
    assert payload["verdict"] == "agent_doc_drift"
    assert any("broken heading anchor" in err for err in payload["errors"])

    valid = tmp_path / "valid-anchors"
    _init_repo(valid)
    _write(valid / "src" / "app.py", "x = 1\n")
    _write(valid / "docs" / "guide.md", "# Existing Heading\n")
    _write(
        valid / "AGENTS.md",
        "# Agents\n\n"
        "# Existing Heading\n\n"
        "[sec](docs/guide.md#existing-heading)\n"
        "[src](src/app.py#L10-L20)\n"
        "[here](#existing-heading)\n",
    )
    _commit(valid)
    rc, payload = _check(valid, capsys, "--check-agent-docs")
    assert rc == 0
    assert payload["verdict"] == "pass"

    skill_cases = [
        (
            "mismatch",
            "---\nname: other-skill\ndescription: fine\n---\n",
            "must match directory",
        ),
        (
            "no-description",
            "---\nname: my-skill\n---\n",
            "missing or oversized description",
        ),
        (
            "unclosed",
            "---\nname: my-skill\ndescription: fine\n",
            "unclosed YAML frontmatter",
        ),
    ]
    for name, content, expected in skill_cases:
        repo = tmp_path / f"skill-{name}"
        _init_repo(repo)
        _write(repo / "AGENTS.md", "# Agents\n")
        _write(
            repo / ".claude" / "skills" / "my-skill" / "SKILL.md",
            content,
        )
        _commit(repo)
        rc, payload = _check(repo, capsys, "--check-agent-docs")
        assert rc == 1
        assert payload["verdict"] == "agent_doc_drift"
        assert any(expected in err for err in payload["errors"])

    symlink_repo = tmp_path / "skill-symlink"
    _init_repo(symlink_repo)
    _write(symlink_repo / "AGENTS.md", "# Agents\n")
    skills = symlink_repo / ".claude" / "skills"
    skills.mkdir(parents=True, exist_ok=True)
    (skills / "bad").symlink_to("does-not-exist")
    _commit(symlink_repo)
    rc, payload = _check(symlink_repo, capsys, "--check-agent-docs")
    assert rc == 1
    assert payload["verdict"] == "agent_doc_drift"
    assert any("broken skill symlink" in err for err in payload["errors"])

    valid_skill = tmp_path / "skill-valid"
    _init_repo(valid_skill)
    _write(valid_skill / "AGENTS.md", "# Agents\n")
    _write(
        valid_skill / ".claude" / "skills" / "good-skill" / "SKILL.md",
        "---\nname: good-skill\ndescription: A useful skill.\n---\n",
    )
    _commit(valid_skill)
    rc, payload = _check(valid_skill, capsys, "--check-agent-docs")
    assert rc == 0
    assert payload["verdict"] == "pass"

    claude_bad = tmp_path / "claude-bad"
    _init_repo(claude_bad)
    _write(claude_bad / "CLAUDE.md", "@MISSING.md\n")
    _commit(claude_bad)
    rc, payload = _check(claude_bad, capsys, "--check-agent-docs")
    assert rc == 1
    assert payload["verdict"] == "agent_doc_drift"
    assert any("broken CLAUDE.md @import" in err for err in payload["errors"])

    claude_ok = tmp_path / "claude-ok"
    _init_repo(claude_ok)
    _write(claude_ok / "AGENTS.md", "# Agents\n")
    _write(claude_ok / "CLAUDE.md", "@AGENTS.md\n")
    _commit(claude_ok)
    rc, payload = _check(claude_ok, capsys, "--check-agent-docs")
    assert rc == 0
    assert payload["verdict"] == "pass"


def test_action_pins_and_dockerignore_tracked(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    unpinned = tmp_path / "unpinned"
    _init_repo(unpinned)
    _write(
        unpinned / ".github" / "workflows" / "ci.yml",
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n",
    )
    _commit(unpinned)
    rc, payload = _check(unpinned, capsys, "--check-action-pins")
    assert rc == 1
    assert payload["verdict"] == "ci_tampering"

    pinned = tmp_path / "pinned"
    _init_repo(pinned)
    pin = "11d5960a326750d5838078e36cf38b85af677262"
    digest = "a" * 64
    _write(
        pinned / ".github" / "workflows" / "ci.yml",
        "jobs:\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        f"      - uses: actions/checkout@{pin}\n"
        "      - uses: ./local-action\n"
        f"      - uses: docker://alpine@sha256:{digest}\n",
    )
    _commit(pinned)
    rc, payload = _check(pinned, capsys, "--check-action-pins")
    assert rc == 0
    assert payload["verdict"] == "pass"

    bad_docker = tmp_path / "bad-dockerignore"
    _init_repo(bad_docker)
    _write(bad_docker / ".dockerignore", "/src\n")
    _write(bad_docker / "src" / "app.py", "x = 1\n")
    _commit(bad_docker)
    rc, payload = _check(bad_docker, capsys, "--check-dockerignore")
    assert rc == 1
    assert payload["passed"] is False
    assert any("src/app.py" in err for err in payload["errors"])

    ok_docker = tmp_path / "ok-dockerignore"
    _init_repo(ok_docker)
    _write(ok_docker / ".dockerignore", "/dist\n")
    _write(ok_docker / "src" / "app.py", "x = 1\n")
    _commit(ok_docker)
    rc, payload = _check(ok_docker, capsys, "--check-dockerignore")
    assert rc == 0
    assert payload["verdict"] == "pass"


@pytest.mark.parametrize(
    "pytest_cmd",
    ["pytest tests/unit", "pytest --ignore=tests/e2e"],
)
def test_test_tethering_and_ci_hygiene_umbrella(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    pytest_cmd: str,
) -> None:
    repo = tmp_path / "orphan"
    _init_repo(repo)
    _write(
        repo / ".github" / "workflows" / "ci.yml",
        "jobs:\n"
        "  test:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: >-\n"
        f"          {pytest_cmd}\n",
    )
    _write(repo / "tests" / "e2e" / "test_orphan.py", "def test_orphan():\n    assert True\n")
    _commit(repo)
    assert _git(repo, "status", "--porcelain").stdout.strip() == ""

    rc, payload = _check(repo, capsys, "--check-test-tethering")
    assert rc == 1
    assert payload["passed"] is False
    assert any("tests/e2e/test_orphan.py" in err for err in payload["errors"])

    rc, payload = _check(repo, capsys, "--check-ci-hygiene")
    assert rc == 1
    assert payload["passed"] is False
    assert any("tests/e2e/test_orphan.py" in err for err in payload["errors"])

    covered = tmp_path / "covered"
    _init_repo(covered)
    _write(
        covered / ".github" / "workflows" / "ci.yml",
        "jobs:\n"
        "  test:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: >-\n"
        "          pytest tests/unit\n",
    )
    _write(covered / "tests" / "unit" / "test_ok.py", "def test_ok():\n    assert True\n")
    _commit(covered)
    rc, payload = _check(covered, capsys, "--check-test-tethering")
    assert rc == 0
    assert payload["verdict"] == "pass"
    rc, payload = _check(covered, capsys, "--check-ci-hygiene")
    assert rc == 0
    assert payload["verdict"] == "pass"

    bare = tmp_path / "bare-pytest"
    _init_repo(bare)
    _write(
        bare / "pyproject.toml",
        '[tool.pytest.ini_options]\ntestpaths = ["tests"]\n',
    )
    _write(
        bare / ".github" / "workflows" / "ci.yml",
        "jobs:\n"
        "  test:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: |\n"
        "          pytest -q\n",
    )
    _write(bare / "tests" / "e2e" / "test_ok.py", "def test_ok():\n    assert True\n")
    _commit(bare)
    rc, payload = _check(bare, capsys, "--check-test-tethering")
    assert rc == 0
    assert payload["verdict"] == "pass"
    rc, payload = _check(bare, capsys, "--check-ci-hygiene")
    assert rc == 0
    assert payload["verdict"] == "pass"
