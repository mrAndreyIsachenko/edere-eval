"""Offline tests for the v0.9.3 static agent-doc drift guard."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from edere_eval.cli import main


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
    (repo / ".gitignore").write_text(
        "__pycache__/\n.pytest_cache/\n", encoding="utf-8"
    )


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


def test_deleted_source_without_doc_update_fails_and_rename_passes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    _write(repo / "src" / "__init__.py", "")
    _write(repo / "src" / "worker.py", "def run():\n    return 1\n")
    _write(
        repo / "AGENTS.md",
        "# Guide\n\nThe worker lives in `src/worker.py`.\n",
    )
    _commit(repo)

    (repo / "src" / "worker.py").rename(repo / "src" / "runner.py")
    rc, payload = _check(repo, capsys)
    assert rc == 1
    assert payload["verdict"] == "agent_doc_drift"
    assert any(
        "deleted/moved path `src/worker.py`" in err
        for err in payload["errors"]
    )

    _write(
        repo / "AGENTS.md",
        "# Guide\n\nThe worker lives in `src/runner.py`.\n",
    )
    rc, payload = _check(repo, capsys)
    assert rc == 0
    assert payload["verdict"] == "pass"


def test_check_agent_docs_clean_repo_passes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    _write(repo / "demo" / "__init__.py", "")
    _write(
        repo / "demo" / "client.py",
        'import os\nTIMEOUT = os.getenv("DEMO_TIMEOUT", "10")\n',
    )
    _write(repo / "docs" / "guide.md", "# Guide\n")
    _write(
        repo / "AGENTS.md",
        "# Agents\n\n"
        "See [guide](docs/guide.md) and `src` layout.\n"
        "Use `demo/client.py` with `DEMO_TIMEOUT`.\n",
    )
    _write(
        repo / ".claude" / "skills" / "demo" / "SKILL.md",
        "# Demo skill\n\n"
        "Read [guide](../../../docs/guide.md).\n"
        "Run `demo/client.py` and set `DEMO_TIMEOUT`.\n",
    )
    _commit(repo)

    rc, payload = _check(repo, capsys, "--check-agent-docs")
    assert rc == 0
    assert payload["verdict"] == "pass"
    assert payload["errors"] == []


@pytest.mark.parametrize(
    ("doc", "expected"),
    [
        ("Broken [link](docs/missing.md).\n", "broken relative link target"),
        ("Inspect `src/ghost.py` soon.\n", "referenced path does not exist"),
        ("Set `DEMO_NONEXISTENT_FLAG` first.\n", "documented env var"),
    ],
)
def test_check_agent_docs_flags_drift(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    doc: str,
    expected: str,
) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    _write(repo / "src" / "__init__.py", "")
    _write(repo / "demo" / "__init__.py", "")
    _write(
        repo / "demo" / "client.py",
        'import os\nTIMEOUT = os.getenv("DEMO_TIMEOUT", "10")\n',
    )
    _write(repo / "AGENTS.md", "# Agents\n" + doc)
    _commit(repo)

    rc, payload = _check(repo, capsys, "--check-agent-docs")
    assert rc == 1
    assert payload["verdict"] == "agent_doc_drift"
    assert any(expected in err for err in payload["errors"])


def test_negation_external_and_fenced_lines_are_ignored(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    _write(repo / "demo" / "__init__.py", "")
    _write(
        repo / "demo" / "client.py",
        'import os\nTIMEOUT = os.getenv("DEMO_TIMEOUT", "10")\n',
    )
    _write(
        repo / "AGENTS.md",
        "# Agents\n\n"
        "Never audit legacy `src/old_cli.py`.\n"
        "See `/Users/alice/other` (`scripts/ext.py`).\n"
        "```bash\n"
        "edere check `src/ghost.py` DEMO_NONEXISTENT_FLAG\n"
        "[broken](docs/missing.md)\n"
        "```\n",
    )
    _commit(repo)

    rc, payload = _check(repo, capsys, "--check-agent-docs")
    assert rc == 0
    assert payload["verdict"] == "pass"
    assert payload["errors"] == []
