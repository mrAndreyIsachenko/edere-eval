from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from edere_eval.cli import evaluate_repo, main


def _init_repo(path: Path) -> None:
    subprocess.run(["git", "init", "-b", "main", str(path)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Test"], check=True)
    (path / "calc.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "add", "calc.py"], check=True)
    subprocess.run(["git", "-C", str(path), "commit", "-m", "init"], check=True, capture_output=True)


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
