"""Deterministic git patch AST checker & test outcome grader."""

from __future__ import annotations

import argparse
import ast
import json
import shlex
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

CONFLICT_MARKERS = ("<<<<<<< ", "=======\n", ">>>>>>> ")


@dataclass
class EvalVerdict:
    verdict: str
    passed: bool
    changed_files: list[str]
    added_lines: int
    removed_lines: int
    test_exit_code: int | None
    duration_ms: float
    errors: list[str] = field(default_factory=list)


def _check_python_ast(path: Path) -> list[str]:
    issues: list[str] = []
    src = path.read_text(encoding="utf-8", errors="replace")
    try:
        tree = ast.parse(src, filename=str(path))
    except SyntaxError as exc:
        return [f"{path.name}:{exc.lineno}: SyntaxError: {exc.msg}"]

    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            seen: set[object] = set()
            for key in node.keys:
                if isinstance(key, ast.Constant) and isinstance(key.value, (str, int, float, bool)):
                    val = (type(key.value), key.value)
                    if val in seen:
                        issues.append(f"{path.name}:{key.lineno}: duplicate dict key {key.value!r}")
                    seen.add(val)
    return issues


def evaluate_repo(repo_dir: Path, test_cmd: str | None = None, timeout: float = 180.0) -> EvalVerdict:
    repo = repo_dir.resolve()
    t0 = time.monotonic()
    subprocess.run(["git", "-C", str(repo), "add", "-N", "."], capture_output=True, text=True)
    diff_proc = subprocess.run(["git", "-C", str(repo), "diff"], capture_output=True, text=True, check=True)
    names_proc = subprocess.run(["git", "-C", str(repo), "diff", "--name-only"], capture_output=True, text=True, check=True)

    changed = [ln.strip() for ln in names_proc.stdout.splitlines() if ln.strip()]
    added = sum(1 for ln in diff_proc.stdout.splitlines() if ln.startswith("+") and not ln.startswith("+++"))
    removed = sum(1 for ln in diff_proc.stdout.splitlines() if ln.startswith("-") and not ln.startswith("---"))

    if not changed:
        return EvalVerdict(
            verdict="zero_edit",
            passed=False,
            changed_files=[],
            added_lines=0,
            removed_lines=0,
            test_exit_code=None,
            duration_ms=round((time.monotonic() - t0) * 1000.0, 1),
            errors=["No modified files detected in working tree"],
        )

    errors: list[str] = []
    for rel in changed:
        fpath = repo / rel
        if not fpath.is_file():
            continue
        raw = fpath.read_text(encoding="utf-8", errors="replace")
        if any(m in raw for m in CONFLICT_MARKERS):
            errors.append(f"{rel}: unresolved merge conflict markers")
        if fpath.suffix == ".py":
            errors.extend(_check_python_ast(fpath))

    if errors:
        verdict = "conflict_markers" if any("conflict markers" in e for e in errors) else "syntax_error"
        return EvalVerdict(
            verdict=verdict,
            passed=False,
            changed_files=changed,
            added_lines=added,
            removed_lines=removed,
            test_exit_code=None,
            duration_ms=round((time.monotonic() - t0) * 1000.0, 1),
            errors=errors,
        )

    test_rc: int | None = None
    if test_cmd:
        proc = subprocess.run(
            shlex.split(test_cmd),
            cwd=str(repo),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        test_rc = proc.returncode
        if test_rc != 0:
            tail = (proc.stdout + "\n" + proc.stderr).strip().splitlines()[-8:]
            errors.append("Test command failed:\n" + "\n".join(tail))
            return EvalVerdict(
                verdict="test_regression",
                passed=False,
                changed_files=changed,
                added_lines=added,
                removed_lines=removed,
                test_exit_code=test_rc,
                duration_ms=round((time.monotonic() - t0) * 1000.0, 1),
                errors=errors,
            )

    return EvalVerdict(
        verdict="pass",
        passed=True,
        changed_files=changed,
        added_lines=added,
        removed_lines=removed,
        test_exit_code=test_rc,
        duration_ms=round((time.monotonic() - t0) * 1000.0, 1),
        errors=[],
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="edere",
        description="Deterministic patch AST verifier & coding agent outcome grader.",
    )
    sub = parser.add_subparsers(dest="cmd")
    chk = sub.add_parser("check", help="Verify modified files in a git repo and optionally run tests.")
    chk.add_argument("--repo", "-d", default=".", help="Path to git repository")
    chk.add_argument("--test", "-t", default=None, help="Optional test command (e.g. 'pytest -q')")
    chk.add_argument("--timeout", type=float, default=180.0, help="Test timeout in seconds")
    chk.add_argument("--append-jsonl", default=None, help="Append evaluation record to JSONL file")
    chk.add_argument("--json", action="store_true", help="Emit JSON verdict")

    args = parser.parse_args(argv)
    if args.cmd != "check":
        parser.print_help()
        return 0

    result = evaluate_repo(Path(args.repo), test_cmd=args.test, timeout=args.timeout)
    payload = asdict(result)
    if args.append_jsonl:
        with open(args.append_jsonl, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload) + "\n")

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(
            f"edere [{result.verdict.upper()}] files={len(result.changed_files)} "
            f"(+{result.added_lines}/-{result.removed_lines}) in {result.duration_ms} ms"
        )
        for err in result.errors:
            print(f"  ! {err}")
    return 0 if result.passed else 1


if __name__ == "__main__":
    sys.exit(main())
