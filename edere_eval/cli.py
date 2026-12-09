"""Deterministic git patch AST checker & test outcome grader."""

from __future__ import annotations

import argparse
import ast
import json
import re
import shlex
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

CONFLICT_MARKERS = ("<<<<<<< ", "=======\n", ">>>>>>> ")

FAILURE_REASONS = frozenset(
    {"validation_failed", "syntax_error", "step_limit", "worker_timeout", "repeated_tool_error"}
)

_SECRET_RE = re.compile(
    "|".join(
        [
            "sk-" + "or-v1-" + r"[A-Za-z0-9_-]+",
            "gh" + "p_" + r"[A-Za-z0-9]+",
            "AK" + "IA" + r"[0-9A-Z]{16}",
        ]
    )
)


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


@dataclass
class ResponseVerdict:
    verdict: str
    passed: bool
    cot_words: int
    tool_calls: int
    has_diff: bool
    errors: list[str] = field(default_factory=list)


def _elapsed_ms(t0: float) -> float:
    return round((time.monotonic() - t0) * 1000.0, 1)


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


def _norm_rel(p: str) -> str:
    p = p.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def _git_show(repo: Path, rel: str) -> str | None:
    proc = subprocess.run(
        ["git", "-C", str(repo), "show", f"HEAD:{rel}"],
        capture_output=True,
        text=True,
        errors="replace",
    )
    if proc.returncode != 0:
        return None
    return proc.stdout


def _top_level_symbols(src: str) -> set[str]:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return set()
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if not node.name.startswith("_"):
                names.add(node.name)
    return names


def _assertion_count(src: str) -> int:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return 0
    count = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert):
            count += 1
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr.startswith("assert"):
                count += 1
    return count


def _test_function_names(src: str) -> set[str]:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return set()
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
            names.add(node.name)
    return names


def evaluate_repo(
    repo_dir: Path,
    test_cmd: str | None = None,
    timeout: float = 180.0,
    *,
    allow_files: list[str] | None = None,
    check_symbol_drop: bool = True,
    check_test_tampering: bool = True,
) -> EvalVerdict:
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
            duration_ms=_elapsed_ms(t0),
            errors=["No modified files detected in working tree"],
        )

    if allow_files:
        allowed = {_norm_rel(f) for f in allow_files}
        disallowed = [f for f in changed if _norm_rel(f) not in allowed]
        if disallowed:
            return EvalVerdict(
                verdict="scope_bleed",
                passed=False,
                changed_files=changed,
                added_lines=added,
                removed_lines=removed,
                test_exit_code=None,
                duration_ms=_elapsed_ms(t0),
                errors=[f"scope bleed: file outside allow-list: {f}" for f in disallowed],
            )

    errors: list[str] = []
    broken: set[str] = set()
    for rel in changed:
        fpath = repo / rel
        if not fpath.is_file():
            continue
        raw = fpath.read_text(encoding="utf-8", errors="replace")
        if any(m in raw for m in CONFLICT_MARKERS):
            errors.append(f"{rel}: unresolved merge conflict markers")
            broken.add(rel)
            continue
        suffix = fpath.suffix
        if suffix == ".py":
            py_issues = _check_python_ast(fpath)
            if py_issues:
                errors.extend(py_issues)
                broken.add(rel)
        elif suffix == ".json":
            try:
                json.loads(raw)
            except ValueError as exc:
                errors.append(f"{rel}: invalid JSON: {exc}")
                broken.add(rel)
        elif suffix == ".toml" and tomllib is not None:
            try:
                tomllib.loads(raw)
            except ValueError as exc:
                errors.append(f"{rel}: invalid TOML: {exc}")
                broken.add(rel)

    if errors:
        verdict = "conflict_markers" if any("conflict markers" in e for e in errors) else "syntax_error"
        return EvalVerdict(
            verdict=verdict,
            passed=False,
            changed_files=changed,
            added_lines=added,
            removed_lines=removed,
            test_exit_code=None,
            duration_ms=_elapsed_ms(t0),
            errors=errors,
        )

    for rel in changed:
        if rel in broken or not rel.endswith(".py"):
            continue
        fpath = repo / rel
        if not fpath.is_file():
            continue
        baseline = _git_show(repo, rel)
        if baseline is None:
            continue
        current = fpath.read_text(encoding="utf-8", errors="replace")
        name = Path(rel).name
        is_test = name.startswith("test_") or name.endswith("_test.py")

        if check_test_tampering and is_test:
            base_asserts = _assertion_count(baseline)
            cur_asserts = _assertion_count(current)
            removed_tests = _test_function_names(baseline) - _test_function_names(current)
            if cur_asserts < base_asserts or removed_tests:
                msgs = []
                if cur_asserts < base_asserts:
                    msgs.append(f"{rel}: assertions decreased from {base_asserts} to {cur_asserts}")
                if removed_tests:
                    msgs.append(f"{rel}: removed test functions: {', '.join(sorted(removed_tests))}")
                return EvalVerdict(
                    verdict="test_tampering",
                    passed=False,
                    changed_files=changed,
                    added_lines=added,
                    removed_lines=removed,
                    test_exit_code=None,
                    duration_ms=_elapsed_ms(t0),
                    errors=msgs,
                )
        elif check_symbol_drop and not is_test:
            dropped = sorted(_top_level_symbols(baseline) - _top_level_symbols(current))
            if dropped:
                return EvalVerdict(
                    verdict="symbol_drop",
                    passed=False,
                    changed_files=changed,
                    added_lines=added,
                    removed_lines=removed,
                    test_exit_code=None,
                    duration_ms=_elapsed_ms(t0),
                    errors=[f"{rel}: dropped top-level symbols: {', '.join(dropped)}"],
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
                duration_ms=_elapsed_ms(t0),
                errors=errors,
            )

    return EvalVerdict(
        verdict="pass",
        passed=True,
        changed_files=changed,
        added_lines=added,
        removed_lines=removed,
        test_exit_code=test_rc,
        duration_ms=_elapsed_ms(t0),
        errors=[],
    )


def _validate_tool_payload(payload: str) -> bool:
    try:
        obj = json.loads(payload)
    except (ValueError, TypeError):
        return False
    if not isinstance(obj, dict):
        return False
    name = obj.get("name")
    if not isinstance(name, str) or not name:
        return False
    if "arguments" not in obj:
        return False
    args = obj["arguments"]
    if isinstance(args, dict):
        return True
    if isinstance(args, str):
        try:
            parsed = json.loads(args)
        except ValueError:
            return False
        return isinstance(parsed, dict)
    return False


def _check_tool_json(visible: str) -> tuple[bool, int, str]:
    block_re = re.compile(r"<tool_call\b[^>]*>(.*?)</tool_call\s*>", re.S)
    matches = block_re.findall(visible)
    if matches:
        remainder = block_re.sub("", visible).strip()
        if remainder:
            return False, len(matches), "conversational prose outside <tool_call> blocks"
        for idx, payload in enumerate(matches):
            if not _validate_tool_payload(payload.strip()):
                return False, len(matches), f"invalid tool call JSON payload #{idx + 1}"
        return True, len(matches), ""
    stripped = visible.strip()
    if not stripped:
        return False, 0, "empty visible answer: expected <tool_call> JSON"
    if _validate_tool_payload(stripped):
        return True, 1, ""
    return False, 0, "visible answer is neither a <tool_call> block nor a JSON object"


def verify_agent_response(
    text: str,
    *,
    max_cot_words: int | None = None,
    require_tool_json: bool = False,
    require_unified_diff: bool = False,
) -> ResponseVerdict:
    open_tags = re.findall(r"<think\b[^>]*>", text)
    close_tags = re.findall(r"</think\s*>", text)
    if len(open_tags) != len(close_tags):
        return ResponseVerdict(
            "unbalanced_think",
            False,
            0,
            0,
            False,
            [f"unbalanced think tags: {len(open_tags)} open vs {len(close_tags)} close"],
        )

    blocks = re.findall(r"<think\b[^>]*>(.*?)</think\s*>", text, flags=re.S)
    cot_words = sum(len(b.split()) for b in blocks)
    visible = re.sub(r"<think\b[^>]*>.*?</think\s*>", "", text, flags=re.S)
    tool_calls = len(re.findall(r"<tool_call\b[^>]*>", visible))
    has_diff = all(marker in visible for marker in ("--- ", "+++ ", "@@ "))

    if max_cot_words is not None and cot_words > max_cot_words:
        return ResponseVerdict(
            "cot_budget_exceeded",
            False,
            cot_words,
            tool_calls,
            has_diff,
            [f"CoT words {cot_words} exceed budget {max_cot_words}"],
        )

    if require_tool_json:
        ok, count, err = _check_tool_json(visible)
        tool_calls = count or tool_calls
        if not ok:
            return ResponseVerdict("invalid_tool_call", False, cot_words, tool_calls, has_diff, [err])

    if require_unified_diff:
        missing = [m for m in ("--- ", "+++ ", "@@ ") if m not in visible]
        conflicts = [m for m in CONFLICT_MARKERS if m in visible]
        if missing or conflicts:
            msgs = []
            if missing:
                msgs.append("missing unified diff headers: " + ", ".join(missing))
            if conflicts:
                msgs.append("merge conflict markers present")
            return ResponseVerdict("invalid_diff", False, cot_words, tool_calls, has_diff, msgs)

    return ResponseVerdict("pass", True, cot_words, tool_calls, has_diff, [])


def _scrub(text: str) -> str:
    return _SECRET_RE.sub("<REDACTED>", text)


def _load_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _read_patch(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _is_failed(attempt: dict) -> bool:
    return (
        attempt["status"] == "blocked"
        and attempt["reason"] in FAILURE_REASONS
        and bool(attempt["patch"].strip())
    )


def _is_passing(attempt: dict) -> bool:
    return str(attempt["status"]).startswith("validation_passed") and bool(attempt["patch"].strip())


def harvest_dpo_pairs(state_dir: Path, *, project_filter: str | None = None) -> list[dict]:
    runs_dir = Path(state_dir) / "runs"
    if not runs_dir.is_dir():
        return []

    groups: dict[tuple[str, str], list[dict]] = {}
    for run_dir in sorted(p for p in runs_dir.iterdir() if p.is_dir()):
        result_path = run_dir / "result.json"
        if not result_path.is_file():
            continue
        result = _load_json(result_path)
        task = _load_json(run_dir / "task.json")
        directory = str(result.get("directory") or task.get("directory") or "")
        if project_filter and project_filter not in directory:
            continue
        task_id = str(result.get("task_id") or task.get("task_id") or run_dir.name)
        raw_ts = result.get("started_at") or task.get("started_at") or 0.0
        try:
            started_ts = float(raw_ts)
        except (TypeError, ValueError):
            started_ts = 0.0
        attempt = {
            "task_id": task_id,
            "directory": directory,
            "status": result.get("status"),
            "reason": result.get("reason"),
            "started_at": started_ts,
            "prompt": task.get("prompt") or task.get("task") or result.get("prompt") or "",
            "model": result.get("model") or task.get("model") or "",
            "patch": _read_patch(run_dir / "changes.patch"),
        }
        groups.setdefault((directory, task_id), []).append(attempt)

    records: list[dict] = []
    for (directory, task_id), attempts in groups.items():
        attempts.sort(key=lambda a: a["started_at"])
        for idx, failed in enumerate(attempts):
            if not _is_failed(failed):
                continue
            for cand in attempts[idx + 1 :]:
                if not _is_passing(cand):
                    continue
                if not cand["patch"] or cand["patch"] == failed["patch"]:
                    continue
                records.append(
                    {
                        "task_id": task_id,
                        "directory": directory,
                        "prompt": _scrub(str(failed["prompt"] or cand["prompt"])),
                        "chosen": _scrub(cand["patch"]),
                        "rejected": _scrub(failed["patch"]),
                        "rejected_reason": failed["reason"],
                        "chosen_model": cand["model"],
                        "rejected_model": failed["model"],
                    }
                )
                break
    return records


def _cmd_check(args: argparse.Namespace) -> int:
    result = evaluate_repo(
        Path(args.repo),
        test_cmd=args.test,
        timeout=args.timeout,
        allow_files=args.allow_file,
        check_symbol_drop=not args.allow_symbol_drop,
        check_test_tampering=not args.allow_test_deletion,
    )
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


def _cmd_verify_response(args: argparse.Namespace) -> int:
    if args.file:
        text = Path(args.file).read_text(encoding="utf-8", errors="replace")
    else:
        text = sys.stdin.read()

    result = verify_agent_response(
        text,
        max_cot_words=args.max_cot_words,
        require_tool_json=args.require_tool_json,
        require_unified_diff=args.require_unified_diff,
    )
    payload = asdict(result)
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(
            f"edere [{result.verdict.upper()}] cot_words={result.cot_words} "
            f"tool_calls={result.tool_calls} has_diff={result.has_diff}"
        )
        for err in result.errors:
            print(f"  ! {err}")
    return 0 if result.passed else 1


def _cmd_harvest(args: argparse.Namespace) -> int:
    pairs = harvest_dpo_pairs(Path(args.state_dir), project_filter=args.project_filter)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            for record in pairs:
                fh.write(json.dumps(record) + "\n")
        print(f"edere [HARVEST] wrote {len(pairs)} DPO pair(s) to {args.output}")
    elif args.json:
        print(json.dumps(pairs, indent=2))
    else:
        print(f"edere [HARVEST] pairs={len(pairs)}")
        for record in pairs:
            print(f"  {record['task_id']} ({record['rejected_reason']})")
    return 0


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
    chk.add_argument("--allow-file", action="append", default=None, help="Allowed modified file (repeatable)")
    chk.add_argument("--allow-symbol-drop", action="store_true", help="Disable symbol-drop check")
    chk.add_argument("--allow-test-deletion", action="store_true", help="Disable test-tampering check")

    vr = sub.add_parser("verify-response", help="Validate agent response CoT / tool-call / diff shape.")
    vr.add_argument("--file", "-f", default=None, help="Response file (reads stdin if omitted)")
    vr.add_argument("--max-cot-words", type=int, default=None, help="Max allowed CoT words")
    vr.add_argument("--require-tool-json", action="store_true", help="Require strict <tool_call> JSON")
    vr.add_argument("--require-unified-diff", action="store_true", help="Require unified diff output")
    vr.add_argument("--json", action="store_true", help="Emit JSON verdict")

    hv = sub.add_parser("harvest", help="Build DPO pairs from failed->passed guard runs.")
    hv.add_argument("--state-dir", required=True, help="Guard state directory containing runs/")
    hv.add_argument("--project-filter", default=None, help="Substring filter on run directory")
    hv.add_argument("-o", "--output", default=None, help="Write DPO JSONL to this path")
    hv.add_argument("--json", action="store_true", help="Emit JSON records")

    args = parser.parse_args(argv)
    if args.cmd == "check":
        return _cmd_check(args)
    if args.cmd == "verify-response":
        return _cmd_verify_response(args)
    if args.cmd == "harvest":
        return _cmd_harvest(args)
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
