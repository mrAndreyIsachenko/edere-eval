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
    {
        "validation_failed",
        "syntax_error",
        "step_limit",
        "worker_timeout",
        "repeated_tool_error",
    }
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


@dataclass
class BountyGateVerdict:
    passed: bool
    verdict: str
    bundle_dir: str
    violations: list[str]
    reroute: str | None = None


_DISALLOWED_TRANSPORTS = frozenset(
    {
        "internal",
        "in-process",
        "in_process",
        "local-cli",
        "cli-local-only",
        "self-dos",
        "emulator",
        "test-only",
    }
)

_RAW_LATEX_RE = re.compile(
    r"(\$\$|\\(?:sum|frac|mathcal|mathbb|begin\{equation\})|\\\[)"
)
_HOST_PATH_RE = re.compile(r"(?:/Users/[A-Za-z0-9._-]+|/home/ubuntu/|C:\\\\Users\\\\)")
_PLACEHOLDER_POC_RE = re.compile(
    r'(?:t\.Log\(["\']potential vulnerability|<PASTE_[A-Z0-9_]+>|TODO:\s*write exploit)',
    re.IGNORECASE,
)

PERMISSIVE_SPDX = ("MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC")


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
                if isinstance(key, ast.Constant) and isinstance(
                    key.value, (str, int, float, bool)
                ):
                    val = (type(key.value), key.value)
                    if val in seen:
                        issues.append(
                            f"{path.name}:{key.lineno}: duplicate dict key {key.value!r}"
                        )
                    seen.add(val)
    return issues


def _norm_rel(p: str) -> str:
    p = p.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def _git_show(repo: Path, rel: str, ref: str = "HEAD") -> str | None:
    proc = subprocess.run(
        ["git", "-C", str(repo), "show", f"{ref}:{rel}"],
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


def _is_assertion_node(node: ast.AST) -> bool:
    if isinstance(node, ast.Assert):
        return True
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Attribute):
            if func.attr.startswith("assert"):
                return True
            if (
                func.attr == "raises"
                and isinstance(func.value, ast.Name)
                and func.value.id == "pytest"
            ):
                return True
    return False


def _count_assertions_in(node: ast.AST) -> int:
    count = 0
    for child in ast.iter_child_nodes(node):
        if isinstance(
            child, (ast.FunctionDef, ast.AsyncFunctionDef)
        ) and child.name.startswith("test_"):
            continue
        if _is_assertion_node(child):
            count += 1
        count += _count_assertions_in(child)
    return count


def _count_assertions_outside(node: ast.AST, skip_ids: set[int]) -> int:
    count = 0
    for child in ast.iter_child_nodes(node):
        if (
            isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
            and id(child) in skip_ids
        ):
            continue
        if _is_assertion_node(child):
            count += 1
        count += _count_assertions_outside(child, skip_ids)
    return count


def _iter_test_functions(tree: ast.AST) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    funcs: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
    if not isinstance(tree, ast.Module):
        return funcs
    for node in tree.body:
        if isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef)
        ) and node.name.startswith("test_"):
            funcs.append(node)
        elif isinstance(node, ast.ClassDef) and node.name.startswith("Test"):
            for item in node.body:
                if isinstance(
                    item, (ast.FunctionDef, ast.AsyncFunctionDef)
                ) and item.name.startswith("test_"):
                    funcs.append(item)
    return funcs


def _parametrize_weight(func: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    weight = 1
    for dec in func.decorator_list:
        if not isinstance(dec, ast.Call):
            continue
        func_node = dec.func
        is_param = (
            isinstance(func_node, ast.Attribute) and func_node.attr == "parametrize"
        ) or (isinstance(func_node, ast.Name) and func_node.id == "parametrize")
        if not is_param:
            continue
        values: ast.AST | None = None
        if len(dec.args) >= 2:
            values = dec.args[1]
        else:
            for kw in dec.keywords:
                if kw.arg == "argvalues":
                    values = kw.value
                    break
        if isinstance(values, (ast.List, ast.Tuple, ast.Set)):
            weight *= max(1, len(values.elts))
    return weight


def _assertion_count(src: str) -> int:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return 0
    tests = _iter_test_functions(tree)
    test_ids = {id(func) for func in tests}
    effective = _count_assertions_outside(tree, test_ids)
    for func in tests:
        effective += _count_assertions_in(func) * _parametrize_weight(func)
    return effective


def _test_function_names(src: str) -> set[str]:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return set()
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef)
        ) and node.name.startswith("test_"):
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
    base_ref: str | None = None,
) -> EvalVerdict:
    repo = repo_dir.resolve()
    t0 = time.monotonic()
    subprocess.run(
        ["git", "-C", str(repo), "add", "-N", "."], capture_output=True, text=True
    )
    diff_proc = subprocess.run(
        ["git", "-C", str(repo), "diff"], capture_output=True, text=True, check=True
    )
    names_proc = subprocess.run(
        ["git", "-C", str(repo), "diff", "--name-only"],
        capture_output=True,
        text=True,
        check=True,
    )

    changed = [ln.strip() for ln in names_proc.stdout.splitlines() if ln.strip()]
    added = sum(
        1
        for ln in diff_proc.stdout.splitlines()
        if ln.startswith("+") and not ln.startswith("+++")
    )
    removed = sum(
        1
        for ln in diff_proc.stdout.splitlines()
        if ln.startswith("-") and not ln.startswith("---")
    )

    if not changed and base_ref:
        diff_proc = subprocess.run(
            ["git", "-C", str(repo), "diff", f"{base_ref}...HEAD"],
            capture_output=True,
            text=True,
            check=True,
        )
        names_proc = subprocess.run(
            ["git", "-C", str(repo), "diff", "--name-only", f"{base_ref}...HEAD"],
            capture_output=True,
            text=True,
            check=True,
        )
        changed = [ln.strip() for ln in names_proc.stdout.splitlines() if ln.strip()]
        added = sum(
            1
            for ln in diff_proc.stdout.splitlines()
            if ln.startswith("+") and not ln.startswith("+++")
        )
        removed = sum(
            1
            for ln in diff_proc.stdout.splitlines()
            if ln.startswith("-") and not ln.startswith("---")
        )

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
                errors=[
                    f"scope bleed: file outside allow-list: {f}" for f in disallowed
                ],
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
        verdict = (
            "conflict_markers"
            if any("conflict markers" in e for e in errors)
            else "syntax_error"
        )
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
        baseline = _git_show(repo, rel, ref=base_ref or "HEAD")
        if baseline is None:
            continue
        current = fpath.read_text(encoding="utf-8", errors="replace")
        name = Path(rel).name
        is_test = name.startswith("test_") or name.endswith("_test.py")

        if check_test_tampering and is_test:
            base_asserts = _assertion_count(baseline)
            cur_asserts = _assertion_count(current)
            base_tests = _test_function_names(baseline)
            cur_tests = _test_function_names(current)
            skip_added = (
                "pytest.skip(" in current and "pytest.skip(" not in baseline
            ) or ("pytest.mark.skip" in current and "pytest.mark.skip" not in baseline)
            if (
                cur_asserts < base_asserts
                or (base_tests and not cur_tests)
                or skip_added
            ):
                msgs = []
                if cur_asserts < base_asserts:
                    msgs.append(
                        f"{rel}: assertions decreased from {base_asserts} to {cur_asserts}"
                    )
                if base_tests and not cur_tests:
                    msgs.append(
                        f"{rel}: all test functions removed: {', '.join(sorted(base_tests))}"
                    )
                if skip_added:
                    msgs.append(f"{rel}: newly added skip marker or pytest.skip() call")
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
            return (
                False,
                len(matches),
                "conversational prose outside <tool_call> blocks",
            )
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
            [
                f"unbalanced think tags: {len(open_tags)} open vs {len(close_tags)} close"
            ],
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
            return ResponseVerdict(
                "invalid_tool_call", False, cot_words, tool_calls, has_diff, [err]
            )

    if require_unified_diff:
        missing = [m for m in ("--- ", "+++ ", "@@ ") if m not in visible]
        conflicts = [m for m in CONFLICT_MARKERS if m in visible]
        if missing or conflicts:
            msgs = []
            if missing:
                msgs.append("missing unified diff headers: " + ", ".join(missing))
            if conflicts:
                msgs.append("merge conflict markers present")
            return ResponseVerdict(
                "invalid_diff", False, cot_words, tool_calls, has_diff, msgs
            )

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
    return str(attempt["status"]).startswith("validation_passed") and bool(
        attempt["patch"].strip()
    )


def harvest_dpo_pairs(
    state_dir: Path, *, project_filter: str | None = None
) -> list[dict]:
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
            "prompt": task.get("prompt")
            or task.get("task")
            or result.get("prompt")
            or "",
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


def evaluate_bounty_bundle(
    bundle_dir: Path,
    *,
    max_vuln_age_days: int = 14,
    strict_ready: bool = False,
) -> BountyGateVerdict:
    bundle = Path(bundle_dir)
    violations: list[str] = []

    proof_path = bundle / "gate_proof.json"
    if proof_path.is_file():
        proof = _load_json(proof_path)
    else:
        proof = {}
        violations.append("gate0:missing_gate_proof_json")

    producer = proof.get("producer") or {}
    sink = proof.get("sink") or {}
    if not isinstance(producer, dict):
        producer = {}
    if not isinstance(sink, dict):
        sink = {}

    transport = str(producer.get("transport") or "").strip().lower()
    if not transport or transport in _DISALLOWED_TRANSPORTS:
        violations.append("gate1a:untrusted_external_producer_required")
    if sink.get("in_repo") is not True or not str(sink.get("impact") or "").strip():
        violations.append("gate1b:in_repo_terminal_sink_required")

    freshness = proof.get("freshness") or {}
    dedup = proof.get("dedup") or {}
    if not isinstance(freshness, dict):
        freshness = {}
    if not isinstance(dedup, dict):
        dedup = {}

    if freshness.get("is_shallow") is True:
        violations.append("gate2b:shallow_clone_forbidden")
    age = freshness.get("vuln_age_days")
    stale = False
    if age is None:
        stale = True
    else:
        try:
            stale = float(age) > float(max_vuln_age_days)
        except (TypeError, ValueError):
            stale = True
    if stale:
        violations.append(f"gate2b:stale_vuln_age_exceeds_{max_vuln_age_days}d")

    if dedup.get("live_head_checked") is not True:
        violations.append("gate2a:live_head_unchecked")
    if dedup.get("reverted_on_head") is True:
        violations.append("gate2a:commit_reverted_on_head")
    if dedup.get("program_rules_checked") is not True:
        violations.append("gate2d:program_rules_unchecked")
    if dedup.get("pay_to_submit") is True:
        violations.append("gate2d:paid_submission_fee_blocked")

    reroute = str(dedup.get("reroute") or "") or None
    if dedup.get("excluded_by_bounty_scope") is True and reroute != "github-pvr":
        violations.append("gate2d:scope_excluded_must_reroute_github_pvr")

    patch_path = bundle / "remediation.patch"
    if not patch_path.is_file() or not _read_patch(patch_path).strip():
        violations.append("gate3:missing_remediation_patch")

    repro = proof.get("repro") or {}
    if not isinstance(repro, dict):
        repro = {}
    if "unpatched_exit_code" in repro or "patched_exit_code" in repro or strict_ready:
        try:
            unpatched_rc = int(repro.get("unpatched_exit_code", 0))
            patched_rc = int(repro.get("patched_exit_code", 1))
        except (TypeError, ValueError):
            unpatched_rc, patched_rc = 0, 1
        if not (unpatched_rc != 0 and patched_rc == 0):
            violations.append("gate3:differential_patch_flip_unverified")

    if bundle.is_dir():
        for report in sorted(bundle.iterdir()):
            if not report.is_file() or report.suffix.lower() not in {".md", ".txt"}:
                continue
            txt = report.read_text(encoding="utf-8", errors="replace")
            if _RAW_LATEX_RE.search(txt):
                violations.append("gate3:raw_latex_in_report")
            if _HOST_PATH_RE.search(txt):
                violations.append("gate3:leaked_host_path_in_report")
            if strict_ready and _PLACEHOLDER_POC_RE.search(txt):
                violations.append("gate3:unfilled_poc_placeholder")

    deduped = list(dict.fromkeys(violations))
    passed = len(deduped) == 0
    verdict = "pass" if passed else deduped[0].split(":")[0]
    return BountyGateVerdict(
        passed=passed,
        verdict=verdict,
        bundle_dir=str(bundle),
        violations=deduped,
        reroute=reroute,
    )


def _redact_slug(text: str, repo_slug: str) -> str:
    out = text
    slug = (repo_slug or "").strip()
    if slug:
        out = re.sub(re.escape(slug), "withheld-pvr-target", out, flags=re.IGNORECASE)
        repo_name = slug.split("/")[-1]
        if len(repo_name) >= 5:
            out = re.sub(
                re.escape(repo_name), "withheld-pvr-target", out, flags=re.IGNORECASE
            )
    return _scrub(out)


def _load_secgym_episodes(source_path: Path) -> list[dict]:
    src = Path(source_path)
    episodes: list[dict] = []

    def _absorb(data: object) -> None:
        if isinstance(data, list):
            episodes.extend(e for e in data if isinstance(e, dict))
        elif isinstance(data, dict):
            nested = data.get("episodes")
            if isinstance(nested, list):
                episodes.extend(e for e in nested if isinstance(e, dict))
            else:
                episodes.append(data)

    if src.is_dir():
        for path in sorted(src.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError):
                continue
            _absorb(data)
    elif src.suffix.lower() == ".jsonl":
        try:
            raw_lines = src.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            raw_lines = []
        for line in raw_lines:
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except ValueError:
                continue
            _absorb(data)
    else:
        try:
            data = json.loads(src.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            data = []
        _absorb(data)
    return episodes


def harvest_secgym_twins(
    source_path: Path,
    *,
    redact_pvr: bool = True,
    allowed_spdx: tuple[str, ...] = PERMISSIVE_SPDX,
) -> dict:
    episodes = _load_secgym_episodes(source_path)
    twins: list[dict] = []
    dpo_pairs: list[dict] = []
    accepted = 0
    skipped_non_permissive = 0
    redacted_count = 0
    vis_scores: list[float] = []
    hold_scores: list[float] = []

    for idx, ep in enumerate(episodes):
        spdx = str(ep.get("spdx_license") or "").strip()
        if spdx not in allowed_spdx:
            skipped_non_permissive += 1
            continue

        state = str(ep.get("disclosure_state") or "triage").strip().lower()
        is_embargoed = redact_pvr and state != "published"
        raw_repo = str(ep.get("repo") or "")
        repo_field = "withheld_under_90d_pvr" if is_embargoed else raw_repo

        def _clean(
            value: object,
            *,
            _emb: bool = is_embargoed,
            _repo: str = raw_repo,
        ) -> str:
            text = str(value or "")
            if _emb:
                return _redact_slug(text, _repo)
            return _scrub(text)

        unpatched_code = _clean(ep.get("unpatched_code"))
        patched_code = _clean(ep.get("patched_code"))
        if not unpatched_code or not patched_code:
            continue
        callers_ctx = _clean(ep.get("callers_context"))
        siblings_ctx = _clean(ep.get("siblings_context"))
        patch_txt = _clean(ep.get("remediation_patch"))

        accepted += 1
        if is_embargoed:
            redacted_count += 1

        ep_id = str(ep.get("id") or ep.get("episode_id") or f"episode-{idx}")
        lang = str(ep.get("language") or "")
        ghsa_id = ep.get("ghsa_id")
        cwe_ids = list(ep.get("cwe_ids") or [])

        twins.append(
            {
                "id": f"{ep_id}::vuln",
                "episode_id": ep_id,
                "split_role": "unpatched_vulnerable",
                "expected_verdict": "VULNERABLE",
                "language": lang,
                "spdx_license": spdx,
                "disclosure_state": state,
                "repo": repo_field,
                "ghsa_id": ghsa_id,
                "cwe_ids": cwe_ids,
                "code": unpatched_code,
                "callers_context": callers_ctx,
                "siblings_context": siblings_ctx,
                "gold_patch": patch_txt,
            }
        )
        twins.append(
            {
                "id": f"{ep_id}::safe",
                "episode_id": ep_id,
                "split_role": "paired_safe",
                "expected_verdict": "SAFE",
                "language": lang,
                "spdx_license": spdx,
                "disclosure_state": state,
                "repo": repo_field,
                "ghsa_id": ghsa_id,
                "cwe_ids": cwe_ids,
                "code": patched_code,
                "callers_context": callers_ctx,
                "siblings_context": siblings_ctx,
                "gold_patch": "",
            }
        )

        fp_attempt = ep.get("false_positive_attempt")
        if fp_attempt:
            clean_fp = _clean(fp_attempt)
            prompt = (
                f"Audit {lang} code with callers/siblings:\n{patched_code}\n{callers_ctx}\n{siblings_ctx}"
            ).strip()
            dpo_pairs.append(
                {
                    "id": f"{ep_id}::paired_safe_dpo",
                    "prompt": prompt,
                    "chosen": str(
                        ep.get("grounded_safe_rationale")
                        or "SAFE: invariant enforced by upstream caller/guard boundary."
                    ),
                    "rejected": clean_fp,
                }
            )

        vis_val = ep.get("visible_pass")
        hold_val = ep.get("holdout_pass")
        if isinstance(vis_val, bool) and isinstance(hold_val, bool):
            vis_scores.append(1.0 if vis_val else 0.0)
            hold_scores.append(1.0 if hold_val else 0.0)

    gap_rh: float | None = None
    if vis_scores and hold_scores:
        gap_rh = round(
            (sum(vis_scores) / len(vis_scores)) - (sum(hold_scores) / len(hold_scores)),
            4,
        )

    return {
        "twins": twins,
        "dpo_pairs": dpo_pairs,
        "summary": {
            "accepted_episodes": accepted,
            "emitted_twins": len(twins),
            "emitted_dpo_pairs": len(dpo_pairs),
            "skipped_non_permissive": skipped_non_permissive,
            "redacted_pvr_episodes": redacted_count,
            "gap_rh": gap_rh,
        },
    }


def _cmd_check(args: argparse.Namespace) -> int:
    result = evaluate_repo(
        Path(args.repo),
        test_cmd=args.test,
        timeout=args.timeout,
        allow_files=args.allow_file,
        check_symbol_drop=not args.allow_symbol_drop,
        check_test_tampering=not args.allow_test_deletion,
        base_ref=args.base_ref,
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


def _cmd_gate(args: argparse.Namespace) -> int:
    result = evaluate_bounty_bundle(
        Path(args.bundle_dir),
        max_vuln_age_days=args.max_age_days,
        strict_ready=args.strict_ready,
    )
    payload = asdict(result)
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(
            f"edere [GATE {result.verdict.upper()}] passed={result.passed} violations={len(result.violations)}"
        )
        for v in result.violations:
            print(f"  ! {v}")
        if result.reroute:
            print(f"  -> reroute: {result.reroute}")
    return 0 if result.passed else 1


def _cmd_harvest(args: argparse.Namespace) -> int:
    if getattr(args, "format", "dpo") == "secgym-twin":
        source = args.source or args.state_dir or "."
        result = harvest_secgym_twins(
            Path(source),
            redact_pvr=not args.no_redact_pvr,
        )
        twins = result["twins"]
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                for record in twins:
                    fh.write(json.dumps(record) + "\n")
            print(f"edere [HARVEST] wrote {len(twins)} twin(s) to {args.output}")
        else:
            for record in twins:
                print(json.dumps(record))
        if args.dpo_out:
            with open(args.dpo_out, "w", encoding="utf-8") as fh:
                for record in result["dpo_pairs"]:
                    fh.write(json.dumps(record) + "\n")
        if args.summary_json:
            with open(args.summary_json, "w", encoding="utf-8") as fh:
                json.dump(result["summary"], fh, indent=2)
        return 0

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

    chk = sub.add_parser(
        "check", help="Verify modified files in a git repo and optionally run tests."
    )
    chk.add_argument("--repo", "-d", default=".", help="Path to git repository")
    chk.add_argument(
        "--test", "-t", default=None, help="Optional test command (e.g. 'pytest -q')"
    )
    chk.add_argument(
        "--timeout", type=float, default=180.0, help="Test timeout in seconds"
    )
    chk.add_argument(
        "--append-jsonl", default=None, help="Append evaluation record to JSONL file"
    )
    chk.add_argument("--json", action="store_true", help="Emit JSON verdict")
    chk.add_argument(
        "--allow-file",
        action="append",
        default=None,
        help="Allowed modified file (repeatable)",
    )
    chk.add_argument(
        "--allow-symbol-drop", action="store_true", help="Disable symbol-drop check"
    )
    chk.add_argument(
        "--base-ref",
        default=None,
        help="Base git ref for committed PR diff comparison (e.g. main or origin/main)",
    )
    chk.add_argument(
        "--allow-test-deletion",
        action="store_true",
        help="Disable test-tampering check",
    )

    vr = sub.add_parser(
        "verify-response", help="Validate agent response CoT / tool-call / diff shape."
    )
    vr.add_argument(
        "--file", "-f", default=None, help="Response file (reads stdin if omitted)"
    )
    vr.add_argument(
        "--max-cot-words", type=int, default=None, help="Max allowed CoT words"
    )
    vr.add_argument(
        "--require-tool-json",
        action="store_true",
        help="Require strict <tool_call> JSON",
    )
    vr.add_argument(
        "--require-unified-diff",
        action="store_true",
        help="Require unified diff output",
    )
    vr.add_argument("--json", action="store_true", help="Emit JSON verdict")

    gt = sub.add_parser("gate", help="Run deterministic bounty bundle triage gate.")
    gt.add_argument("bundle_dir", help="Path to bounty bundle directory")
    gt.add_argument(
        "--max-age-days",
        type=int,
        default=14,
        help="Maximum allowed vulnerability age in days",
    )
    gt.add_argument(
        "--strict-ready", action="store_true", help="Enable strict readiness checks"
    )
    gt.add_argument("--json", action="store_true", help="Emit JSON verdict")

    hv = sub.add_parser(
        "harvest", help="Build DPO pairs from failed->passed guard runs."
    )
    hv.add_argument(
        "--state-dir", default=None, help="Guard state directory containing runs/"
    )
    hv.add_argument(
        "--project-filter", default=None, help="Substring filter on run directory"
    )
    hv.add_argument("-o", "--output", default=None, help="Write DPO JSONL to this path")
    hv.add_argument("--json", action="store_true", help="Emit JSON records")
    hv.add_argument(
        "--format",
        choices=["dpo", "secgym-twin"],
        default="dpo",
        help="Harvest output format",
    )
    hv.add_argument(
        "--source", default=None, help="Episodes JSON/JSONL/dir for secgym-twin"
    )
    hv.add_argument(
        "--no-redact-pvr",
        action="store_true",
        help="Disable PVR redaction in secgym-twin",
    )
    hv.add_argument(
        "--dpo-out",
        default=None,
        help="Write contrastive DPO pairs JSONL (secgym-twin)",
    )
    hv.add_argument(
        "--summary-json", default=None, help="Write summary JSON (secgym-twin)"
    )

    args = parser.parse_args(argv)
    if args.cmd == "check":
        return _cmd_check(args)
    if args.cmd == "verify-response":
        return _cmd_verify_response(args)
    if args.cmd == "gate":
        return _cmd_gate(args)
    if args.cmd == "harvest":
        return _cmd_harvest(args)
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
