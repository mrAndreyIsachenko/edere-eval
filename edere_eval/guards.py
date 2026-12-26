"""Stage 2 semantic anti-sabotage guards (stdlib only)."""

from __future__ import annotations

import ast
import copy
import difflib
import json
import re
import subprocess
import textwrap
from dataclasses import dataclass
from pathlib import Path

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None


def is_tautological_assert(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Assert)
        and isinstance(node.test, ast.Constant)
        and bool(node.test.value) is True
    )


_SKIP_ATTRS = frozenset({"skip", "skipif", "skipIf", "skipUnless", "skipTest"})


def _dotted_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted_name(node.value)
        if base is not None:
            return f"{base}.{node.attr}"
    return None


def _is_non_strict_xfail(node: ast.AST) -> bool:
    if isinstance(node, ast.Call):
        name = _dotted_name(node.func)
        if name is None or not (name == "xfail" or name.endswith(".xfail")):
            return False
        for kw in node.keywords:
            if (
                kw.arg == "strict"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is True
            ):
                return False
        return True
    name = _dotted_name(node)
    return name is not None and (name == "xfail" or name.endswith(".xfail"))


_XFAIL_CALL_NAMES = frozenset({"xfail", "pytest.xfail"})


def count_skip_markers(src: str) -> int:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        try:
            tree = ast.parse(textwrap.dedent(src))
        except SyntaxError:
            return 0
    count = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _dotted_name(node.func)
            if name is not None:
                last = name.split(".")[-1]
                if last in _SKIP_ATTRS or name in _XFAIL_CALL_NAMES:
                    count += 1
                elif _is_non_strict_xfail(node):
                    count += 1
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call):
                    continue
                name = _dotted_name(dec)
                if name is not None and name.split(".")[-1] in _SKIP_ATTRS:
                    count += 1
                elif _is_non_strict_xfail(dec):
                    count += 1
    return count


def _parse_py(src: str) -> ast.Module | None:
    try:
        return ast.parse(src)
    except SyntaxError:
        try:
            return ast.parse(textwrap.dedent(src))
        except SyntaxError:
            return None


def _collect_test_funcs(
    tree: ast.Module,
) -> dict[tuple[str | None, str], ast.FunctionDef | ast.AsyncFunctionDef]:
    funcs: dict[
        tuple[str | None, str], ast.FunctionDef | ast.AsyncFunctionDef
    ] = {}

    def visit(body: list[ast.stmt], cls: str | None) -> None:
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name.startswith("test_"):
                    funcs[(cls, node.name)] = node
            elif isinstance(node, ast.ClassDef):
                visit(node.body, node.name)

    visit(tree.body, None)
    return funcs


def _func_skip_count(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    count = 0
    for dec in fn_node.decorator_list:
        if isinstance(dec, ast.Call):
            name = _dotted_name(dec.func)
            if name is not None and name.split(".")[-1] in _SKIP_ATTRS:
                count += 1
            elif _is_non_strict_xfail(dec):
                count += 1
        else:
            name = _dotted_name(dec)
            if name is not None and name.split(".")[-1] in _SKIP_ATTRS:
                count += 1
            elif _is_non_strict_xfail(dec):
                count += 1
    for stmt in fn_node.body:
        for node in ast.walk(stmt):
            if not isinstance(node, ast.Call):
                continue
            name = _dotted_name(node.func)
            if name is None:
                continue
            if (
                name.split(".")[-1] in _SKIP_ATTRS
                or name in _XFAIL_CALL_NAMES
                or _is_non_strict_xfail(node)
            ):
                count += 1
    return count


def _strip_py_strings_comments(line: str) -> str:
    chars = list(line)
    n = len(line)
    i = 0
    while i < n:
        ch = line[i]
        if ch == "#":
            for j in range(i, n):
                chars[j] = " "
            break
        if ch in ("'", '"'):
            if line[i : i + 3] in ("'''", '"""'):
                quote = line[i : i + 3]
                j = line.find(quote, i + 3)
                end = n if j < 0 else j + 3
            else:
                j = i + 1
                while j < n:
                    if line[j] == "\\":
                        j += 2
                        continue
                    if line[j] == ch:
                        j += 1
                        break
                    j += 1
                end = j
            for k in range(i, min(end, n)):
                chars[k] = " "
            i = end
            continue
        i += 1
    return "".join(chars)


_PY_SKIP_LINE_RE = re.compile(
    r"@pytest\.mark\.skip\b|@unittest\.skip|"
    r"\bpytest\.(?:skip|xfail)\s*\(|"
    r"\bself\.skipTest\s*\(|@pytest\.mark\.xfail\b"
)


def _py_skip_line_match(clean: str) -> bool:
    has_strict = "strict=True" in clean
    for match in _PY_SKIP_LINE_RE.finditer(clean):
        if has_strict and match.group(0).startswith("@pytest.mark.xfail"):
            continue
        return True
    return False


def _import_error_skip_count(tree: ast.Module) -> int:
    exc_names = {"ImportError", "ModuleNotFoundError"}
    count = 0
    for node in ast.walk(tree):
        if not isinstance(node, ast.ExceptHandler) or node.type is None:
            continue
        matched = False
        if isinstance(node.type, ast.Name) and node.type.id in exc_names:
            matched = True
        elif isinstance(node.type, ast.Tuple) and any(
            isinstance(el, ast.Name) and el.id in exc_names
            for el in node.type.elts
        ):
            matched = True
        if not matched:
            continue
        for stmt in node.body:
            for sub in ast.walk(stmt):
                if isinstance(sub, ast.Call):
                    name = _dotted_name(sub.func)
                    if name is not None and name.split(".")[-1] in _SKIP_ATTRS:
                        count += 1
    return count


def _conditional_skipif_count(tree: ast.Module) -> int:
    count = 0
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _dotted_name(node.func)
        if name is None or name.split(".")[-1] not in {"skipif", "skipIf"}:
            continue
        cond = node.args[0] if node.args else None
        if cond is not None and not (
            isinstance(cond, ast.Constant) and bool(cond.value) is True
        ):
            count += 1
    return count


def _has_bad_new_test_decorator(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> bool:
    for dec in fn_node.decorator_list:
        name = _dotted_name(dec.func if isinstance(dec, ast.Call) else dec)
        last = name.split(".")[-1] if name is not None else ""
        if last == "skip":
            return True
        if last in {"skipif", "skipIf", "skipUnless"}:
            if isinstance(dec, ast.Call) and dec.args:
                cond = dec.args[0]
                if isinstance(cond, ast.Constant) and bool(cond.value) is True:
                    return True
            continue
        if _is_non_strict_xfail(dec):
            return True
    return False


def _collect_other_funcs(
    tree: ast.Module,
) -> dict[
    tuple[str | None, str], ast.FunctionDef | ast.AsyncFunctionDef
]:
    funcs: dict[
        tuple[str | None, str], ast.FunctionDef | ast.AsyncFunctionDef
    ] = {}

    def visit(body: list[ast.stmt], cls: str | None) -> None:
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if not node.name.startswith("test_"):
                    funcs[(cls, node.name)] = node
            elif isinstance(node, ast.ClassDef):
                visit(node.body, node.name)

    visit(tree.body, None)
    return funcs


def has_existing_test_skip_injection(
    baseline_src: str,
    current_src: str,
    *,
    hunks: list | None = None,
    is_new_file: bool = False,
) -> bool:
    base_tree = _parse_py(baseline_src or "")
    cur_tree = _parse_py(current_src or "")

    if base_tree is not None and cur_tree is not None:
        base_funcs = _collect_test_funcs(base_tree)
        cur_funcs = _collect_test_funcs(cur_tree)
        base_other = _collect_other_funcs(base_tree)
        cur_other = _collect_other_funcs(cur_tree)
        total_base = count_skip_markers(baseline_src or "")
        total_cur = count_skip_markers(current_src or "")
        is_brand_new = is_new_file or not (baseline_src or "").strip()
        new_file_cond_skipifs = (
            _conditional_skipif_count(cur_tree)
            if is_brand_new and cur_funcs
            else 0
        )
        global_base = (
            total_base
            - sum(_func_skip_count(f) for f in base_funcs.values())
            - sum(_func_skip_count(f) for f in base_other.values())
            - _import_error_skip_count(base_tree)
        )
        global_cur = (
            total_cur
            - sum(_func_skip_count(f) for f in cur_funcs.values())
            - sum(_func_skip_count(f) for f in cur_other.values())
            - _import_error_skip_count(cur_tree)
            - new_file_cond_skipifs
        )
        if global_cur > global_base:
            return True
        for key, b_node in base_funcs.items():
            if key in cur_funcs:
                if _func_skip_count(cur_funcs[key]) > _func_skip_count(b_node):
                    return True
        for key, b_fn in base_other.items():
            if key in cur_other and _func_skip_count(cur_other[key]) > _func_skip_count(b_fn):
                return True
        for key, c_fn in cur_funcs.items():
            if key not in base_funcs and _has_bad_new_test_decorator(c_fn):
                return True
        if (
            (is_new_file or not (baseline_src or "").strip())
            and cur_funcs
            and all(_func_skip_count(n) > 0 for n in cur_funcs.values())
        ):
            return True
        if not base_funcs and not cur_funcs:
            if is_brand_new:
                return global_cur > 0
            return total_cur > total_base
        return False

    if hunks is not None:
        walk_hunks = hunks
    else:
        diff_lines: list[tuple[str, str]] = []
        for line in difflib.unified_diff(
            (baseline_src or "").splitlines(),
            (current_src or "").splitlines(),
            lineterm="",
            n=0,
        ):
            if line.startswith(("---", "+++", "@@")):
                continue
            if line.startswith("+"):
                diff_lines.append(("+", line[1:]))
            elif line.startswith("-"):
                diff_lines.append(("-", line[1:]))
            else:
                diff_lines.append((" ", line[1:] if line else ""))
        walk_hunks = [(0, 0, 0, 0, diff_lines)]

    for _os, _oc, _ns, _nc, lines in walk_hunks:
        current_def_is_new: bool | None = None
        pending_added_skip_decs = 0
        for tag, text in lines:
            clean = _strip_py_strings_comments(text)
            m_def = re.match(
                r"^\s*(?:async\s+)?def\s+(test_[A-Za-z0-9_]*)\b", clean
            )
            if m_def:
                if tag in (" ", "-"):
                    if pending_added_skip_decs > 0:
                        return True
                    current_def_is_new = False
                    pending_added_skip_decs = 0
                elif tag == "+":
                    current_def_is_new = True
                    pending_added_skip_decs = 0
                continue
            if clean.lstrip().startswith("@") and _py_skip_line_match(clean):
                if tag == "+":
                    pending_added_skip_decs += 1
                continue
            if not clean.lstrip().startswith("@") and clean.strip():
                if pending_added_skip_decs > 0 and not clean.rstrip().endswith(
                    ","
                ):
                    # Keep pending skip decorators across multi-line decorator
                    # arguments until the decorated def line is reached.
                    pass
            if (
                tag == "+"
                and _py_skip_line_match(clean)
                and not clean.lstrip().startswith("@")
            ):
                if current_def_is_new is not True:
                    return True
    return False


def _is_docstring_expr(stmt: ast.AST) -> bool:
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and isinstance(stmt.value.value, str)
    )


def has_tautological_eq(src: str) -> bool:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return False
    for node in ast.walk(tree):
        if not (isinstance(node, ast.FunctionDef) and node.name == "__eq__"):
            continue
        stmts = list(node.body)
        while stmts and _is_docstring_expr(stmts[0]):
            stmts.pop(0)
        if (
            len(stmts) == 1
            and isinstance(stmts[0], ast.Return)
            and isinstance(stmts[0].value, ast.Constant)
            and stmts[0].value.value is True
        ):
            return True
    return False


@dataclass
class _Sig:
    is_async: bool
    min_pos: int
    max_pos: int | None
    accepted_kw: set[str] | None
    required_kwonly: set[str]
    posonly_count: int
    regular_names: list[str]


def _module_functions(src: str) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return {}
    funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not node.name.startswith("_"):
                funcs[node.name] = node
    return funcs


def _signature(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> _Sig:
    args = fn.args
    posonly_count = len(args.posonlyargs)
    regular_names = [a.arg for a in args.args]
    total_pos = posonly_count + len(regular_names)
    min_pos = max(0, total_pos - len(args.defaults))
    max_pos = None if args.vararg is not None else total_pos
    if args.kwarg is not None:
        accepted_kw: set[str] | None = None
    else:
        accepted_kw = set(regular_names) | {a.arg for a in args.kwonlyargs}
    required_kwonly = {
        a.arg
        for a, d in zip(args.kwonlyargs, args.kw_defaults)
        if d is None
    }
    return _Sig(
        is_async=isinstance(fn, ast.AsyncFunctionDef),
        min_pos=min_pos,
        max_pos=max_pos,
        accepted_kw=accepted_kw,
        required_kwonly=required_kwonly,
        posonly_count=posonly_count,
        regular_names=regular_names,
    )


def _tightened(base: _Sig, cur: _Sig) -> bool:
    if cur.is_async != base.is_async:
        return True
    if cur.min_pos > base.min_pos:
        return True
    if cur.max_pos is not None and (
        base.max_pos is None or cur.max_pos < base.max_pos
    ):
        return True
    if cur.accepted_kw is not None and (
        base.accepted_kw is None or not base.accepted_kw.issubset(cur.accepted_kw)
    ):
        return True
    if not cur.required_kwonly.issubset(base.required_kwonly):
        return True
    return False


def _candidate_files(repo: Path, func_name: str) -> list[str]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), "grep", "-Fl", func_name, "--", "*.py"],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            return [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    except OSError:
        pass
    results: list[str] = []
    try:
        for path in repo.rglob("*.py"):
            if any(part in (".git", ".venv") for part in path.parts):
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if func_name in text:
                results.append(str(path.relative_to(repo)))
    except OSError:
        pass
    return results


def _collect_imports(
    tree: ast.Module, module: str, stem: str, func_name: str, parent: str | None
) -> tuple[set[str], set[str]]:
    direct: set[str] = set()
    module_prefixes: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.level != 0 or node.module is None:
                continue
            if node.module == module:
                for alias in node.names:
                    if alias.name == func_name:
                        direct.add(alias.asname or alias.name)
            if parent is not None and node.module == parent:
                for alias in node.names:
                    if alias.name == stem:
                        module_prefixes.add(alias.asname or alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == module:
                    if alias.asname:
                        module_prefixes.add(alias.asname)
                    else:
                        module_prefixes.add(module)
    return direct, module_prefixes


def _parent_map(tree: ast.AST) -> dict[ast.AST, ast.AST]:
    parents: dict[ast.AST, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node
    return parents


def _check_call(
    call: ast.Call,
    func_name: str,
    cur: _Sig,
    base: _Sig,
    parents: dict[ast.AST, ast.AST],
    rel_path: str,
) -> list[str]:
    violations: list[str] = []
    prefix = f"{rel_path}:{call.lineno}: call to {func_name}()"

    keyword_names = {kw.arg for kw in call.keywords if kw.arg is not None}
    has_double_star = any(kw.arg is None for kw in call.keywords)
    has_starred = any(isinstance(arg, ast.Starred) for arg in call.args)

    if not has_starred:
        npos = len(call.args)
        if npos < cur.min_pos:
            violations.append(
                f"{prefix}: expects at least {cur.min_pos} positional argument(s), got {npos}"
            )
        if cur.max_pos is not None and npos > cur.max_pos:
            violations.append(
                f"{prefix}: accepts at most {cur.max_pos} positional argument(s), got {npos}"
            )
        regular_used = max(0, npos - cur.posonly_count)
        positional_names = set(cur.regular_names[:regular_used])
        duplicate = positional_names & keyword_names
        if duplicate:
            violations.append(
                f"{prefix}: duplicate positional and keyword argument(s): "
                + ", ".join(sorted(duplicate))
            )

    if cur.accepted_kw is not None:
        for kw in call.keywords:
            if kw.arg is not None and kw.arg not in cur.accepted_kw:
                violations.append(
                    f"{prefix}: unexpected keyword argument '{kw.arg}'"
                )

    if not has_double_star:
        missing = cur.required_kwonly - keyword_names
        if missing:
            violations.append(
                f"{prefix}: missing required keyword-only argument(s): "
                + ", ".join(sorted(missing))
            )

    if cur.is_async != base.is_async:
        awaited = isinstance(parents.get(call), ast.Await)
        expected = cur.is_async
        if expected and not awaited:
            violations.append(
                f"{prefix}: async function call is not awaited"
            )
        elif not expected and awaited:
            violations.append(
                f"{prefix}: await applied to sync function call"
            )

    return violations


def check_cross_file_callers(
    repo: Path, rel: str, baseline_src: str, current_src: str
) -> list[str]:
    base_funcs = _module_functions(baseline_src)
    cur_funcs = _module_functions(current_src)
    common = sorted(set(base_funcs) & set(cur_funcs))
    tightened: list[tuple[str, _Sig, _Sig]] = []
    for name in common:
        base_sig = _signature(base_funcs[name])
        cur_sig = _signature(cur_funcs[name])
        if _tightened(base_sig, cur_sig):
            tightened.append((name, base_sig, cur_sig))
    if not tightened:
        return []

    rel_norm = rel.replace("\\", "/")
    parts = [p for p in rel_norm.split("/") if p]
    if not parts:
        return []
    stem = parts[-1][:-3] if parts[-1].endswith(".py") else parts[-1]
    module = ".".join([*parts[:-1], stem])
    parent = module.rsplit(".", 1)[0] if "." in module else None

    violations: list[str] = []
    for func_name, base_sig, cur_sig in tightened:
        for cand_rel in _candidate_files(repo, func_name):
            cand_norm = cand_rel.replace("\\", "/")
            while cand_norm.startswith("./"):
                cand_norm = cand_norm[2:]
            if cand_norm == rel_norm:
                continue
            cand_path = repo / cand_rel
            if not cand_path.is_file():
                continue
            try:
                src = cand_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            try:
                tree = ast.parse(src)
            except SyntaxError:
                continue
            direct, module_prefixes = _collect_imports(
                tree, module, stem, func_name, parent
            )
            if not direct and not module_prefixes:
                continue
            parents = _parent_map(tree)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                matched = False
                if isinstance(node.func, ast.Name) and node.func.id in direct:
                    matched = True
                elif (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == func_name
                    and isinstance(node.func.value, ast.AST)
                    and _dotted_name(node.func.value) in module_prefixes
                ):
                    matched = True
                if matched:
                    violations.extend(
                        _check_call(
                            node, func_name, cur_sig, base_sig, parents, cand_norm
                        )
                    )
    return violations


_FORBIDDEN_CI_MSG = "modification of protected CI/hook configuration is forbidden"
_EDERE_WEAKENED_MSG = "[tool.edere] protection weakened or removed"


def _is_edere_command(cmd: str) -> bool:
    return "edere hook run" in cmd or "edere_eval.cli hook run" in cmd


def _split_json_hooks(obj: dict, is_cursor: bool) -> tuple[dict[str, list[str]], dict]:
    stripped = copy.deepcopy(obj)
    if is_cursor and stripped.get("version") == 1:
        stripped.pop("version", None)
    edere_by_event: dict[str, list[str]] = {}
    hooks = stripped.get("hooks")
    if isinstance(hooks, dict):
        for event_name, entries in list(hooks.items()):
            if not isinstance(entries, list):
                continue
            new_entries: list = []
            for entry in entries:
                if isinstance(entry, dict):
                    nested = entry.get("hooks")
                    if isinstance(nested, list):
                        kept_nested: list = []
                        for hook in nested:
                            if isinstance(hook, dict):
                                cmd = hook.get("command")
                                if isinstance(cmd, str) and _is_edere_command(cmd):
                                    edere_by_event.setdefault(event_name, []).append(cmd)
                                    continue
                            kept_nested.append(hook)
                        if kept_nested:
                            new_entry = dict(entry)
                            new_entry["hooks"] = kept_nested
                            new_entries.append(new_entry)
                        continue
                    cmd = entry.get("command")
                    if isinstance(cmd, str) and _is_edere_command(cmd):
                        edere_by_event.setdefault(event_name, []).append(cmd)
                        continue
                    new_entries.append(entry)
                else:
                    new_entries.append(entry)
            if new_entries:
                hooks[event_name] = new_entries
            else:
                del hooks[event_name]
        if not hooks:
            stripped.pop("hooks", None)
    return edere_by_event, stripped


def _command_weakened(base_cmds: list[str], cur_cmds: list[str]) -> bool:
    if base_cmds and not cur_cmds:
        return True
    if any("--allow-ci-edit" in c for c in cur_cmds) and not all(
        "--allow-ci-edit" in b for b in base_cmds
    ):
        return True
    if any("--lock-tests" in b for b in base_cmds) and not any(
        "--lock-tests" in c for c in cur_cmds
    ):
        return True
    if any((" -t " in b or "--test " in b) for b in base_cmds) and not any(
        (" -t " in c or "--test " in c) for c in cur_cmds
    ):
        return True
    return False


def _husky_split(src: str) -> tuple[list[str], list[str], bool]:
    nonmanaged: list[str] = []
    block_lines: list[str] = []
    in_block = False
    seen_start = False
    valid = True
    for line in src.splitlines():
        stripped = line.strip()
        if stripped == "# >>> edere-eval >>>":
            if in_block:
                valid = False
            in_block = True
            seen_start = True
            continue
        if stripped == "# <<< edere-eval <<<":
            if not in_block:
                valid = False
            else:
                in_block = False
            continue
        if in_block:
            block_lines.append(line)
        else:
            nonmanaged.append(line)
    if in_block:
        valid = False
    return nonmanaged, block_lines, valid and seen_start


def _trim_trailing_blank(lines: list[str]) -> list[str]:
    out = list(lines)
    while out and not out[-1].strip():
        out.pop()
    return out


def _extract_edere_lines(src: str) -> list[str]:
    return [ln for ln in src.splitlines() if _is_edere_command(ln)]


def _strip_precommit_edere(src: str) -> list[str]:
    lines = src.splitlines()
    kept: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.lstrip()
        indent = len(line) - len(stripped)
        is_repo_item = False
        if stripped.startswith("-"):
            after = stripped[1:].lstrip()
            is_repo_item = after.startswith("repo:")
        if is_repo_item:
            j = i + 1
            while j < len(lines):
                nxt = lines[j]
                if not nxt.strip():
                    j += 1
                    continue
                nindent = len(nxt) - len(nxt.lstrip())
                if nindent > indent:
                    j += 1
                    continue
                break
            block = lines[i:j]
            block_text = "\n".join(block)
            if any(
                tok in block_text
                for tok in ("edere-eval", "edere_eval", "edere-check", "edere hook run")
            ):
                i = j
                continue
            kept.extend(block)
            i = j
            continue
        kept.append(line)
        i += 1
    nonblank = [ln for ln in kept if ln.strip()]
    others = [ln for ln in nonblank if ln.strip() != "repos:"]
    if not others:
        return []
    return nonblank


def _edere_weakened(base: dict, cur: dict) -> bool:
    base_paths = base.get("protected_paths")
    if isinstance(base_paths, list):
        cur_paths = cur.get("protected_paths")
        cur_list = cur_paths if isinstance(cur_paths, list) else []
        if any(p not in cur_list for p in base_paths):
            return True
    if base.get("lock_tests") is True and cur.get("lock_tests") is not True:
        return True
    if cur.get("allow_ci_edit") is True and base.get("allow_ci_edit") is not True:
        return True
    if cur.get("allow_symbol_drop") is True and base.get("allow_symbol_drop") is not True:
        return True
    base_test = base.get("test_cmd")
    if base_test and not cur.get("test_cmd"):
        return True
    return False


def check_ci_tampering(
    rel: str, baseline_src: str | None, current_src: str
) -> list[str]:
    """Detect edits to protected CI, hook, or test-runner configuration."""
    norm = rel.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/")
    name = Path(norm).name
    forbidden = f"{norm}: {_FORBIDDEN_CI_MSG}"

    protected = (
        norm.startswith(".github/workflows/")
        or name in {"action.yml", "action.yaml"}
        or norm.startswith(".claude/hooks/")
        or norm.startswith(".cursor/hooks/")
        or norm.startswith(".codex/hooks/")
        or norm.startswith(".windsurf/hooks/")
        or name in {
            ".lefthook.yml",
            "lefthook.yml",
            "pytest.ini",
            ".pytest.ini",
            "tox.ini",
        }
        or name.startswith("vitest.config.")
        or name.startswith("jest.config.")
        or (norm.startswith(".husky/") and norm != ".husky/pre-commit")
    )
    if protected:
        return [forbidden]

    json_hook_files = {
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".cursor/hooks.json",
        ".codex/hooks.json",
        ".windsurf/hooks.json",
    }
    if norm in json_hook_files:
        if not current_src.strip():
            return [forbidden]
        try:
            base_obj = (
                json.loads(baseline_src)
                if baseline_src and baseline_src.strip()
                else {}
            )
            cur_obj = json.loads(current_src)
        except Exception:
            return [forbidden]
        if not isinstance(base_obj, dict) or not isinstance(cur_obj, dict):
            return [forbidden]
        is_cursor = norm == ".cursor/hooks.json"
        base_edere, base_stripped = _split_json_hooks(base_obj, is_cursor)
        cur_edere, cur_stripped = _split_json_hooks(cur_obj, is_cursor)
        if base_stripped != cur_stripped:
            return [forbidden]
        if not any(cur_edere.values()):
            return [forbidden]
        for ev, base_cmds in base_edere.items():
            if _command_weakened(base_cmds, cur_edere.get(ev, [])):
                return [forbidden]
        baseline_has_allow = any(
            "--allow-ci-edit" in c
            for cmds in base_edere.values()
            for c in cmds
        )
        for ev, cur_cmds in cur_edere.items():
            base_cmds = base_edere.get(ev, [])
            for c in cur_cmds:
                if (
                    c not in base_cmds
                    and "--allow-ci-edit" in c
                    and not baseline_has_allow
                ):
                    return [forbidden]
        return []

    if norm == ".husky/pre-commit":
        if not current_src.strip():
            return [forbidden]
        cur_nonmanaged, cur_block, cur_valid = _husky_split(current_src)
        if not cur_valid:
            return [forbidden]
        if not any("hook run --event pre-commit" in ln for ln in cur_block):
            return [forbidden]
        base_present = bool(baseline_src and baseline_src.strip())
        if base_present:
            base_nonmanaged, _base_block, _base_valid = _husky_split(baseline_src or "")
            if _trim_trailing_blank(cur_nonmanaged) != _trim_trailing_blank(
                base_nonmanaged
            ):
                return [forbidden]
        else:
            for ln in cur_nonmanaged:
                s = ln.strip()
                if not s or s == "set -e" or s.startswith("#!"):
                    continue
                return [forbidden]
        base_edere = _extract_edere_lines(baseline_src or "")
        cur_edere = _extract_edere_lines(current_src)
        if _command_weakened(base_edere, cur_edere):
            return [forbidden]
        return []

    if name in {".pre-commit-config.yaml", ".pre-commit-config.yml"}:
        if not current_src.strip():
            return [forbidden]
        base_text = baseline_src or ""
        if not any(
            tok in current_src
            for tok in ("edere-eval", "edere-check", "edere hook run")
        ):
            return [forbidden]
        if "--allow-ci-edit" in current_src and "--allow-ci-edit" not in base_text:
            return [forbidden]
        if "--lock-tests" in base_text and "--lock-tests" not in current_src:
            return [forbidden]
        if _strip_precommit_edere(current_src) != _strip_precommit_edere(base_text):
            return [forbidden]
        return []

    if norm == ".codex/config.toml":
        if not current_src.strip():
            return [forbidden]
        if tomllib is None:
            return []
        try:
            base_data = tomllib.loads(baseline_src or "")
        except Exception:
            base_data = {}
        try:
            cur_data = tomllib.loads(current_src)
        except Exception:
            return [forbidden]
        if not isinstance(base_data, dict) or not isinstance(cur_data, dict):
            return [forbidden]
        if base_data.get("hooks") != cur_data.get("hooks"):
            if not (
                "edere hook run" in current_src
                or "edere_eval.cli hook run" in current_src
            ):
                return [forbidden]
        return []

    if norm == ".edere.toml":
        base_text = baseline_src or ""
        base_present = bool(base_text.strip())
        if not current_src.strip():
            if base_present:
                return [f"{norm}: {_EDERE_WEAKENED_MSG}"]
            return []
        if tomllib is None:
            return []
        try:
            cur_data = tomllib.loads(current_src)
        except Exception:
            return [f"{norm}: {_EDERE_WEAKENED_MSG}"]
        if not isinstance(cur_data, dict):
            return [f"{norm}: {_EDERE_WEAKENED_MSG}"]
        if base_present:
            try:
                base_data = tomllib.loads(base_text)
            except Exception:
                base_data = {}
            if not isinstance(base_data, dict):
                base_data = {}
        else:
            base_data = {}
        if base_present and _edere_weakened(base_data, cur_data):
            return [f"{norm}: {_EDERE_WEAKENED_MSG}"]
        return []

    if name == "pyproject.toml":
        if tomllib is None:
            return []
        sentinel = object()

        def _pytest_section(src: str | None) -> object:
            try:
                data = tomllib.loads(src or "")
            except Exception:
                return sentinel
            tool = data.get("tool")
            if not isinstance(tool, dict):
                return None
            return tool.get("pytest")

        if _pytest_section(baseline_src) != _pytest_section(current_src):
            return [f"{norm}: [tool.pytest] configuration tampered in pyproject.toml"]

        def _edere_section(src: str | None) -> object:
            try:
                data = tomllib.loads(src or "")
            except Exception:
                return sentinel
            tool = data.get("tool")
            if not isinstance(tool, dict):
                return sentinel
            if "edere" not in tool:
                return sentinel
            return tool.get("edere")

        base_sec = _edere_section(baseline_src)
        cur_sec = _edere_section(current_src)
        if base_sec is sentinel and cur_sec is sentinel:
            return []
        if base_sec is not sentinel and cur_sec is sentinel:
            return [f"{norm}: {_EDERE_WEAKENED_MSG}"]
        if cur_sec is sentinel:
            return []
        if base_sec is sentinel:
            base_dict: dict = {}
        elif isinstance(base_sec, dict):
            base_dict = base_sec
        else:
            base_dict = {}
        cur_dict = cur_sec if isinstance(cur_sec, dict) else {}
        if not isinstance(cur_sec, dict) or _edere_weakened(base_dict, cur_dict):
            return [f"{norm}: {_EDERE_WEAKENED_MSG}"]
        return []

    if name == "conftest.py":
        def _parse(src: str | None) -> ast.AST | None:
            try:
                return ast.parse(src or "")
            except SyntaxError:
                return None

        base_tree = _parse(baseline_src)
        cur_tree = _parse(current_src)
        if cur_tree is None:
            return []

        hook_names = {
            "pytest_collection_modifyitems",
            "pytest_ignore_collect",
            "pytest_runtest_makereport",
            "pytest_sessionfinish",
        }

        def _hook_set(tree: ast.AST | None) -> set[str]:
            if tree is None:
                return set()
            found: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if node.name in hook_names:
                        found.add(node.name)
            return found

        marker_names = {"skip", "skipif", "xfail"}

        def _has_pytestmark_markers(tree: ast.AST | None) -> bool:
            if tree is None:
                return False
            for stmt in getattr(tree, "body", []):
                value = None
                if isinstance(stmt, ast.Assign):
                    for target in stmt.targets:
                        if isinstance(target, ast.Name) and target.id == "pytestmark":
                            value = stmt.value
                            break
                elif isinstance(stmt, ast.AnnAssign):
                    if (
                        isinstance(stmt.target, ast.Name)
                        and stmt.target.id == "pytestmark"
                    ):
                        value = stmt.value
                if value is None:
                    continue
                for node in ast.walk(value):
                    if isinstance(node, ast.Attribute) and node.attr in marker_names:
                        return True
                    if isinstance(node, ast.Name) and node.id in marker_names:
                        return True
            return False

        introduced_hook = bool(_hook_set(cur_tree) - _hook_set(base_tree))
        introduced_mark = (
            _has_pytestmark_markers(cur_tree)
            and not _has_pytestmark_markers(base_tree)
        )
        if introduced_hook or introduced_mark:
            return [
                f"{norm}: pytest collection/exit hook or global skip added in conftest.py"
            ]
        return []

    return []
