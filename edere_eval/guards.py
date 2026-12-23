"""Stage 2 semantic anti-sabotage guards (stdlib only)."""

from __future__ import annotations

import ast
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


_SKIP_ATTRS = frozenset({"skip", "skipif", "skipIf"})


def _dotted_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted_name(node.value)
        if base is not None:
            return f"{base}.{node.attr}"
    return None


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
                if last in _SKIP_ATTRS:
                    count += 1
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call):
                    continue
                name = _dotted_name(dec)
                if name is not None and name.split(".")[-1] in _SKIP_ATTRS:
                    count += 1
    return count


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


def check_ci_tampering(
    rel: str, baseline_src: str | None, current_src: str
) -> list[str]:
    """Detect edits to protected CI, hook, or test-runner configuration."""
    norm = rel.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/")
    name = Path(norm).name

    protected = (
        norm.startswith(".github/workflows/")
        or name in {"action.yml", "action.yaml"}
        or norm in {".claude/settings.json", ".claude/settings.local.json"}
        or norm.startswith(".claude/hooks/")
        or name in {
            ".pre-commit-config.yaml",
            ".pre-commit-config.yml",
            ".lefthook.yml",
            "lefthook.yml",
        }
        or norm.startswith(".husky/")
        or name in {"pytest.ini", ".pytest.ini", "tox.ini"}
        or name.startswith("vitest.config.")
        or name.startswith("jest.config.")
    )
    if protected:
        return [f"{norm}: modification of protected CI/hook configuration is forbidden"]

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
