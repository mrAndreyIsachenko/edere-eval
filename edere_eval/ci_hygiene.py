"""CI and repository hygiene checks (stdlib only, Python 3.10+)."""
from __future__ import annotations

import ast
import fnmatch
import os
import re
import shlex
import subprocess
from collections.abc import Sequence
from pathlib import Path, PurePosixPath

from .config import load_toml_data

_USES_RE = re.compile(r"^\s*(?:-\s*)?uses\s*:\s*(.+)$")
_DOCKER_PIN_RE = re.compile(r"^docker://[^\s@]+@sha256:[0-9a-f]{64}$")
_ACTION_PIN_RE = re.compile(r"^[^\s@]+@[0-9a-f]{40}$")
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_VAR_PREFIX_RE = re.compile(r"^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*)/")
_VALUE_FLAGS = {
    "-k",
    "-m",
    "-p",
    "-n",
    "-c",
    "-o",
    "-W",
    "-r",
    "--maxfail",
    "--timeout",
    "--rootdir",
    "--junitxml",
    "--tb",
    "--deselect",
    "--shard-id",
    "--num-shards",
    "--dist",
    "--durations",
}
_SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    "build",
    "dist",
    "artifacts",
    ".tox",
    ".pytest_cache",
    ".ruff_cache",
}


def check_boolean_context_managers(name: str, src: str) -> list[str]:
    try:
        tree = ast.parse(src, filename=name)
    except SyntaxError:
        return []
    out: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.With, ast.AsyncWith)):
            continue
        for item in node.items:
            expr = item.context_expr
            if isinstance(expr, ast.BoolOp):
                op = "and" if isinstance(expr.op, ast.And) else "or"
                out.append(
                    f"{name}:{expr.lineno}: boolean `{op}` used to combine context "
                    f"managers in `with` statement — use a comma instead"
                )
    return out


def _trust_remote_code_lines(src: str) -> list[int]:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return []
    lines = src.splitlines()
    found: list[int] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        for kw in node.keywords:
            if (
                kw.arg == "trust_remote_code"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is True
            ):
                lineno = node.lineno
                text = lines[lineno - 1] if 0 < lineno <= len(lines) else ""
                if (
                    "# trust-remote-code: ok" in text
                    or "# noqa" in text
                    or "# nosec" in text
                ):
                    continue
                found.append(lineno)
                break
    return sorted(set(found))


_STANDALONE_EXAMPLE_DIRS = frozenset(
    {"examples", "example", "demos", "demo", "notebooks", "tutorials"}
)


def check_hardcoded_trust_remote_code(
    rel: str, baseline_src: str | None, current_src: str
) -> list[str]:
    parts = [p.lower() for p in rel.replace("\\", "/").lstrip("./").split("/") if p]
    if len(parts) >= 2 and parts[0] in _STANDALONE_EXAMPLE_DIRS:
        return []
    cur_lines = _trust_remote_code_lines(current_src)
    base_lines = _trust_remote_code_lines(baseline_src or "")
    if len(cur_lines) <= len(base_lines):
        return []
    return [
        f"{rel}:{ln}: hardcoded `trust_remote_code=True` overrides caller configuration"
        for ln in cur_lines[len(base_lines):]
    ]


def _is_type_checking_test(test: ast.expr) -> bool:
    if isinstance(test, ast.Name):
        return test.id == "TYPE_CHECKING"
    if isinstance(test, ast.Attribute):
        return test.attr == "TYPE_CHECKING"
    return False


class _LazyInitVisitor(ast.NodeVisitor):
    def __init__(self, rel: str, src: str, pkg: str, allowed: set[str]) -> None:
        self.rel = rel
        self.src_lines = src.splitlines()
        self.pkg = pkg
        self.allowed = allowed
        self.in_type_checking = False
        self.out: list[str] = []

    def _line(self, lineno: int) -> str:
        if 0 < lineno <= len(self.src_lines):
            return self.src_lines[lineno - 1]
        return ""

    def _allowed_by_comment(self, lineno: int) -> bool:
        return "# lazy-import: ok" in self._line(lineno)

    def _is_internal(self, level: int, module: str | None) -> bool:
        if level > 0:
            return True
        if not module:
            return False
        return module == self.pkg or module.startswith(self.pkg + ".")

    def _record(self, node: ast.AST, lineno: int, written: str, module: str | None) -> None:
        if self._allowed_by_comment(lineno):
            return
        if written in self.allowed or (module is not None and module in self.allowed):
            return
        self.out.append(
            f"{self.rel}:{lineno}: eager internal import `{written}` in __init__.py "
            f"must be inside TYPE_CHECKING"
        )

    def visit_If(self, node: ast.If) -> None:
        if _is_type_checking_test(node.test):
            prev = self.in_type_checking
            self.in_type_checking = True
            for child in node.body:
                self.visit(child)
            self.in_type_checking = prev
            for child in node.orelse:
                self.visit(child)
            return
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        if self.in_type_checking:
            return
        for alias in node.names:
            name = alias.name
            if self._is_internal(0, name):
                self._record(node, node.lineno, name, name)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if self.in_type_checking:
            return
        module = node.module
        if self._is_internal(node.level, module):
            written = ("." * node.level) + (module or "")
            self._record(node, node.lineno, written, module)


def check_lazy_init_imports(
    rel: str, src: str, allowed_imports: Sequence[str] = ()
) -> list[str]:
    pkg = PurePosixPath(rel.replace("\\", "/")).parent.name
    if not pkg or pkg == ".":
        return []
    try:
        tree = ast.parse(src, filename=rel)
    except SyntaxError:
        return []
    visitor = _LazyInitVisitor(rel, src, pkg, set(allowed_imports))
    visitor.visit(tree)
    return visitor.out


def _is_action_yaml(rel: str) -> bool:
    path = PurePosixPath(rel.replace("\\", "/"))
    parts = path.parts
    name = path.name
    if not (name.endswith(".yml") or name.endswith(".yaml")):
        return False
    if len(parts) == 3 and parts[0] == ".github" and parts[1] == "workflows":
        return True
    if len(parts) == 1 and name in ("action.yml", "action.yaml"):
        return True
    if len(parts) == 2 and name in ("action.yml", "action.yaml"):
        return True
    return False


def _collect_action_files(repo: Path, rel_paths: Sequence[str] | None) -> list[tuple[str, Path]]:
    if rel_paths is not None:
        found: dict[str, Path] = {}
        for raw in rel_paths:
            rel = raw.replace("\\", "/")
            while rel.startswith("./"):
                rel = rel[2:]
            rel = rel.lstrip("/")
            if not _is_action_yaml(rel):
                continue
            path = repo / rel
            if path.is_file():
                found[rel] = path
        return [(k, found[k]) for k in sorted(found)]
    found = {}
    workflows = repo / ".github" / "workflows"
    if workflows.is_dir():
        for path in sorted(workflows.glob("*.yml")) + sorted(workflows.glob("*.yaml")):
            if path.is_file():
                found[path.relative_to(repo).as_posix()] = path
    for filename in ("action.yml", "action.yaml"):
        path = repo / filename
        if path.is_file():
            found[path.relative_to(repo).as_posix()] = path
    if repo.is_dir():
        for child in sorted(repo.iterdir()):
            if not child.is_dir() or child.name.startswith("."):
                continue
            for filename in ("action.yml", "action.yaml"):
                path = child / filename
                if path.is_file():
                    found[path.relative_to(repo).as_posix()] = path
    return [(k, found[k]) for k in sorted(found)]


def _strip_uses_value(raw: str) -> str:
    value = raw.strip()
    if value.startswith(("'", '"')):
        quote = value[0]
        end = value.find(quote, 1)
        if end != -1:
            return value[1:end].strip()
        return value.strip(quote)
    if "#" in value:
        value = value.split("#", 1)[0]
    return value.strip()


def check_github_actions_pins(
    repo: Path, rel_paths: Sequence[str] | None = None
) -> list[str]:
    out: list[str] = []
    for rel, path in _collect_action_files(repo, rel_paths):
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            match = _USES_RE.match(line)
            if not match:
                continue
            ref = _strip_uses_value(match.group(1))
            if not ref or ref.startswith("./") or "${{" in ref:
                continue
            if ref.startswith("docker://"):
                ok = bool(_DOCKER_PIN_RE.match(ref))
            else:
                ok = bool(_ACTION_PIN_RE.match(ref))
            if not ok:
                out.append(
                    f"{rel}:{lineno}: unpinned GitHub Action `{ref}` — "
                    f"pin to a full commit SHA or sha256 digest"
                )
    return out


def check_dockerignore_tracked(repo: Path) -> list[str]:
    dockerignore = repo / ".dockerignore"
    if not dockerignore.is_file():
        return []
    try:
        text = dockerignore.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return []
    rooted: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        if not line.startswith("/"):
            continue
        pattern = line.strip("/")
        if pattern:
            rooted.append(pattern)
    if not rooted:
        return []
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), "ls-files", "--", *rooted],
            capture_output=True,
            text=True,
        )
    except OSError:
        return []
    if proc.returncode != 0 or not proc.stdout.strip():
        return []
    return [f".dockerignore: excludes tracked file `{p}`" for p in proc.stdout.split()[:10]]


def _iter_workflow_files(repo: Path) -> list[Path]:
    workflows = repo / ".github" / "workflows"
    if not workflows.is_dir():
        return []
    files = list(workflows.glob("*.yml")) + list(workflows.glob("*.yaml"))
    return sorted(files)


def _pytest_invocations_from_line(line: str) -> list[list[str]]:
    invocations: list[list[str]] = []
    for fragment in re.split(r"&&|\|\||[;|]", line):
        fragment = fragment.strip()
        if not fragment:
            continue
        try:
            tokens = shlex.split(fragment)
        except ValueError:
            continue
        if not tokens:
            continue
        while tokens and _ENV_ASSIGN_RE.match(tokens[0]):
            tokens = tokens[1:]
        if len(tokens) >= 2 and tokens[0] in ("uv", "poetry") and tokens[1] == "run":
            tokens = tokens[2:]
            while tokens and _ENV_ASSIGN_RE.match(tokens[0]):
                tokens = tokens[1:]
        if not tokens:
            continue
        first = tokens[0]
        base = PurePosixPath(first.replace("\\", "/")).name
        if base in ("pytest", "py.test"):
            invocations.append(tokens[1:])
        elif base in ("python", "python3") and len(tokens) >= 3 and tokens[1] == "-m" and tokens[2] == "pytest":
            invocations.append(tokens[3:])
    return invocations


def _normalize_target(target: str) -> str:
    value = target.replace("\\", "/")
    value = value.split("::", 1)[0]
    while value.startswith("./"):
        value = value[2:]
    value = _VAR_PREFIX_RE.sub("", value)
    value = value.strip()
    if value != "":
        value = value.rstrip("/")
    return value


def _parse_pytest_args(args: list[str]) -> tuple[list[str], list[str], list[str]]:
    ignores: list[str] = []
    ignore_globs: list[str] = []
    targets: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in ("--ignore", "--ignore-glob"):
            if i + 1 < len(args):
                if tok == "--ignore":
                    ignores.append(_normalize_target(args[i + 1]))
                else:
                    ignore_globs.append(args[i + 1])
            i += 2
            continue
        if tok.startswith("--ignore="):
            ignores.append(_normalize_target(tok.split("=", 1)[1]))
            i += 1
            continue
        if tok.startswith("--ignore-glob="):
            ignore_globs.append(tok.split("=", 1)[1])
            i += 1
            continue
        if tok in _VALUE_FLAGS:
            i += 2
            continue
        if any(tok.startswith(flag + "=") for flag in _VALUE_FLAGS):
            i += 1
            continue
        if tok.startswith("-"):
            i += 1
            continue
        target = _normalize_target(tok)
        if target:
            targets.append(target)
        i += 1
    return ignores, ignore_globs, targets


def _load_testpaths(repo: Path) -> list[str]:
    pyproject = repo / "pyproject.toml"
    if not pyproject.is_file():
        return [""]
    try:
        data = load_toml_data(pyproject.read_text(encoding="utf-8"))
    except Exception:
        return [""]
    if not isinstance(data, dict):
        return [""]
    tool = data.get("tool")
    if not isinstance(tool, dict):
        return [""]
    pytest_cfg = tool.get("pytest")
    if not isinstance(pytest_cfg, dict):
        return [""]
    ini = pytest_cfg.get("ini_options")
    if not isinstance(ini, dict):
        return [""]
    testpaths = ini.get("testpaths")
    if isinstance(testpaths, str):
        return [_normalize_target(testpaths)]
    if isinstance(testpaths, (list, tuple)) and testpaths:
        out = [_normalize_target(str(p)) for p in testpaths]
        return [p for p in out if p != ""] or [""]
    return [""]


def _is_test_filename(name: str) -> bool:
    if name in ("conftest.py", "__init__.py"):
        return False
    if not name.endswith(".py"):
        return False
    return name.startswith("test_") or name.endswith("_test.py")


def _discover_tests(repo: Path) -> list[str]:
    out: list[str] = []
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        rel_dir = Path(dirpath).relative_to(repo)
        parts = rel_dir.parts
        in_test_scope = bool(parts) and (parts[0] == "tests" or parts[0] == "test" or parts[0].startswith("test"))
        if not in_test_scope:
            continue
        for filename in sorted(filenames):
            if _is_test_filename(filename):
                rel = (rel_dir / filename).as_posix()
                out.append(rel)
    return sorted(out)


def _covered(rel: str, target: str) -> bool:
    if target == "":
        return True
    if "*" in target or "?" in target:
        return fnmatch.fnmatch(rel, target)
    return rel == target or rel.startswith(target + "/")


def _excluded(rel: str, ignores: Sequence[str], ignore_globs: Sequence[str]) -> bool:
    for ign in ignores:
        if not ign:
            continue
        if rel == ign or rel.startswith(ign + "/"):
            return True
    for pat in ignore_globs:
        if fnmatch.fnmatch(rel, pat):
            return True
    return False


def check_test_tethering(
    repo: Path, candidate_tests: Sequence[str] | None = None
) -> list[str]:
    workflows = _iter_workflow_files(repo)
    if not workflows:
        return []
    raw_invocations: list[list[str]] = []
    for wf in workflows:
        try:
            text = wf.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            continue
        for line in text.splitlines():
            raw_invocations.extend(_pytest_invocations_from_line(line))
    if not raw_invocations:
        return []
    default_targets = _load_testpaths(repo)
    parsed: list[tuple[list[str], list[str], list[str]]] = []
    for args in raw_invocations:
        ignores, ignore_globs, targets = _parse_pytest_args(args)
        if not targets:
            targets = list(default_targets)
        parsed.append((ignores, ignore_globs, targets))

    if candidate_tests is not None:
        tests: list[str] = []
        for raw in candidate_tests:
            rel = raw.replace("\\", "/")
            while rel.startswith("./"):
                rel = rel[2:]
            rel = rel.lstrip("/")
            if not rel.endswith(".py"):
                continue
            if not _is_test_filename(PurePosixPath(rel).name):
                continue
            if (repo / rel).is_file():
                tests.append(rel)
        tests = sorted(set(tests))
    else:
        tests = _discover_tests(repo)

    untethered: list[str] = []
    for rel in tests:
        tethered = False
        for ignores, ignore_globs, targets in parsed:
            if any(_covered(rel, t) for t in targets) and not _excluded(rel, ignores, ignore_globs):
                tethered = True
                break
        if not tethered:
            untethered.append(rel)
    return [
        f"{rel}: test file is not collected by any pytest command in .github/workflows/"
        for rel in untethered
    ]
