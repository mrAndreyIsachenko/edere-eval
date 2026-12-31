"""Static cross-source drift guard for agent guidance documents."""

from __future__ import annotations

import os
import re
from pathlib import Path, PurePosixPath

EPHEMERAL_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    "build",
    "dist",
    "out",
    "target",
    "results",
    "artifacts",
    "tmp",
    "temp",
    "logs",
    "raw",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
}

KNOWN_SOURCE_EXTS = {
    ".py",
    ".pyi",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".go",
    ".rs",
    ".c",
    ".cc",
    ".cpp",
    ".cu",
    ".cuh",
    ".h",
    ".hpp",
    ".toml",
    ".yaml",
    ".yml",
    ".json",
    ".md",
    ".rst",
    ".sh",
    ".sql",
    ".mdc",
}

_ROOT_DOCS = (
    "AGENTS.md",
    "CLAUDE.md",
    ".claude/CLAUDE.md",
    ".github/copilot-instructions.md",
    ".cursorrules",
    ".windsurfrules",
)

_DOC_DIRS = (
    ".claude/skills",
    ".agents/skills",
    "skills",
    ".cursor/rules",
    ".claude/commands",
)

_NEGATION_RE = re.compile(
    r"\b(?:never|legacy|removed|deprecated|old|obsolete|do\s+not|don't)\b",
    re.IGNORECASE,
)
_EXTERNAL_RE = re.compile(
    r"`/(?:Users|home|opt|var|srv|workspace)/[^`\n]+`"
)
_TUTORIAL_RE = re.compile(
    r"\b(?:create|creating|suppose|hypothetical|template)\b", re.IGNORECASE
)
_PLACEHOLDER_RE = re.compile(
    r"(?:^|/)(?:path/to|foo|bar|baz|example|sample|dummy|placeholder|your[_-]|my[_-]|new[_-])",
    re.IGNORECASE,
)
_ENV_TOKEN_RE = re.compile(r"^([A-Z][A-Z0-9_]+)$")
_CODE_ENV_RE = re.compile(r"[A-Z][A-Z0-9_]{3,}")
_BACKTICK_RE = re.compile(r"`([^`\n]+)`")
_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)(?:\s+[^)]*)?\)")
_PRECEDING_FLAGS = {"-o", "--output", "--sarif-out", ">", ">>"}
_BAD_PATH_CHARS = set("*?<>[]{}=:$@")
_TRAILING_PUNCT = ".,;:)]}\"'"


def _is_agent_doc_path(rel: str) -> bool:
    norm = rel.replace("\\", "/").lstrip("./")
    if norm in _ROOT_DOCS:
        return True
    for d in _DOC_DIRS:
        if norm == d or norm.startswith(d + "/"):
            return norm.lower().endswith((".md", ".mdc"))
    return False


def iter_agent_doc_files(repo: Path) -> list[Path]:
    """Return existing agent guidance files under repo in deterministic order."""
    found: list[Path] = []
    seen: set[Path] = set()
    for rel in _ROOT_DOCS:
        p = repo / rel
        if p.is_file():
            rp = p.resolve()
            if rp not in seen:
                seen.add(rp)
                found.append(p)
    for d in _DOC_DIRS:
        base = repo / d
        if not base.is_dir():
            continue
        try:
            candidates = sorted(
                p
                for p in base.rglob("*")
                if p.is_file() and p.suffix.lower() in {".md", ".mdc"}
            )
        except OSError:
            continue
        for p in candidates:
            rp = p.resolve()
            if rp not in seen:
                seen.add(rp)
                found.append(p)
    return found


def _rel_posix(repo: Path, path: Path) -> str:
    try:
        return path.resolve().relative_to(repo.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _iter_backtick_tokens(span: str) -> list[str]:
    tokens = span.split()
    result: list[str] = []
    prev = ""
    for raw in tokens:
        if prev in _PRECEDING_FLAGS:
            prev = raw
            continue
        prev = raw
        tok = raw.strip("\"'()[]{}")
        tok = tok.rstrip(_TRAILING_PUNCT)
        if "#" in tok:
            tok = tok.split("#", 1)[0]
        if not tok:
            continue
        result.append(tok)
    return result


def _span_is_skippable(span: str) -> bool:
    stripped = span.strip()
    return stripped.startswith(
        ("http://", "https://", "/", "~", "$", "<", "-")
    )


def check_diff_agent_doc_drift(repo: Path, removed_paths: list[str]) -> list[str]:
    """Flag agent docs that still reference paths deleted/moved in this diff."""
    removed = {
        str(p).replace("\\", "/").strip().lstrip("./").rstrip("/")
        for p in removed_paths
        if str(p).strip() and not _is_agent_doc_path(str(p))
    }
    removed.discard("")
    if not removed:
        return []

    findings: list[str] = []
    for doc in iter_agent_doc_files(repo):
        rel_doc = _rel_posix(repo, doc)
        try:
            lines = doc.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for lineno, line in enumerate(lines, 1):
            if _NEGATION_RE.search(line) or _EXTERNAL_RE.search(line):
                continue
            candidates: list[str] = []
            for m in _LINK_RE.finditer(line):
                candidates.append(m.group(1))
            for m in _BACKTICK_RE.finditer(line):
                span = m.group(1)
                if _span_is_skippable(span):
                    continue
                candidates.extend(_iter_backtick_tokens(span))
            for cand in candidates:
                norm = cand.strip().strip("\"'()[]{}").rstrip(_TRAILING_PUNCT)
                norm = norm.split("#", 1)[0].lstrip("./").rstrip("/")
                if norm and norm in removed:
                    findings.append(
                        f"{rel_doc}:{lineno}: deleted/moved path `{norm}` "
                        "is still referenced in agent guidance"
                    )
                    break
    return findings


def _package_prefixes(repo: Path) -> set[str]:
    pkgs: set[str] = set()
    try:
        entries = list(repo.iterdir())
    except OSError:
        return set()
    for entry in entries:
        if not entry.is_dir() or entry.name in EPHEMERAL_DIRS:
            continue
        if (entry / "__init__.py").is_file():
            pkgs.add(entry.name)
    src = repo / "src"
    if src.is_dir():
        try:
            for entry in src.iterdir():
                if (
                    entry.is_dir()
                    and entry.name not in EPHEMERAL_DIRS
                    and (entry / "__init__.py").is_file()
                ):
                    pkgs.add(entry.name)
        except OSError:
            pass
    prefixes: set[str] = set()
    for pkg in pkgs:
        prefixes.add(pkg.upper() + "_")
        head = pkg.split("_")[0]
        if len(pkg) >= 4 and len(head) >= 4:
            prefixes.add(head.upper() + "_")
    return prefixes


def _scan_code_env_vars(
    repo: Path, candidate_prefixes: set[str]
) -> tuple[set[str], set[str]]:
    code_vars: set[str] = set()
    if not candidate_prefixes:
        return set(), set()
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [
            d
            for d in dirnames
            if d not in EPHEMERAL_DIRS
            and not (Path(dirpath) / d).is_symlink()
        ]
        for fname in filenames:
            low = fname.lower()
            if low.endswith((".md", ".mdc", ".rst")):
                continue
            fpath = Path(dirpath) / fname
            try:
                if fpath.stat().st_size > 2_000_000:
                    continue
                data = fpath.read_bytes()
            except OSError:
                continue
            if b"\x00" in data[:8192]:
                continue
            text = data.decode("utf-8", errors="replace")
            for tok in _CODE_ENV_RE.findall(text):
                for pref in candidate_prefixes:
                    if tok.startswith(pref) and len(tok) > len(pref):
                        code_vars.add(tok)
                        break
    active = {
        pref
        for pref in candidate_prefixes
        if any(tok.startswith(pref) for tok in code_vars)
    }
    return active, code_vars


def _iter_unfenced_lines(lines: list[str]):
    fence_char: str | None = None
    fence_len = 0
    for lineno, line in enumerate(lines, 1):
        stripped = line.lstrip()
        marker = stripped[:1]
        if marker in ("`", "~"):
            run = len(stripped) - len(stripped.lstrip(marker))
            if fence_char is None:
                if run >= 3:
                    fence_char = marker
                    fence_len = run
                    continue
            else:
                if marker == fence_char and run >= fence_len:
                    fence_char = None
                    fence_len = 0
                    continue
        if fence_char is not None:
            continue
        yield lineno, line


def check_repo_agent_docs(repo: Path) -> list[str]:
    """Check agent guidance links, repo paths, and env vars against codebase."""
    docs = iter_agent_doc_files(repo)
    if not docs:
        return []

    top_dirs = {
        p.name
        for p in repo.iterdir()
        if p.is_dir() and p.name not in EPHEMERAL_DIRS
    }
    candidate_prefixes = _package_prefixes(repo)
    active_prefixes, code_env_vars = _scan_code_env_vars(
        repo, candidate_prefixes
    )

    findings: list[str] = []
    seen: set[tuple[str, str]] = set()

    def add(rel_doc: str, item: str) -> None:
        key = (rel_doc, item)
        if key in seen:
            return
        seen.add(key)
        findings.append(item)

    for doc in docs:
        rel_doc = _rel_posix(repo, doc)
        try:
            raw_lines = doc.read_text(
                encoding="utf-8", errors="replace"
            ).splitlines()
        except OSError:
            continue
        for lineno, line in _iter_unfenced_lines(raw_lines):
            if (
                _EXTERNAL_RE.search(line)
                or _NEGATION_RE.search(line)
                or _TUTORIAL_RE.search(line)
            ):
                continue

            # (a) Relative Markdown links.
            for m in _LINK_RE.finditer(line):
                target = m.group(1).strip()
                if target.startswith("<") and target.endswith(">"):
                    target = target[1:-1].strip()
                if "#" in target:
                    target = target.split("#", 1)[0]
                if "?" in target:
                    target = target.split("?", 1)[0]
                if not target or target == "#":
                    continue
                low = target.lower()
                if low.startswith(
                    ("http://", "https://", "mailto:", "file://")
                ):
                    continue
                if any(ch in target for ch in "*?<>[]{}$"):
                    continue
                if not (
                    (doc.parent / target).exists()
                    or (repo / target.lstrip("./")).exists()
                ):
                    add(
                        rel_doc,
                        f"{rel_doc}:{lineno}: broken relative link target `{target}`",
                    )

            # (b) Backtick spans: path and env-var references.
            for m in _BACKTICK_RE.finditer(line):
                span = m.group(1)
                if _span_is_skippable(span):
                    continue
                multi = len(span.split()) > 1
                for tok in _iter_backtick_tokens(span):
                    # Env vars.
                    env_match = _ENV_TOKEN_RE.match(tok)
                    if env_match:
                        env_tok = env_match.group(1)
                        excluded = env_tok.endswith(
                            ("_EXAMPLE", "_FOO", "_BAR", "_TEST")
                        )
                        if (
                            not excluded
                            and active_prefixes
                            and any(
                                env_tok.startswith(p)
                                for p in active_prefixes
                            )
                            and env_tok not in code_env_vars
                        ):
                            add(
                                rel_doc,
                                f"{rel_doc}:{lineno}: documented env var "
                                f"`{env_tok}` is not referenced in codebase",
                            )

                    cand = tok.lstrip("./")
                    if "/" not in cand:
                        continue
                    if any(ch in cand for ch in _BAD_PATH_CHARS):
                        continue
                    if _PLACEHOLDER_RE.search(cand):
                        continue
                    if cand.split("/", 1)[0] not in top_dirs:
                        continue
                    suffix = PurePosixPath(cand.rstrip("/")).suffix
                    if multi or suffix:
                        if suffix.lower() not in KNOWN_SOURCE_EXTS:
                            continue
                    clean = cand.rstrip("/")
                    if not (
                        (repo / clean).exists()
                        or (doc.parent / clean).exists()
                    ):
                        add(
                            rel_doc,
                            f"{rel_doc}:{lineno}: referenced path does not "
                            f"exist: `{cand}`",
                        )

    return findings
