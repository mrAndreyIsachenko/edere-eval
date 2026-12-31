"""Static cross-source drift guard for agent guidance documents."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from urllib.parse import unquote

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


_SKILL_DIRS = (".claude/skills", ".agents/skills", "skills")
_ATX_HEADING_RE = re.compile(r"^#{1,6}\s+(.*)$")
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_HTML_ANCHOR_RE = re.compile(
    r"""(?<![\w-])(?:id|name)\s*=\s*(?:"([^"]*)"|'([^']*)')""",
    re.IGNORECASE,
)
_MD_LINK_INLINE_RE = re.compile(r"\[([^\]]*)\]\([^)]*\)")
_LINE_ANCHOR_RE = re.compile(r"^L\d+(?:-L?\d+)?$")
_CLAUDE_IMPORT_RE = re.compile(
    r"^@([A-Za-z0-9_./-]+\.(?:md|mdc))\s*$"
)
_SKILL_NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?\d*$")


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


def _strip_inline_markdown(text: str) -> str:
    text = _MD_LINK_INLINE_RE.sub(r"\1", text)
    return re.sub(r"[`*_~]", "", text)


def _github_slug(text: str) -> str:
    cleaned = _strip_inline_markdown(text).lower()
    cleaned = re.sub(r"[^a-z0-9\s_-]", "", cleaned)
    return re.sub(r"\s+", "-", cleaned)


def _alnum_slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", _strip_inline_markdown(text).lower())


def _collect_file_anchors(path: Path) -> tuple[set[str], set[str]]:
    heading_anchors: set[str] = set()
    html_anchors: set[str] = set()
    try:
        lines = path.read_text(
            encoding="utf-8", errors="replace"
        ).splitlines()
    except OSError:
        return heading_anchors, html_anchors
    slug_counts: dict[str, int] = {}
    for _lineno, line in _iter_unfenced_lines(lines):
        match = _ATX_HEADING_RE.match(line)
        if match:
            heading = re.sub(r"\s+#+\s*$", "", match.group(1)).strip()
            base = _github_slug(heading)
            if base:
                count = slug_counts.get(base, 0)
                slug_counts[base] = count + 1
                suffix = "" if count == 0 else f"-{count}"
                slug = f"{base}{suffix}"
                heading_anchors.add(slug)
                alnum = _alnum_slug(slug)
                if alnum:
                    heading_anchors.add(alnum)
        for tag in _HTML_TAG_RE.findall(line):
            for attr in _HTML_ANCHOR_RE.finditer(tag):
                value = (
                    attr.group(1)
                    if attr.group(1) is not None
                    else attr.group(2)
                )
                if value:
                    html_anchors.add(value)
                    html_anchors.add(value.lower())
    return heading_anchors, html_anchors


def _anchor_is_valid(
    anchor: str,
    heading_anchors: set[str],
    html_anchors: set[str],
) -> bool:
    candidate = unquote(anchor)
    if candidate in html_anchors or candidate.lower() in html_anchors:
        return True
    lower = candidate.lower()
    return (
        lower in heading_anchors
        or _github_slug(candidate) in heading_anchors
        or _alnum_slug(candidate) in heading_anchors
    )


def _lexical_rel_posix(repo: Path, path: Path) -> str:
    try:
        rel = os.path.relpath(path, repo)
    except ValueError:
        return path.as_posix()
    return Path(rel).as_posix()


def _strip_yaml_comment(value: str) -> str:
    quote: str | None = None
    i = 0
    while i < len(value):
        ch = value[i]
        if quote == '"':
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                quote = None
        elif quote == "'":
            if ch == "'":
                if i + 1 < len(value) and value[i + 1] == "'":
                    i += 2
                    continue
                quote = None
        elif ch in ("'", '"'):
            quote = ch
        elif ch == "#" and (i == 0 or value[i - 1].isspace()):
            return value[:i].rstrip()
        i += 1
    return value


def _parse_yaml_scalar(raw: str) -> str:
    value = _strip_yaml_comment(raw.strip()).strip()
    if not value:
        return ""
    if len(value) >= 2 and value.startswith("'") and value.endswith("'"):
        return value[1:-1].replace("''", "'")
    if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
        try:
            parsed = json.loads(value)
        except ValueError:
            return value[1:-1]
        return parsed if isinstance(parsed, str) else value[1:-1]
    return value


def _parse_skill_frontmatter(
    frontmatter: list[str],
) -> tuple[dict[str, str], list[int]]:
    data: dict[str, str] = {}
    invalid_lines: list[int] = []
    i = 0
    while i < len(frontmatter):
        line = frontmatter[i]
        lineno = i + 2
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        if line[:1].isspace():
            i += 1
            continue
        if ":" not in line:
            invalid_lines.append(lineno)
            i += 1
            continue
        key, raw_value = line.split(":", 1)
        key = key.strip()
        raw_value = raw_value.strip()
        style_value = _strip_yaml_comment(raw_value).strip()
        if _BLOCK_SCALAR_RE.match(style_value):
            style = style_value[0]
            i += 1
            block: list[str] = []
            while i < len(frontmatter):
                nxt = frontmatter[i]
                if not nxt.strip():
                    block.append("")
                    i += 1
                    continue
                if nxt[:1].isspace():
                    block.append(nxt)
                    i += 1
                    continue
                break
            nonblank = [item for item in block if item.strip()]
            if nonblank:
                min_indent = min(
                    len(item) - len(item.lstrip()) for item in nonblank
                )
                dedented = [
                    item[min_indent:] if item.strip() else ""
                    for item in block
                ]
            else:
                dedented = ["" for _ in block]
            while dedented and dedented[-1] == "":
                dedented.pop()
            if style == "|":
                value = "\n".join(dedented)
            else:
                value = " ".join(item for item in dedented if item)
            if key:
                data[key] = value
            continue
        if key:
            data[key] = _parse_yaml_scalar(raw_value)
        i += 1
    return data, invalid_lines


def _ignore_walk_error(_error: OSError) -> None:
    return None


def _check_skill_frontmatter(
    doc: Path,
    rel_doc: str,
    skill_name: str,
    add: Callable[[str, str], None],
) -> None:
    try:
        lines = doc.read_text(
            encoding="utf-8", errors="replace"
        ).splitlines()
    except OSError:
        return
    if not lines or lines[0].strip() != "---":
        return
    closing: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            closing = idx
            break
    if closing is None:
        add(rel_doc, f"{rel_doc}:1: unclosed YAML frontmatter in SKILL.md")
        return
    data, invalid_lines = _parse_skill_frontmatter(lines[1:closing])
    for lineno in invalid_lines:
        add(rel_doc, f"{rel_doc}:{lineno}: invalid YAML frontmatter")
    name = data.get("name", "")
    if (
        not name
        or len(name) > 64
        or _SKILL_NAME_RE.fullmatch(name) is None
        or name != skill_name
    ):
        add(
            rel_doc,
            f"{rel_doc}:1: skill frontmatter name {name!r} must match "
            f"directory {skill_name!r} (lowercase-hyphenated, <=64 chars)",
        )
    description = data.get("description", "")
    if not description.strip() or len(description) > 1024:
        add(
            rel_doc,
            f"{rel_doc}:1: skill frontmatter missing or oversized description",
        )


def _check_skill_docs(
    repo: Path,
    add: Callable[[str, str], None],
) -> None:
    for rel_dir in _SKILL_DIRS:
        base = repo / rel_dir
        if base.is_symlink() and not base.exists():
            rel_link = _lexical_rel_posix(repo, base)
            add(rel_link, f"{rel_link}: broken skill symlink target")
            continue
        if not base.is_dir():
            continue
        for root, dirnames, filenames in os.walk(
            base,
            topdown=True,
            followlinks=False,
            onerror=_ignore_walk_error,
        ):
            dirnames.sort()
            for name in [*dirnames, *sorted(filenames)]:
                entry = Path(root) / name
                if entry.is_symlink() and not entry.exists():
                    rel_link = _lexical_rel_posix(repo, entry)
                    add(rel_link, f"{rel_link}: broken skill symlink target")
        try:
            children = sorted(base.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for skill_dir in children:
            if not skill_dir.is_dir():
                continue
            skill_doc = skill_dir / "SKILL.md"
            if not skill_doc.is_file():
                continue
            rel_doc = _lexical_rel_posix(repo, skill_doc)
            _check_skill_frontmatter(
                skill_doc, rel_doc, skill_dir.name, add
            )


def check_repo_agent_docs(repo: Path) -> list[str]:
    """Check agent guidance links, repo paths, and env vars against codebase."""
    findings: list[str] = []
    seen: set[tuple[str, str]] = set()

    def add(rel_doc: str, item: str) -> None:
        key = (rel_doc, item)
        if key in seen:
            return
        seen.add(key)
        findings.append(item)

    docs = iter_agent_doc_files(repo)
    if not docs:
        _check_skill_docs(repo, add)
        return findings

    top_dirs = {
        p.name
        for p in repo.iterdir()
        if p.is_dir() and p.name not in EPHEMERAL_DIRS
    }
    candidate_prefixes = _package_prefixes(repo)
    active_prefixes, code_env_vars = _scan_code_env_vars(
        repo, candidate_prefixes
    )
    anchor_cache: dict[Path, tuple[set[str], set[str]]] = {}

    for doc in docs:
        rel_doc = _rel_posix(repo, doc)
        try:
            raw_lines = doc.read_text(
                encoding="utf-8", errors="replace"
            ).splitlines()
        except OSError:
            continue
        for lineno, line in _iter_unfenced_lines(raw_lines):
            if doc.name == "CLAUDE.md":
                import_match = _CLAUDE_IMPORT_RE.match(line)
                if import_match:
                    imp = import_match.group(1)
                    if not (
                        (doc.parent / imp).is_file()
                        or (repo / imp.lstrip("./")).is_file()
                    ):
                        add(
                            rel_doc,
                            f"{rel_doc}:{lineno}: broken CLAUDE.md @import "
                            f"`{imp}`",
                        )

            if (
                _EXTERNAL_RE.search(line)
                or _NEGATION_RE.search(line)
                or _TUTORIAL_RE.search(line)
            ):
                continue

            # (a) Relative Markdown links.
            for m in _LINK_RE.finditer(line):
                raw_target = m.group(1).strip()
                target_text = raw_target
                if target_text.startswith("<") and target_text.endswith(">"):
                    target_text = target_text[1:-1].strip()
                if "#" in target_text:
                    target_path, anchor = target_text.split("#", 1)
                else:
                    target_path, anchor = target_text, ""
                target_path = target_path.split("?", 1)[0]
                anchor = anchor.split("?", 1)[0]
                if not target_path and not anchor:
                    continue
                low = target_path.lower()
                if low.startswith(
                    ("http://", "https://", "mailto:", "file://")
                ):
                    continue
                if any(ch in target_path for ch in "*?<>[]{}$"):
                    continue

                resolved_target: Path | None = None
                if target_path:
                    local_target = doc.parent / target_path
                    repo_target = repo / target_path.lstrip("./")
                    if local_target.exists():
                        resolved_target = local_target
                    elif repo_target.exists():
                        resolved_target = repo_target
                    if resolved_target is None:
                        add(
                            rel_doc,
                            f"{rel_doc}:{lineno}: broken relative link "
                            f"target `{target_path}`",
                        )
                        continue
                elif anchor:
                    resolved_target = doc

                if (
                    anchor
                    and not _LINE_ANCHOR_RE.match(anchor)
                    and not any(ch in anchor for ch in "*?<>[]{}$")
                    and resolved_target is not None
                    and resolved_target.is_file()
                    and resolved_target.suffix.lower() in {".md", ".mdc"}
                ):
                    cache_key = resolved_target.resolve()
                    if cache_key not in anchor_cache:
                        anchor_cache[cache_key] = _collect_file_anchors(
                            resolved_target
                        )
                    heading_anchors, html_anchors = anchor_cache[cache_key]
                    if not _anchor_is_valid(
                        anchor, heading_anchors, html_anchors
                    ):
                        add(
                            rel_doc,
                            f"{rel_doc}:{lineno}: broken heading anchor "
                            f"`#{anchor}` in link `{raw_target}`",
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

    _check_skill_docs(repo, add)
    return findings
