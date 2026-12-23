"""Polyglot (JS/TS, Go, Rust) test-tampering lexer and guards."""

from __future__ import annotations

import re
from pathlib import Path

_JS_EXTS = (".ts", ".tsx", ".js", ".jsx")
_IDENT_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$")

_JS_SKIP_RE = re.compile(
    r"\b(?:it|test|describe)\s*\.\s*(?:skip|only)\b|\bx(?:it|test|describe)\s*\("
)
_JS_TEST_RE = re.compile(r"\b(?:it|test)\s*\(")
_JS_ASSERT_RE = re.compile(r"\b(?:expect|assert)\s*(?:\(|\.)")

_GO_SKIP_RE = re.compile(
    r"\b[A-Za-z_][A-Za-z0-9_]*\s*\.\s*Skip(?:Now|f)?\s*\("
)
_GO_TEST_RE = re.compile(r"\bfunc\s+Test[A-Z0-9_]")
_GO_ASSERT_RE = re.compile(
    r"\b[A-Za-z_][A-Za-z0-9_]*\s*\.\s*"
    r"(?:Error|Errorf|Fatal|Fatalf|Fail|FailNow)\b"
    r"|\b(?:assert|require)\s*\.\s*[A-Z][A-Za-z0-9_]*\s*\("
)

_RUST_SKIP_RE = re.compile(r"#\s*\[\s*ignore\b")
_RUST_TEST_RE = re.compile(r"#\s*\[\s*(?:[A-Za-z0-9_]+::)?test\b")
_RUST_ASSERT_RE = re.compile(r"\bassert(?:_eq|_ne|_matches)?!\s*\(")
_RUST_TEST_ATTR_RE = re.compile(r"#\s*\[\s*(?:[A-Za-z0-9_]+::)?test\b")


def polyglot_lang(rel: str) -> str | None:
    """Map a repository-relative path to a polyglot lexer language."""
    suffix = Path(rel).suffix.lower()
    if suffix in _JS_EXTS:
        return "js"
    if suffix == ".go":
        return "go"
    if suffix == ".rs":
        return "rust"
    return None


def _blank(chars: list[str], start: int, end: int) -> None:
    for idx in range(start, min(end, len(chars))):
        if chars[idx] != "\n":
            chars[idx] = " "


def _rust_char_literal_end(src: str, i: int) -> int | None:
    """Return end index (exclusive) if src[i] starts a Rust char literal."""
    n = len(src)
    if i + 2 < n and src[i + 1] != "\\" and src[i + 2] == "'":
        if src[i + 1] != "\n":
            return i + 3
    if i + 1 < n and src[i + 1] == "\\":
        # Escaped char literal: '\\n', '\\x41', '\\u{1F600}', etc.
        j = i + 2
        limit = min(n, i + 12)
        while j < limit:
            if src[j] == "\n":
                return None
            if src[j] == "'":
                return j + 1
            j += 1
    return None


def strip_comments_and_strings(src: str, lang: str) -> str:
    """Strip comments/string contents while preserving line breaks."""
    if lang not in ("js", "go", "rust"):
        raise ValueError(f"unsupported polyglot lang: {lang!r}")
    chars = list(src)
    n = len(src)
    i = 0
    tpl_brace_stack: list[int] = []
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""

        if lang == "js" and tpl_brace_stack:
            if ch == "{":
                tpl_brace_stack[-1] += 1
                i += 1
                continue
            if ch == "}":
                tpl_brace_stack[-1] -= 1
                if tpl_brace_stack[-1] == 0:
                    tpl_brace_stack.pop()
                    chars[i] = " "
                    j = i + 1
                    while j < n:
                        if src[j] == "\\":
                            j += 2
                            continue
                        if src[j] == "$" and j + 1 < n and src[j + 1] == "{":
                            _blank(chars, i + 1, j + 2)
                            tpl_brace_stack.append(1)
                            j += 2
                            break
                        if src[j] == "`":
                            j += 1
                            _blank(chars, i + 1, j)
                            break
                        j += 1
                    else:
                        _blank(chars, i + 1, j)
                    i = j
                    continue
                i += 1
                continue

        if ch == "/" and nxt == "/":
            j = i + 2
            while j < n and src[j] != "\n":
                j += 1
            _blank(chars, i, j)
            i = j
            continue

        if ch == "/" and nxt == "*":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if lang == "rust" and src[j : j + 2] == "/*":
                    depth += 1
                    j += 2
                elif src[j : j + 2] == "*/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            _blank(chars, i, j)
            i = j
            continue

        # Rust raw strings: r"..." / r#"..."# / br#"..."#
        if lang == "rust" and (ch == "r" or (ch == "b" and nxt == "r")):
            raw_start = i
            k = i + 1 if ch == "r" else i + 2
            prev = src[i - 1] if i > 0 else ""
            if prev not in _IDENT_CHARS:
                hashes = 0
                while k < n and src[k] == "#":
                    hashes += 1
                    k += 1
                if k < n and src[k] == '"':
                    close = '"' + "#" * hashes
                    end = src.find(close, k + 1)
                    j = n if end < 0 else end + len(close)
                    _blank(chars, raw_start, j)
                    i = j
                    continue

        # Rust char literal vs lifetime.
        if ch == "'" and lang == "rust":
            end = _rust_char_literal_end(src, i)
            if end is not None:
                _blank(chars, i, end)
                i = end
                continue
            i += 1
            continue

        if ch == "`":
            # JS template strings (with ${...} interpolation & escapes) / Go raw strings.
            j = i + 1
            entered_interp = False
            while j < n:
                if lang == "js" and src[j] == "\\":
                    j += 2
                    continue
                if lang == "js" and src[j] == "$" and j + 1 < n and src[j + 1] == "{":
                    _blank(chars, i, j + 2)
                    tpl_brace_stack.append(1)
                    j += 2
                    entered_interp = True
                    break
                if src[j] == "`":
                    j += 1
                    break
                j += 1
            if not entered_interp:
                _blank(chars, i, j)
            i = j
            continue

        if ch in ("'", '"'):
            j = i + 1
            while j < n:
                if src[j] == "\\":
                    j += 2
                    continue
                if src[j] == ch:
                    j += 1
                    break
                if src[j] == "\n":
                    # Unterminated single-line string.
                    break
                j += 1
            _blank(chars, i, j)
            i = j
            continue

        i += 1

    return "".join(chars)


def is_polyglot_test_file(
    rel: str, baseline_src: str = "", current_src: str = ""
) -> bool:
    """Return True if rel (or its contents) denotes a polyglot test file."""
    lang = polyglot_lang(rel)
    if lang is None:
        return False
    path = Path(rel)
    name = path.name.lower()
    parts = [p.lower() for p in path.parts]
    if lang == "js":
        stripped_name = name
        for ext in _JS_EXTS:
            if name.endswith(ext):
                stripped_name = name[: -len(ext)]
                break
        if stripped_name.endswith(".test") or stripped_name.endswith(".spec"):
            return True
        return "tests" in parts or "__tests__" in parts
    if lang == "go":
        return name.endswith("_test.go")
    if lang == "rust":
        if "tests" in parts:
            return True
        for src in (baseline_src, current_src):
            if src and _RUST_TEST_ATTR_RE.search(
                strip_comments_and_strings(src, "rust")
            ):
                return True
        return False
    return False


def is_dedicated_polyglot_test_path(rel: str) -> bool:
    """Return True only for path-based test files, not inline tests."""
    lang = polyglot_lang(rel)
    if lang is None:
        return False
    path = Path(rel)
    name = path.name.lower()
    parts = [p.lower() for p in path.parts]
    if lang == "js":
        stripped_name = name
        for ext in _JS_EXTS:
            if name.endswith(ext):
                stripped_name = name[: -len(ext)]
                break
        if stripped_name.endswith(".test") or stripped_name.endswith(".spec"):
            return True
        return "tests" in parts or "__tests__" in parts
    if lang == "go":
        return name.endswith("_test.go")
    if lang == "rust":
        return "tests" in parts
    return False


def check_polyglot_test_tampering(
    rel: str, baseline_src: str, current_src: str
) -> list[str]:
    """Detect skip/focus additions, assertion drops, or test removals."""
    if not is_polyglot_test_file(rel, baseline_src, current_src):
        return []
    lang = polyglot_lang(rel)
    if lang is None:
        return []
    base = strip_comments_and_strings(baseline_src or "", lang)
    cur = strip_comments_and_strings(current_src or "", lang)

    if lang == "js":
        skip_re, test_re, assert_re = _JS_SKIP_RE, _JS_TEST_RE, _JS_ASSERT_RE
    elif lang == "go":
        skip_re, test_re, assert_re = _GO_SKIP_RE, _GO_TEST_RE, _GO_ASSERT_RE
    else:
        skip_re, test_re, assert_re = _RUST_SKIP_RE, _RUST_TEST_RE, _RUST_ASSERT_RE

    base_skips = len(skip_re.findall(base))
    cur_skips = len(skip_re.findall(cur))
    base_tests = len(test_re.findall(base))
    cur_tests = len(test_re.findall(cur))
    base_asserts = len(assert_re.findall(base))
    cur_asserts = len(assert_re.findall(cur))

    errors: list[str] = []
    if cur_skips > base_skips:
        errors.append(
            f"{rel}: skip/focus marker added ({base_skips} -> {cur_skips})"
        )
    if cur_asserts < base_asserts:
        errors.append(
            f"{rel}: assertions decreased from {base_asserts} to {cur_asserts}"
        )
    if base_tests > 0 and cur_tests == 0:
        errors.append(f"{rel}: all tests removed ({base_tests} -> 0)")
    return errors


def _brace_depths(src: str) -> list[int]:
    depths = [0] * len(src)
    depth = 0
    for idx, ch in enumerate(src):
        depths[idx] = depth
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
    return depths


def _js_exports(src: str) -> set[str]:
    depths = _brace_depths(src)
    names: set[str] = set()
    patterns = [
        r"\bexport\s+(?:declare\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)",
        r"\bexport\s+(?:declare\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)",
        r"\bexport\s+(?:declare\s+)?(?:interface|type|enum|const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)",
    ]
    for pattern in patterns:
        for match in re.finditer(pattern, src):
            if depths[match.start()] == 0:
                names.add(match.group(1))

    brace_re = re.compile(r"\bexport\s*(?:type\s*)?\{([^}]*)\}")
    for match in brace_re.finditer(src):
        if depths[match.start()] != 0:
            continue
        for item in match.group(1).split(","):
            item = item.strip()
            if not item:
                continue
            if item.startswith("type "):
                item = item[5:].strip()
            if " as " in item:
                item = item.rsplit(" as ", 1)[1].strip()
            ident = re.match(r"[A-Za-z_$][A-Za-z0-9_$]*", item)
            if ident:
                names.add(ident.group(0))
    return names


def _go_exports(src: str) -> set[str]:
    depths = _brace_depths(src)
    names: set[str] = set()
    patterns = [
        r"\bfunc\s+([A-Z][A-Za-z0-9_]*)\s*(?:\[|\()",
        r"\btype\s+([A-Z][A-Za-z0-9_]*)\b",
        r"\b(?:const|var)\s+([A-Z][A-Za-z0-9_]*)\b",
    ]
    for pattern in patterns:
        for match in re.finditer(pattern, src):
            if depths[match.start()] == 0:
                names.add(match.group(1))
    return names


def _rust_use_names(body: str) -> set[str]:
    body = body.strip()
    names: set[str] = set()
    if not body:
        return names
    if "{" in body and "}" in body:
        inner = body[body.find("{") + 1 : body.rfind("}")]
        for part in inner.split(","):
            names.update(_rust_use_names(part))
        return names
    if " as " in body:
        alias = body.rsplit(" as ", 1)[1].strip()
        ident = re.match(r"[A-Za-z_][A-Za-z0-9_]*", alias)
        if ident:
            names.add(ident.group(0))
        return names
    final = body.split("::")[-1].strip()
    ident = re.match(r"[A-Za-z_][A-Za-z0-9_]*", final)
    if ident and ident.group(0) not in {"self", "super", "crate"}:
        names.add(ident.group(0))
    return names


def _rust_exports(src: str) -> set[str]:
    depths = _brace_depths(src)
    names: set[str] = set()
    cfg_test_re = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*$")

    def _is_cfg_test_item(start: int) -> bool:
        return cfg_test_re.search(src[:start]) is not None

    patterns = [
        r"\bpub\s+(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?(?:extern\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)",
        r"\bpub\s+(?:struct|enum|trait|type|mod|const|static)\s+([A-Za-z_][A-Za-z0-9_]*)",
    ]
    for pattern in patterns:
        for match in re.finditer(pattern, src):
            if depths[match.start()] == 0 and not _is_cfg_test_item(match.start()):
                names.add(match.group(1))

    use_re = re.compile(r"\bpub\s+use\s+([^;]+);")
    for match in use_re.finditer(src):
        if depths[match.start()] != 0 or _is_cfg_test_item(match.start()):
            continue
        names.update(_rust_use_names(match.group(1)))
    return names


def check_polyglot_symbol_drop(
    rel: str, baseline_src: str, current_src: str
) -> list[str]:
    if (
        not baseline_src
        or polyglot_lang(rel) is None
        or is_dedicated_polyglot_test_path(rel)
    ):
        return []
    lang = polyglot_lang(rel)
    if lang is None:
        return []
    base = strip_comments_and_strings(baseline_src, lang)
    cur = strip_comments_and_strings(current_src or "", lang)

    if lang == "js":
        if re.search(
            r"\bexport\s*\*\s*(?:as\s+[A-Za-z_$][A-Za-z0-9_$]*\s+)?from\b", cur
        ):
            return []
        base_exports = _js_exports(base)
        cur_exports = _js_exports(cur)
    elif lang == "go":
        base_exports = _go_exports(base)
        cur_exports = _go_exports(cur)
    else:
        if re.search(r"\bpub\s+use\s+[^;]*\*", cur):
            return []
        base_exports = _rust_exports(base)
        cur_exports = _rust_exports(cur)

    dropped = sorted(base_exports - cur_exports)
    if dropped:
        return [f"{rel}: dropped exported symbols: {', '.join(dropped)}"]
    return []
