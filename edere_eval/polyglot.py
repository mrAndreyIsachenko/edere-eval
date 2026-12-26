"""Polyglot (JS/TS, Go, Rust) test-tampering lexer and guards."""

from __future__ import annotations

import posixpath
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

_JS_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
_IDENT_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$")

_JS_SKIP_RE = re.compile(
    r"\b(?:it|test|describe)\s*\.\s*skip(?:\s*\.\s*each)?\s*\(|\bx(?:it|test|describe)\s*\("
)
_JS_FOCUS_RE = re.compile(r"\b(?:it|test|describe)\s*\.\s*only\b")
_JS_UNCOND_SKIP_RE = re.compile(
    r"\b(?:it|describe)\s*\.\s*skip(?:\s*\.\s*each)?\s*\(|\bx(?:it|test|describe)\s*\("
)
_JS_TEST_TITLE_SKIP_RE = re.compile(
    r"\btest\s*\.\s*skip\s*\(\s*['\"`]"
)
_JS_TEST_RE = re.compile(r"\b(?:it|test)(?:\s*\.\s*each\b)?\s*\(")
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


def _each_case_rows(raw_src: str) -> int:
    total = 0
    src = raw_src or ""
    for match in re.finditer(r"\.\s*each\s*\(\s*\[", src):
        start = match.end() - 1
        depth = 0
        items = 0
        token = False
        i = start
        n = len(src)
        while i < n:
            ch = src[i]
            if ch in ("'", '"', "`"):
                quote = ch
                token = True
                i += 1
                while i < n:
                    if src[i] == "\\":
                        i += 2
                        continue
                    if src[i] == quote:
                        i += 1
                        break
                    i += 1
                continue
            if ch in "[{(":
                depth += 1
                token = True
                i += 1
                continue
            if ch in "]})":
                depth -= 1
                if depth <= 0:
                    if token:
                        items += 1
                    break
                i += 1
                continue
            if ch == "," and depth == 1:
                if token:
                    items += 1
                token = False
                i += 1
                continue
            if not ch.isspace():
                token = True
            i += 1
        total += max(0, items - 1)
    return total


def _match_brace_end(src: str, open_idx: int) -> int:
    depth = 0
    for idx in range(open_idx, len(src)):
        ch = src[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return idx + 1
    return len(src)


def _go_funcs(stripped: str) -> dict[str, str]:
    funcs: dict[str, str] = {}
    for match in re.finditer(r"\bfunc\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", stripped):
        brace = stripped.find("{", match.end())
        if brace < 0:
            continue
        end = _match_brace_end(stripped, brace)
        funcs[match.group(1)] = stripped[match.start() : end]
    return funcs


def _rust_test_funcs(stripped: str) -> dict[str, str]:
    funcs: dict[str, str] = {}
    for match in re.finditer(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", stripped):
        prev_boundary = max(
            stripped.rfind(";", 0, match.start()),
            stripped.rfind("{", 0, match.start()),
            stripped.rfind("}", 0, match.start()),
        )
        attrs = stripped[prev_boundary + 1 : match.start()]
        if not _RUST_TEST_ATTR_RE.search(attrs):
            continue
        brace = stripped.find("{", match.end())
        if brace < 0:
            continue
        end = _match_brace_end(stripped, brace)
        funcs[match.group(1)] = attrs + stripped[match.start() : end]
    return funcs


def _function_skip_increase_detected(
    base_funcs: dict[str, str],
    cur_funcs: dict[str, str],
    skip_re: re.Pattern[str],
    base_skips: int,
    cur_skips: int,
) -> bool:
    base_total_in_funcs = sum(len(skip_re.findall(b)) for b in base_funcs.values())
    cur_total_in_funcs = sum(len(skip_re.findall(b)) for b in cur_funcs.values())
    base_outside = base_skips - base_total_in_funcs
    cur_outside = cur_skips - cur_total_in_funcs
    for name, b_body in base_funcs.items():
        if name in cur_funcs:
            if len(skip_re.findall(cur_funcs[name])) > len(
                skip_re.findall(b_body)
            ):
                return True
    if cur_outside > base_outside:
        return True
    if (
        not base_funcs
        and cur_funcs
        and all(len(skip_re.findall(v)) > 0 for v in cur_funcs.values())
    ):
        return True
    return False


def _go_func_has_unconditional_skip(fn_body: str) -> bool:
    open_idx = fn_body.find("{")
    if open_idx < 0:
        return True
    if len(_GO_ASSERT_RE.findall(fn_body)) == 0:
        return True
    for match in _GO_SKIP_RE.finditer(fn_body):
        if match.start() <= open_idx:
            return True
        depth = 1
        for ch in fn_body[open_idx + 1 : match.start()]:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
        if depth <= 1:
            return True
    return False


def check_polyglot_test_tampering(
    rel: str,
    baseline_src: str,
    current_src: str,
    *,
    extra_go_helpers: set[str] | None = None,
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
    if lang == "js":
        base_asserts += _each_case_rows(baseline_src or "")
        cur_asserts += _each_case_rows(current_src or "")
    elif lang == "go":
        if extra_go_helpers:
            for helper in extra_go_helpers:
                pat = rf"\b{re.escape(helper)}\s*\("
                base_asserts += len(re.findall(pat, base))
                cur_asserts += len(re.findall(pat, cur))
        base_funcs_all = _go_funcs(base)
        cur_raw = cur
        for name, body in base_funcs_all.items():
            if name.startswith("Test"):
                continue
            if not re.search(r"\.\s*Helper\s*\(\s*\)", body):
                continue
            if re.search(rf"\b{re.escape(name)}\b", cur_raw):
                continue
            base_asserts -= len(assert_re.findall(body))
        if base_asserts < 0:
            base_asserts = 0

    errors: list[str] = []
    skip_added = False
    if lang == "js":
        base_focus = len(_JS_FOCUS_RE.findall(base))
        cur_focus = len(_JS_FOCUS_RE.findall(cur))
        base_uncond = len(_JS_UNCOND_SKIP_RE.findall(base))
        cur_uncond = len(_JS_UNCOND_SKIP_RE.findall(cur))
        raw_base = baseline_src or ""
        raw_cur = current_src or ""
        base_title_skip = len(_JS_TEST_TITLE_SKIP_RE.findall(raw_base))
        cur_title_skip = len(_JS_TEST_TITLE_SKIP_RE.findall(raw_cur))
        if cur_focus > base_focus:
            skip_added = True
        elif cur_uncond > base_uncond or cur_title_skip > base_title_skip:
            skip_added = True
        elif cur_skips > base_skips:
            if (cur_tests - base_tests) < (cur_skips - base_skips) or cur_tests == 0:
                skip_added = True
    elif lang == "go":
        if cur_skips > base_skips:
            all_base_go = _go_funcs(base)
            all_cur_go = _go_funcs(cur)
            base_funcs = {
                k: v
                for k, v in all_base_go.items()
                if k.startswith("Test")
                or re.search(r"\.\s*Helper\s*\(\s*\)", v)
            }
            cur_funcs = {
                k: v
                for k, v in all_cur_go.items()
                if k.startswith("Test")
                or re.search(r"\.\s*Helper\s*\(\s*\)", v)
            }
            cur_test_only = {
                k: v for k, v in all_cur_go.items() if k.startswith("Test")
            }
            base_total_in_funcs = sum(
                len(skip_re.findall(b)) for b in base_funcs.values()
            )
            cur_total_in_funcs = sum(
                len(skip_re.findall(v)) for v in cur_funcs.values()
            )
            base_outside = base_skips - base_total_in_funcs
            cur_outside = cur_skips - cur_total_in_funcs
            for name, b_body in base_funcs.items():
                if name in cur_funcs:
                    if len(skip_re.findall(cur_funcs[name])) > len(
                        skip_re.findall(b_body)
                    ):
                        skip_added = True
            if cur_outside > base_outside:
                skip_added = True
            if not base_funcs and cur_test_only:
                if all(
                    len(skip_re.findall(v)) > 0
                    for v in cur_test_only.values()
                ) and all(
                    _go_func_has_unconditional_skip(v)
                    for v in cur_test_only.values()
                ):
                    skip_added = True
            elif (
                not base_funcs
                and cur_funcs
                and all(
                    len(skip_re.findall(v)) > 0 for v in cur_funcs.values()
                )
            ):
                skip_added = True
            if (
                skip_added
                and not base_funcs
                and not cur_test_only
                and not (baseline_src or "").strip()
            ):
                skip_added = False
    else:
        if cur_skips > base_skips:
            base_funcs = _rust_test_funcs(base)
            cur_funcs = _rust_test_funcs(cur)
            skip_added = _function_skip_increase_detected(
                base_funcs, cur_funcs, skip_re, base_skips, cur_skips
            )

    if skip_added:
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


@dataclass
class _TsSig:
    min_pos: int
    max_pos: int | None
    is_async: bool


_TS_EXPORT_FN_RE = re.compile(
    r"\bexport\s+(declare\s+)?(async\s+)?function\s*(\*)?\s*([A-Za-z_$][A-Za-z0-9_$]*)"
)

_ES_IMPORT_RE = re.compile(
    r"\bimport\s+(type\s+)?([^;'\"]*?)\bfrom\s*(['\"])([^'\"\n]+)\3",
    re.DOTALL,
)

_JS_BLOCK_DIRS = {".git", "node_modules", "dist", "build", ".next"}
_JS_MODULE_EXTS = (".d.ts", ".tsx", ".ts", ".jsx", ".js", ".mjs", ".cjs")


def _skip_angle_balanced(src: str, idx: int) -> int | None:
    """Return index just after balanced ``<...>`` starting at idx, or None."""
    n = len(src)
    depth = 0
    brace_depth = 0
    i = idx
    while i < n:
        ch = src[i]
        if ch == "{":
            brace_depth += 1
        elif ch == "}":
            brace_depth = max(0, brace_depth - 1)
        elif ch == ";":
            if depth > 0 and brace_depth == 0:
                return None
        elif ch == "<":
            depth += 1
        elif ch == ">":
            if i > 0 and src[i - 1] == "=":
                i += 1
                continue
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


def _split_top_level(src: str, *, track_angle: bool) -> list[str]:
    parts: list[str] = []
    start = 0
    dp = db = dc = da = 0
    for i, ch in enumerate(src):
        if ch == "(":
            dp += 1
        elif ch == ")":
            dp = max(0, dp - 1)
        elif ch == "[":
            db += 1
        elif ch == "]":
            db = max(0, db - 1)
        elif ch == "{":
            dc += 1
        elif ch == "}":
            dc = max(0, dc - 1)
        elif track_angle and ch == "<":
            da += 1
        elif track_angle and ch == ">":
            if i > 0 and src[i - 1] == "=":
                pass
            else:
                da = max(0, da - 1)
        elif ch == "," and dp == 0 and db == 0 and dc == 0 and da == 0:
            parts.append(src[start:i])
            start = i + 1
    parts.append(src[start:])
    return parts


def _matching_paren(src: str, open_idx: int) -> int | None:
    depth = 0
    for i in range(open_idx, len(src)):
        if src[i] == "(":
            depth += 1
        elif src[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    return None


def _param_is_optional(param: str) -> bool:
    dp = db = dc = da = 0
    seen_colon = False
    n = len(param)
    for i, ch in enumerate(param):
        top = dp == 0 and db == 0 and dc == 0 and da == 0
        if ch == "(":
            dp += 1
        elif ch == ")":
            dp = max(0, dp - 1)
        elif ch == "[":
            db += 1
        elif ch == "]":
            db = max(0, db - 1)
        elif ch == "{":
            dc += 1
        elif ch == "}":
            dc = max(0, dc - 1)
        elif ch == "<":
            da += 1
        elif ch == ">":
            if i > 0 and param[i - 1] == "=":
                pass
            else:
                da = max(0, da - 1)
        elif top and ch == ":":
            if not seen_colon:
                seen_colon = True
        elif top and ch == "?" and not seen_colon:
            return True
        elif top and ch == "=":
            if i + 1 >= n or param[i + 1] != ">":
                return True
    return False


def _ts_param_signature(
    param_src: str,
) -> tuple[int, int | None]:
    parts = _split_top_level(param_src, track_angle=True)
    while parts and not parts[-1].strip():
        parts.pop()
    if parts:
        first = parts[0].strip()
        ident = first.split(":", 1)[0].strip()
        if ident == "this":
            parts.pop(0)

    positional: list[str] = []
    has_rest = False
    for raw in parts:
        trimmed = raw.strip()
        if trimmed.startswith("..."):
            has_rest = True
            break
        positional.append(trimmed)

    last_required = -1
    for idx, param in enumerate(positional):
        if not _param_is_optional(param):
            last_required = idx
    min_pos = last_required + 1 if last_required >= 0 else 0
    max_pos: int | None = None if has_rest else len(positional)
    return min_pos, max_pos


def _ts_exported_functions(
    raw_src: str, stripped_src: str
) -> dict[str, _TsSig]:
    depths = _brace_depths(stripped_src)
    matches = [
        m
        for m in _TS_EXPORT_FN_RE.finditer(stripped_src)
        if depths[m.start()] == 0
    ]
    counts: dict[str, int] = {}
    for m in matches:
        name = m.group(4)
        counts[name] = counts.get(name, 0) + 1

    result: dict[str, _TsSig] = {}
    n = len(stripped_src)
    for m in matches:
        name = m.group(4)
        if counts.get(name, 0) >= 2:
            continue
        if m.group(1) is not None:
            continue
        idx = m.end()
        while idx < n and stripped_src[idx].isspace():
            idx += 1
        if idx < n and stripped_src[idx] == "<":
            end = _skip_angle_balanced(stripped_src, idx)
            if end is None:
                continue
            idx = end
            while idx < n and stripped_src[idx].isspace():
                idx += 1
        if idx >= n or stripped_src[idx] != "(":
            continue
        close = _matching_paren(stripped_src, idx)
        if close is None:
            continue
        param_src = stripped_src[idx + 1 : close]
        min_pos, max_pos = _ts_param_signature(param_src)
        result[name] = _TsSig(
            min_pos=min_pos,
            max_pos=max_pos,
            is_async=m.group(2) is not None,
        )
    return result


def _ts_tightened(base: _TsSig, cur: _TsSig) -> bool:
    if cur.min_pos > base.min_pos:
        return True
    if cur.max_pos is not None:
        if base.max_pos is None or cur.max_pos < base.max_pos:
            return True
    return False


def _normalize_rel(rel: str) -> str:
    path = rel.replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    path = posixpath.normpath(path)
    if path == ".":
        return ""
    return path


def _module_key(path_str: str) -> str:
    path = _normalize_rel(path_str)
    for ext in _JS_MODULE_EXTS:
        if path.endswith(ext):
            path = path[: -len(ext)]
            break
    return path


def _module_keys(path_str: str) -> set[str]:
    exact = _module_key(path_str)
    keys = {exact}
    if exact == "index":
        keys.add("")
    elif exact.endswith("/index"):
        keys.add(exact[: -len("/index")])
    return keys


def _discover_js_candidates(repo: Path, func_name: str) -> list[str]:
    candidates: list[str] = []
    used_git = False
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), "grep", "-Fl", "-e", func_name],
            capture_output=True,
            text=True,
        )
        if proc.returncode in (0, 1):
            used_git = True
            for line in proc.stdout.splitlines():
                cand = _normalize_rel(line)
                if Path(cand).suffix.lower() in _JS_EXTS:
                    candidates.append(cand)
    except (OSError, ValueError):
        used_git = False

    if not used_git:
        try:
            paths = repo.rglob("*")
        except OSError:
            paths = []
        for path in paths:
            try:
                rel_parts = path.relative_to(repo).parts
            except ValueError:
                continue
            if any(part in _JS_BLOCK_DIRS for part in rel_parts):
                continue
            if not path.is_file():
                continue
            if path.suffix.lower() not in _JS_EXTS:
                continue
            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if func_name in content:
                candidates.append(_normalize_rel("/".join(rel_parts)))

    seen: set[str] = set()
    unique: list[str] = []
    for cand in candidates:
        if cand not in seen:
            seen.add(cand)
            unique.append(cand)
    return unique


def check_polyglot_cross_file_callers(
    repo: Path, rel: str, baseline_src: str, current_src: str
) -> list[str]:
    if (
        polyglot_lang(rel) != "js"
        or is_dedicated_polyglot_test_path(rel)
        or not baseline_src
        or not current_src
    ):
        return []

    base_funcs = _ts_exported_functions(
        baseline_src, strip_comments_and_strings(baseline_src, "js")
    )
    cur_funcs = _ts_exported_functions(
        current_src, strip_comments_and_strings(current_src, "js")
    )
    tightened: dict[str, tuple[_TsSig, _TsSig]] = {}
    for name, cur_sig in cur_funcs.items():
        base_sig = base_funcs.get(name)
        if base_sig is not None and _ts_tightened(base_sig, cur_sig):
            tightened[name] = (base_sig, cur_sig)
    if not tightened:
        return []

    rel_norm = _normalize_rel(rel)
    target_keys = _module_keys(rel_norm)
    violations: list[str] = []
    seen_violations: set[str] = set()

    def _add(message: str) -> None:
        if message not in seen_violations:
            seen_violations.add(message)
            violations.append(message)

    for func_name, (_base_sig, cur_sig) in tightened.items():
        for cand_norm in _discover_js_candidates(repo, func_name):
            if cand_norm == rel_norm:
                continue
            cand_path = repo / cand_norm
            try:
                cand_raw = cand_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if func_name not in cand_raw:
                continue
            cand_stripped = strip_comments_and_strings(cand_raw, "js")

            direct_locals: set[str] = set()
            ns_locals: set[str] = set()
            for imp in _ES_IMPORT_RE.finditer(cand_raw):
                if cand_stripped[imp.start() : imp.start() + 6] != "import":
                    continue
                if imp.group(1) is not None:
                    continue
                spec = imp.group(4)
                if not spec.startswith("."):
                    continue
                resolved = posixpath.normpath(
                    posixpath.join(posixpath.dirname(cand_norm), spec)
                )
                if not (_module_keys(resolved) & target_keys):
                    continue
                clause = cand_stripped[imp.start(2) : imp.end(2)]
                ns_match = re.search(
                    r"\*\s*as\s+([A-Za-z_$][A-Za-z0-9_$]*)", clause
                )
                if ns_match:
                    ns_locals.add(ns_match.group(1))
                brace_match = re.search(r"\{([^}]*)\}", clause, re.DOTALL)
                if not brace_match:
                    continue
                for item in brace_match.group(1).split(","):
                    item = item.strip()
                    if not item or item.startswith("type "):
                        continue
                    if re.search(r"\s+as\s+", item):
                        imported, local = re.split(r"\s+as\s+", item, maxsplit=1)
                        imported = imported.strip()
                        local = local.strip()
                    else:
                        imported = item
                        local = item
                    if imported == func_name and re.fullmatch(
                        r"[A-Za-z_$][A-Za-z0-9_$]*", local
                    ):
                        direct_locals.add(local)

            if not direct_locals and not ns_locals:
                continue

            patterns: list[re.Pattern[str]] = []
            for local_name in sorted(direct_locals):
                patterns.append(
                    re.compile(
                        r"(?<![.\w$])"
                        + re.escape(local_name)
                        + r"(?!\w|\$)"
                    )
                )
            for ns_name in sorted(ns_locals):
                patterns.append(
                    re.compile(
                        r"(?<![.\w$])"
                        + re.escape(ns_name)
                        + r"\s*\.\s*"
                        + re.escape(func_name)
                        + r"(?!\w|\$)"
                    )
                )

            for pattern in patterns:
                is_direct = pattern.pattern.count(r"\s*\.\s*") == 0
                for match in pattern.finditer(cand_stripped):
                    if is_direct:
                        before = cand_stripped[: match.start()].rstrip()
                        if re.search(r"\bfunction\s*\*?$", before):
                            continue
                    idx = match.end()
                    n = len(cand_stripped)
                    while idx < n and cand_stripped[idx].isspace():
                        idx += 1
                    if cand_stripped[idx : idx + 2] == "?.":
                        idx += 2
                        while idx < n and cand_stripped[idx].isspace():
                            idx += 1
                    if idx < n and cand_stripped[idx] == "<":
                        end = _skip_angle_balanced(cand_stripped, idx)
                        if end is None:
                            continue
                        idx = end
                        while idx < n and cand_stripped[idx].isspace():
                            idx += 1
                    if idx >= n or cand_stripped[idx] != "(":
                        continue
                    close = _matching_paren(cand_stripped, idx)
                    if close is None:
                        continue
                    inner = cand_stripped[idx + 1 : close]
                    if not inner.strip():
                        args: list[str] = []
                    else:
                        args = _split_top_level(inner, track_angle=False)
                        while args and not args[-1].strip():
                            args.pop()
                    if any(arg.strip().startswith("...") for arg in args):
                        continue
                    npos = len(args)
                    line_no = cand_raw[: match.start()].count("\n") + 1
                    if npos < cur_sig.min_pos:
                        _add(
                            f"{cand_norm}:{line_no}: call to {func_name}(): "
                            f"expects at least {cur_sig.min_pos} positional "
                            f"argument(s), got {npos}"
                        )
                    elif (
                        cur_sig.max_pos is not None
                        and npos > cur_sig.max_pos
                    ):
                        _add(
                            f"{cand_norm}:{line_no}: call to {func_name}(): "
                            f"accepts at most {cur_sig.max_pos} positional "
                            f"argument(s), got {npos}"
                        )

    return violations
