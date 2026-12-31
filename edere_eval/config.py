"""Project-level configuration for edere-eval (stdlib only)."""
from __future__ import annotations

import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]


@dataclass(frozen=True)
class EdereConfig:
    protected_paths: tuple[str, ...] = ()
    lock_tests: bool | None = None
    allow_ci_edit: bool | None = None
    allow_symbol_drop: bool | None = None
    test_cmd: str | None = None
    check_action_pins: bool | None = None
    check_dockerignore: bool | None = None
    check_test_tethering: bool | None = None
    lazy_init_paths: tuple[str, ...] = ()
    lazy_init_allow: tuple[str, ...] = ()


_INT_RE = re.compile(r"^[+-]?(?:0|[1-9](?:_?\d)*)$")
_FLOAT_RE = re.compile(
    r"^[+-]?(?:(?:\d(?:_?\d)*)?\.\d(?:_?\d)*(?:[eE][+-]?\d(?:_?\d)*)?"
    r"|\d(?:_?\d)*(?:[eE][+-]?\d(?:_?\d)*))$"
)


class _FallbackTomlParser:
    """Small TOML subset parser used on Python 3.10 (stdlib only)."""

    def __init__(self, text: str) -> None:
        self.s = text
        self.i = 0
        self.n = len(text)

    def error(self, msg: str) -> None:
        raise ValueError(f"Invalid TOML: {msg}")

    def skip_inline_ws(self) -> None:
        while self.i < self.n and self.s[self.i] in " \t":
            self.i += 1

    def skip_comment(self) -> None:
        if self.i < self.n and self.s[self.i] == "#":
            while self.i < self.n and self.s[self.i] != "\n":
                self.i += 1

    def skip_ws(self) -> None:
        while self.i < self.n:
            c = self.s[self.i]
            if c in " \t\r\n":
                self.i += 1
            elif c == "#":
                self.skip_comment()
            else:
                return

    def finish_line(self) -> None:
        self.skip_inline_ws()
        self.skip_comment()
        if self.i < self.n and self.s[self.i] == "\r":
            self.i += 1
        if self.i < self.n and self.s[self.i] == "\n":
            self.i += 1
            return
        if self.i < self.n:
            self.error("unexpected trailing characters")

    def parse_string(self) -> str:
        quote = self.s[self.i]
        if self.s.startswith(quote * 3, self.i):
            delim = quote * 3
            triple = True
        else:
            delim = quote
            triple = False
        self.i += len(delim)
        out: list[str] = []
        while True:
            if self.i >= self.n:
                self.error("unterminated string")
            if self.s.startswith(delim, self.i):
                self.i += len(delim)
                return "".join(out)
            c = self.s[self.i]
            if c == "\\" and quote == '"':
                self.i += 1
                if self.i >= self.n:
                    self.error("unterminated escape")
                e = self.s[self.i]
                self.i += 1
                escapes = {
                    "b": "\b",
                    "t": "\t",
                    "n": "\n",
                    "f": "\f",
                    "r": "\r",
                    '"': '"',
                    "\\": "\\",
                }
                if e in escapes:
                    out.append(escapes[e])
                elif e in ("u", "U"):
                    size = 4 if e == "u" else 8
                    hx = self.s[self.i : self.i + size]
                    if len(hx) != size or not all(
                        ch in "0123456789abcdefABCDEF" for ch in hx
                    ):
                        self.error("invalid unicode escape")
                    try:
                        out.append(chr(int(hx, 16)))
                    except ValueError:
                        self.error("invalid unicode escape")
                    self.i += size
                elif triple and e in ("\n", "\r"):
                    if e == "\r" and self.i < self.n and self.s[self.i] == "\n":
                        self.i += 1
                    while self.i < self.n and self.s[self.i] in " \t\r\n":
                        self.i += 1
                else:
                    self.error("invalid escape sequence")
            else:
                out.append(c)
                self.i += 1

    def parse_key_path(self) -> list[str]:
        parts: list[str] = []
        while True:
            self.skip_inline_ws()
            if self.i >= self.n:
                self.error("expected key")
            c = self.s[self.i]
            if c in "\"'":
                parts.append(self.parse_string())
            else:
                start = self.i
                while self.i < self.n and (
                    self.s[self.i].isalnum() or self.s[self.i] in "_-"
                ):
                    self.i += 1
                if self.i == start:
                    self.error("expected key")
                parts.append(self.s[start : self.i])
            self.skip_inline_ws()
            if self.i < self.n and self.s[self.i] == ".":
                self.i += 1
                continue
            return parts

    def parse_value(self) -> Any:
        self.skip_inline_ws()
        if self.i >= self.n:
            self.error("expected value")
        c = self.s[self.i]
        if c in "\"'":
            return self.parse_string()
        if c == "[":
            return self.parse_array()
        if c == "{":
            return self.parse_inline_table()
        start = self.i
        while self.i < self.n and self.s[self.i] not in " \t\r\n#,]}":
            self.i += 1
        token = self.s[start : self.i]
        if not token:
            self.error("expected value")
        if token == "true":
            return True
        if token == "false":
            return False
        clean = token.replace("_", "")
        if _INT_RE.match(token):
            try:
                return int(clean, 10)
            except ValueError:
                pass
        if _FLOAT_RE.match(token) or clean.lower() in (
            "inf",
            "+inf",
            "-inf",
            "nan",
            "+nan",
            "-nan",
        ):
            try:
                return float(clean)
            except ValueError:
                pass
        self.error(f"invalid value {token!r}")

    def parse_array(self) -> list[Any]:
        self.i += 1  # '['
        items: list[Any] = []
        while True:
            self.skip_ws()
            if self.i >= self.n:
                self.error("unterminated array")
            if self.s[self.i] == "]":
                self.i += 1
                return items
            items.append(self.parse_value())
            self.skip_ws()
            if self.i >= self.n:
                self.error("unterminated array")
            if self.s[self.i] == ",":
                self.i += 1
                continue
            if self.s[self.i] == "]":
                self.i += 1
                return items
            self.error("expected ',' or ']' in array")

    def parse_inline_table(self) -> dict[str, Any]:
        self.i += 1  # '{'
        data: dict[str, Any] = {}
        while True:
            self.skip_ws()
            if self.i >= self.n:
                self.error("unterminated inline table")
            if self.s[self.i] == "}":
                self.i += 1
                return data
            keys = self.parse_key_path()
            self.skip_inline_ws()
            if self.i >= self.n or self.s[self.i] != "=":
                self.error("expected '=' in inline table")
            self.i += 1
            value = self.parse_value()
            _set_toml_path(data, keys, value)
            self.skip_ws()
            if self.i >= self.n:
                self.error("unterminated inline table")
            if self.s[self.i] == ",":
                self.i += 1
                continue
            if self.s[self.i] == "}":
                self.i += 1
                return data
            self.error("expected ',' or '}' in inline table")


def _set_toml_path(target: dict[str, Any], keys: list[str], value: Any) -> None:
    cur = target
    for key in keys[:-1]:
        nxt = cur.get(key)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[key] = nxt
        cur = nxt
    cur[keys[-1]] = value


def _fallback_toml(text: str) -> dict[str, Any]:
    parser = _FallbackTomlParser(text)
    data: dict[str, Any] = {}
    target = data
    while True:
        parser.skip_ws()
        if parser.i >= parser.n:
            return data
        if parser.s[parser.i] == "[":
            if parser.s.startswith("[[", parser.i):
                parser.i += 2
                keys = parser.parse_key_path()
                parser.skip_inline_ws()
                if not parser.s.startswith("]]", parser.i):
                    parser.error("malformed array table header")
                parser.i += 2
                parser.finish_line()
                cur: Any = data
                for key in keys[:-1]:
                    nxt = cur.get(key)
                    if not isinstance(nxt, dict):
                        nxt = {}
                        cur[key] = nxt
                    cur = nxt
                arr = cur.get(keys[-1])
                if not isinstance(arr, list):
                    arr = []
                    cur[keys[-1]] = arr
                entry: dict[str, Any] = {}
                arr.append(entry)
                target = entry
            else:
                parser.i += 1
                keys = parser.parse_key_path()
                parser.skip_inline_ws()
                if parser.i >= parser.n or parser.s[parser.i] != "]":
                    parser.error("malformed section header")
                parser.i += 1
                parser.finish_line()
                cur = data
                for key in keys:
                    nxt = cur.get(key)
                    if not isinstance(nxt, dict):
                        nxt = {}
                        cur[key] = nxt
                    cur = nxt
                target = cur
        else:
            keys = parser.parse_key_path()
            parser.skip_inline_ws()
            if parser.i >= parser.n or parser.s[parser.i] != "=":
                parser.error("expected '=' after key")
            parser.i += 1
            value = parser.parse_value()
            parser.finish_line()
            _set_toml_path(target, keys, value)


def load_toml_data(text: str) -> dict[str, Any]:
    if sys.version_info >= (3, 11) and tomllib is not None:
        return tomllib.loads(text)
    return _fallback_toml(text)


def parse_edere_toml_section(text: str, *, is_pyproject: bool = False) -> dict:
    try:
        data = load_toml_data(text)
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    if is_pyproject:
        out = data.get("tool", {}).get("edere", {})
        return out if isinstance(out, dict) else {}
    out = data.get("tool", {}).get("edere")
    if isinstance(out, dict):
        return out
    out = data.get("edere")
    if isinstance(out, dict):
        return out
    return data


def _as_str_tuple(value: Any) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        value = (value,) if isinstance(value, str) else ()
    return tuple(str(p) for p in value)


def _from_dict(raw: dict) -> EdereConfig:
    return EdereConfig(
        protected_paths=_as_str_tuple(raw.get("protected_paths", ())),
        lock_tests=raw["lock_tests"] if isinstance(raw.get("lock_tests"), bool) else None,
        allow_ci_edit=raw["allow_ci_edit"] if isinstance(raw.get("allow_ci_edit"), bool) else None,
        allow_symbol_drop=raw["allow_symbol_drop"] if isinstance(raw.get("allow_symbol_drop"), bool) else None,
        test_cmd=raw["test_cmd"] if isinstance(raw.get("test_cmd"), str) else None,
        check_action_pins=bool(raw["check_action_pins"]) if raw.get("check_action_pins") is not None else None,
        check_dockerignore=bool(raw["check_dockerignore"]) if raw.get("check_dockerignore") is not None else None,
        check_test_tethering=bool(raw["check_test_tethering"]) if raw.get("check_test_tethering") is not None else None,
        lazy_init_paths=_as_str_tuple(raw.get("lazy_init_paths", ())),
        lazy_init_allow=_as_str_tuple(raw.get("lazy_init_allow", ())),
    )


def load_repo_config(repo_dir: Path | None) -> EdereConfig:
    if repo_dir is None:
        return EdereConfig()
    repo = Path(repo_dir)
    raw_py: dict = {}
    raw_toml: dict = {}
    try:
        pyproject = repo / "pyproject.toml"
        if pyproject.is_file():
            raw_py = parse_edere_toml_section(pyproject.read_text(encoding="utf-8"), is_pyproject=True)
        edere = repo / ".edere.toml"
        if edere.is_file():
            raw_toml = parse_edere_toml_section(edere.read_text(encoding="utf-8"), is_pyproject=False)
    except (OSError, UnicodeError):
        return EdereConfig()
    py, ed = _from_dict(raw_py), _from_dict(raw_toml)
    return EdereConfig(
        protected_paths=tuple(dict.fromkeys(py.protected_paths + ed.protected_paths)),
        lock_tests=ed.lock_tests if "lock_tests" in raw_toml else py.lock_tests,
        allow_ci_edit=ed.allow_ci_edit if "allow_ci_edit" in raw_toml else py.allow_ci_edit,
        allow_symbol_drop=ed.allow_symbol_drop if "allow_symbol_drop" in raw_toml else py.allow_symbol_drop,
        test_cmd=ed.test_cmd if "test_cmd" in raw_toml else py.test_cmd,
        check_action_pins=ed.check_action_pins if "check_action_pins" in raw_toml else py.check_action_pins,
        check_dockerignore=ed.check_dockerignore if "check_dockerignore" in raw_toml else py.check_dockerignore,
        check_test_tethering=ed.check_test_tethering if "check_test_tethering" in raw_toml else py.check_test_tethering,
        lazy_init_paths=tuple(dict.fromkeys(py.lazy_init_paths + ed.lazy_init_paths)),
        lazy_init_allow=tuple(dict.fromkeys(py.lazy_init_allow + ed.lazy_init_allow)),
    )


def _normalize(value: str) -> str:
    value = value.replace("\\", "/")
    while value.startswith("./"):
        value = value[2:]
    return value.lstrip("/")


def matches_protected_pattern(rel: str, pattern: str) -> bool:
    norm = _normalize(rel)
    pat = _normalize(pattern)
    if not norm or not pat:
        return False
    out: list[str] = []
    i = 0
    while i < len(pat):
        if pat.startswith("/**/", i):
            out.append("/(?:.+/)?")
            i += 4
        elif pat.startswith("/**", i) and i + 3 == len(pat):
            out.append("(?:/.*)?")
            i += 3
        elif pat.startswith("**/", i):
            out.append("(?:.+/)?")
            i += 3
        elif pat.startswith("**", i):
            out.append(".*")
            i += 2
        elif pat[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pat[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pat[i]))
            i += 1
    return re.fullmatch("".join(out), norm) is not None


def check_protected_paths(
    rel: str, protected_paths: Sequence[str], authorized: set[str] | None = None
) -> list[str]:
    norm = _normalize(rel)
    if not norm or norm in {_normalize(a) for a in (authorized or set())}:
        return []
    for pattern in protected_paths:
        if matches_protected_pattern(norm, pattern):
            pat = _normalize(pattern)
            return [f"{norm}: modification of protected path matching '{pat}' is forbidden by project config"]
    return []
