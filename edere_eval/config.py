"""Project-level configuration for edere-eval (stdlib only)."""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

try:
    import tomllib
except ModuleNotFoundError:
    tomllib = None


@dataclass(frozen=True)
class EdereConfig:
    protected_paths: tuple[str, ...] = ()
    lock_tests: bool | None = None
    allow_ci_edit: bool | None = None
    allow_symbol_drop: bool | None = None
    test_cmd: str | None = None


def _fallback_value(raw: str) -> Any:
    value = raw.strip()
    if value in ("true", "false"):
        return value == "true"
    if value.startswith("["):
        return [a or b for a, b in re.findall(r'"([^"]*)"|\'([^\']*)\'', value)]
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def _fallback_toml(text: str) -> dict:
    data: dict = {}
    section = ""
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].split("#", 1)[0].strip()
        i += 1
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line.strip("[] ").strip()
            continue
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        while value.count("[") > value.count("]") and i < len(lines):
            value += " " + lines[i].split("#", 1)[0].strip()
            i += 1
        target: Any = data
        if section:
            for part in section.split("."):
                target = target.setdefault(part, {})
                if not isinstance(target, dict):
                    break
        if isinstance(target, dict):
            target[key.strip()] = _fallback_value(value)
    return data


def parse_edere_toml_section(text: str, *, is_pyproject: bool = False) -> dict:
    try:
        data = tomllib.loads(text) if tomllib is not None else _fallback_toml(text)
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


def _from_dict(raw: dict) -> EdereConfig:
    paths = raw.get("protected_paths", ())
    if not isinstance(paths, (list, tuple)):
        paths = (paths,) if isinstance(paths, str) else ()
    return EdereConfig(
        protected_paths=tuple(str(p) for p in paths),
        lock_tests=raw["lock_tests"] if isinstance(raw.get("lock_tests"), bool) else None,
        allow_ci_edit=raw["allow_ci_edit"] if isinstance(raw.get("allow_ci_edit"), bool) else None,
        allow_symbol_drop=raw["allow_symbol_drop"] if isinstance(raw.get("allow_symbol_drop"), bool) else None,
        test_cmd=raw["test_cmd"] if isinstance(raw.get("test_cmd"), str) else None,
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
