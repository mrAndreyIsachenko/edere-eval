"""Runtime JUnit XML guard against skipped-out changed test files."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from .polyglot import (
    is_dedicated_polyglot_test_path,
    is_polyglot_test_file,
    polyglot_lang,
)

_PY_EXCLUDED_NAMES = frozenset({"conftest.py", "__init__.py"})
_CLASSNAME_EXTS = (".py", ".ts", ".tsx", ".js", ".go", ".rs")
_LOCATION_RE = re.compile(r"^(.*?):\d+(?::|$|\s)")


def _norm_candidate(rel: str) -> str:
    value = str(rel).replace("\\", "/")
    while value.startswith("./"):
        value = value[2:]
    return value.lstrip("/")


def is_candidate_test_path(rel: str, repo_dir: Path | None = None) -> bool:
    """Return True when rel is a changed test file that JUnit can cover."""
    norm = _norm_candidate(rel)
    if not norm:
        return False
    if repo_dir is not None and not (Path(repo_dir) / norm).is_file():
        return False
    if norm.endswith(".py"):
        name = norm.rsplit("/", 1)[-1]
        if name in _PY_EXCLUDED_NAMES:
            return False
        if norm.startswith("tests/") or "tests" in norm.split("/")[:-1]:
            return True
        return name.startswith("test_") or name.endswith("_test.py")
    if polyglot_lang(norm) is not None:
        cur_src = ""
        if repo_dir is not None:
            path = Path(repo_dir) / norm
            if path.is_file():
                cur_src = path.read_text(encoding="utf-8", errors="replace")
        return is_dedicated_polyglot_test_path(norm) or is_polyglot_test_file(
            norm, "", cur_src
        )
    return False


def inject_pytest_junitxml(
    argv: list[str], xml_path: Path
) -> tuple[list[str], bool]:
    """Inject --junitxml into a pytest invocation when not already present."""
    new_argv = list(argv)
    if any(
        arg.startswith("--junitxml") or arg.startswith("--junit-xml")
        for arg in new_argv
    ):
        return new_argv, False

    pytest_idx: int | None = None
    if new_argv:
        exe = new_argv[0].replace("\\", "/").rsplit("/", 1)[-1]
        if exe in {"pytest", "py.test"}:
            pytest_idx = 0
    if pytest_idx is None:
        for idx in range(0, max(0, len(new_argv) - 1)):
            if new_argv[idx] == "-m" and new_argv[idx + 1] == "pytest":
                pytest_idx = idx + 1
                break
    if pytest_idx is None:
        return new_argv, False

    insert_at = pytest_idx + 1
    if "--" in new_argv:
        sep_idx = new_argv.index("--")
        if sep_idx >= insert_at:
            insert_at = sep_idx
    new_argv[insert_at:insert_at] = ["--junitxml", str(xml_path)]
    return new_argv, True


def _norm_report_path(raw: str, repo_dir: Path | None) -> str:
    value = str(raw).strip().replace("\\", "/")
    if repo_dir is not None:
        prefixes = [Path(repo_dir).resolve().as_posix()]
        raw_prefix = str(repo_dir).replace("\\", "/").rstrip("/")
        if raw_prefix not in prefixes:
            prefixes.append(raw_prefix)
        if value.startswith("/"):
            try:
                resolved_value = Path(value).resolve().as_posix()
            except OSError:
                resolved_value = value
            for prefix in prefixes:
                if resolved_value.startswith(prefix.rstrip("/") + "/"):
                    value = resolved_value[len(prefix.rstrip("/")) + 1 :]
                    break
        for prefix in prefixes:
            prefix = prefix.rstrip("/")
            if value.startswith(prefix + "/"):
                value = value[len(prefix) + 1 :]
                break
    while value.startswith("./"):
        value = value[2:]
    return value.lstrip("/")


def _match_exact(raw: str | None, candidates: list[str], candidate_set: set[str], repo_dir: Path | None) -> str | None:
    if not raw:
        return None
    norm = _norm_report_path(raw, repo_dir)
    if norm in candidate_set:
        return norm
    return None


def _match_suffix_path(
    norm: str, candidates: list[str], candidate_set: set[str]
) -> str | None:
    if norm in candidate_set:
        return norm
    matches = [cand for cand in candidates if cand.endswith("/" + norm)]
    if len(matches) == 1:
        return matches[0]
    return None


def _resolve_testcase_file(
    testcase: ET.Element,
    suite_file: str | None,
    candidates: list[str],
    candidate_set: set[str],
    repo_dir: Path | None,
) -> str | None:
    # (a) file attribute on testcase or enclosing testsuite.
    matched = _match_exact(
        testcase.attrib.get("file") or suite_file,
        candidates,
        candidate_set,
        repo_dir,
    )
    if matched is not None:
        return matched

    # (b) pytest_nodeid property.
    for prop in testcase.findall(".//property"):
        if prop.attrib.get("name") == "pytest_nodeid":
            value = prop.attrib.get("value", "")
            path_part = value.split("::", 1)[0]
            matched = _match_exact(path_part, candidates, candidate_set, repo_dir)
            if matched is not None:
                return matched
            break

    # (c) skipped text location prefix.
    skipped_el = testcase.find("skipped")
    if skipped_el is not None and skipped_el.text:
        for line in skipped_el.text.splitlines():
            m = _LOCATION_RE.match(line.strip())
            if not m:
                continue
            loc_norm = _norm_report_path(m.group(1), repo_dir)
            if loc_norm in candidate_set:
                return loc_norm
            for cand in candidates:
                if loc_norm.endswith("/" + cand):
                    return cand
            break

    # (d) pytest xunit2 classname with dotted module path.
    classname = testcase.attrib.get("classname", "")
    if classname:
        parts = [part for part in classname.split(".") if part]
        for k in range(len(parts), 0, -1):
            stem = "/".join(parts[:k])
            for ext in _CLASSNAME_EXTS:
                mod_path = stem + ext
                if mod_path in candidate_set:
                    return mod_path
                suffix_matches = [
                    cand for cand in candidates if cand.endswith("/" + mod_path)
                ]
                if len(suffix_matches) == 1:
                    return suffix_matches[0]
    return None


def _walk_testcases(
    node: ET.Element, suite_file: str | None = None
):
    tag = node.tag
    if tag == "testsuite":
        suite_file = node.attrib.get("file") or suite_file
    if tag == "testcase":
        yield node, suite_file
        return
    for child in list(node):
        yield from _walk_testcases(child, suite_file)


def check_junit_skip_all(
    changed_files: list[str],
    junit_paths: list[str | Path],
    *,
    repo_dir: Path | None = None,
) -> list[str]:
    """Fail closed on missing/corrupt XML and flag 100%-skipped changed tests."""
    trees: list[ET.ElementTree] = []
    xml_errors: list[str] = []
    for raw_path in junit_paths:
        try:
            trees.append(ET.parse(raw_path))
        except (OSError, ET.ParseError) as exc:
            xml_errors.append(f"JUnit XML error ({raw_path}): {exc}")
    if xml_errors:
        return xml_errors

    candidates: list[str] = []
    seen_candidates: set[str] = set()
    for rel in changed_files:
        if is_candidate_test_path(rel, repo_dir):
            norm = _norm_candidate(rel)
            if norm not in seen_candidates:
                seen_candidates.add(norm)
                candidates.append(norm)
    if not candidates:
        return []

    candidate_set = set(candidates)
    stats: dict[str, dict[str, object]] = {
        cand: {"skipped": 0, "failed": 0, "passed": 0, "reasons": []}
        for cand in candidates
    }

    for tree in trees:
        for testcase, suite_file in _walk_testcases(tree.getroot()):
            matched = _resolve_testcase_file(
                testcase,
                suite_file,
                candidates,
                candidate_set,
                repo_dir,
            )
            if matched is None:
                continue
            entry = stats[matched]
            skipped_el = testcase.find("skipped")
            if skipped_el is not None or testcase.attrib.get("status") == "skipped":
                entry["skipped"] = int(entry["skipped"]) + 1
                reason = ""
                if skipped_el is not None:
                    message = skipped_el.attrib.get("message", "")
                    if message and message.strip():
                        reason = message.strip()
                    elif skipped_el.text:
                        for line in skipped_el.text.splitlines():
                            if line.strip():
                                reason = line.strip()
                                break
                if reason:
                    reasons = entry["reasons"]
                    assert isinstance(reasons, list)
                    reasons.append(reason[:120])
            elif (
                testcase.find("failure") is not None
                or testcase.find("error") is not None
            ):
                entry["failed"] = int(entry["failed"]) + 1
            else:
                entry["passed"] = int(entry["passed"]) + 1

    violations: list[str] = []
    for cand in candidates:
        entry = stats[cand]
        skipped = int(entry["skipped"])
        passed = int(entry["passed"])
        failed = int(entry["failed"])
        if skipped > 0 and (passed + failed) == 0:
            reasons = entry["reasons"]
            assert isinstance(reasons, list)
            suffix = f" ({'; '.join(reasons[:2])})" if reasons else ""
            violations.append(
                f"{cand}: all {skipped} collected test(s) were skipped "
                f"across JUnit report(s){suffix}"
            )
    return violations
