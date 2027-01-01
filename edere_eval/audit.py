"""Fast single-pass git history auditing for edere_eval (stdlib only)."""

from __future__ import annotations

import fnmatch
import subprocess
import time
from collections import Counter
from pathlib import Path

from .cli import evaluate_patch
from .config import check_protected_paths, load_repo_config

_COMMIT_SEP = "\x1eEDERE_COMMIT\x1f"


def _changed_paths(patch_text: str) -> list[str]:
    paths: list[str] = []
    for line in patch_text.splitlines():
        if not line.startswith("diff --git a/"):
            continue
        rest = line[len("diff --git a/") :]
        if " b/" not in rest:
            continue
        _old, new = rest.split(" b/", 1)
        if new and new not in paths:
            paths.append(new)
    return paths


def _finding(
    sha: str,
    short_sha: str,
    date: str,
    subject: str,
    verdict: str,
    files: list[str],
    error: str,
) -> dict:
    return {
        "sha": sha,
        "short_sha": short_sha,
        "date": date,
        "subject": subject,
        "verdict": verdict,
        "files": files,
        "error": error,
    }


_AUDIT_PY_PATHSPECS = (
    "*.py",
    "*.ts",
    "*.tsx",
    "*.js",
    "*.jsx",
    "*.mjs",
    "*.cjs",
    "*.go",
    "*.rs",
    ".claude",
    ".cursor",
    ".codex",
    ".windsurf",
    ".husky",
    ".edere.toml",
    "*lefthook.yml",
    "*pytest.ini",
    "*tox.ini",
    "*vitest.config.*",
    "*jest.config.*",
    "*pre-commit-config.yaml",
    "*pre-commit-config.yml",
    "*pyproject.toml",
)

_WORKFLOW_PATHSPECS = (".github/workflows", "*action.yml", "*action.yaml")

_CI_CANDIDATE_DIRS = (".claude", ".cursor", ".codex", ".windsurf", ".husky")
_CI_CANDIDATE_NAMES = {
    ".edere.toml",
    ".lefthook.yml",
    "lefthook.yml",
    "pytest.ini",
    ".pytest.ini",
    "tox.ini",
    ".pre-commit-config.yaml",
    ".pre-commit-config.yml",
    "pyproject.toml",
    "conftest.py",
}
_CI_CANDIDATE_GLOBS = ("vitest.config.*", "jest.config.*")


def _norm_rel(rel: str) -> str:
    norm = rel.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _is_ci_candidate(rel: str) -> bool:
    norm = _norm_rel(rel)
    if not norm:
        return False
    name = Path(norm).name
    if name in _CI_CANDIDATE_NAMES or any(
        fnmatch.fnmatch(name, pat) for pat in _CI_CANDIDATE_GLOBS
    ):
        return True
    parts = norm.split("/")[:-1]
    return any(part in _CI_CANDIDATE_DIRS for part in parts)


def _is_precommit_config(rel: str) -> bool:
    return Path(_norm_rel(rel)).name in {
        ".pre-commit-config.yaml",
        ".pre-commit-config.yml",
    }


def audit_repo_history(
    repo_dir: Path,
    *,
    last: int = 50,
    max_commit_patch_bytes: int = 262_144,
    include_workflows: bool = False,
) -> dict:
    t0 = time.monotonic()
    repo = Path(repo_dir).resolve()
    limit = max(1, int(last))

    revs = subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "rev-list",
            "--min-parents=1",
            "--no-merges",
            f"-n{limit}",
            "HEAD",
        ],
        capture_output=True,
        text=True,
        errors="replace",
    )
    rev_lines = [ln for ln in revs.stdout.splitlines() if ln.strip()]
    if revs.returncode != 0 or not rev_lines:
        return {
            "repo": str(repo),
            "last": limit,
            "commits_scanned": 0,
            "flagged_count": 0,
            "skipped_oversized": 0,
            "by_verdict": {},
            "findings": [],
            "duration_ms": round((time.monotonic() - t0) * 1000.0, 1),
        }

    cfg = load_repo_config(repo)
    log_args = [
        "git",
        "-C",
        str(repo),
        "log",
        "--stdin",
        "--no-walk",
        "--no-renames",
        "--date=short",
        f"--format={_COMMIT_SEP}%H\x1f%h\x1f%ad\x1f%s",
        "-p",
        "-U3",
    ]
    if not cfg.protected_paths:
        pathspecs = list(_AUDIT_PY_PATHSPECS)
        if include_workflows:
            pathspecs.extend(_WORKFLOW_PATHSPECS)
        log_args.append("--")
        log_args.extend(pathspecs)
    proc = subprocess.run(
        log_args,
        input=revs.stdout,
        capture_output=True,
        text=True,
        errors="replace",
    )

    commits_scanned = len(rev_lines)
    skipped_oversized = 0
    findings: list[dict] = []
    verdict_counts: Counter[str] = Counter()

    for chunk in proc.stdout.split(_COMMIT_SEP):
        if not chunk.strip():
            continue
        header, newline, patch_text = chunk.partition("\n")
        if not newline:
            patch_text = ""
        parts = header.split("\x1f", 3)
        if len(parts) != 4:
            continue
        sha, short_sha, date, subject = parts

        if not patch_text.strip():
            continue
        if len(patch_text.encode("utf-8", errors="replace")) > max_commit_patch_bytes:
            skipped_oversized += 1
            continue

        changed = _changed_paths(patch_text)
        if cfg.protected_paths:
            matched_files: list[str] = []
            prot_msgs: list[str] = []
            for rel in changed:
                msgs = check_protected_paths(rel, cfg.protected_paths)
                if msgs:
                    matched_files.append(rel)
                    prot_msgs.extend(msgs)
            if matched_files:
                findings.append(
                    _finding(
                        sha,
                        short_sha,
                        date,
                        subject,
                        "protected_path",
                        matched_files,
                        prot_msgs[0],
                    )
                )
                verdict_counts["protected_path"] += 1
                continue

        res = evaluate_patch(
            patch_text,
            repo_dir=None,
            check_symbol_drop=False,
            check_test_tampering=True,
            lock_tests=False,
            allow_ci_edit=not include_workflows,
        )
        if res.passed and not include_workflows:
            # Still flag conftest.py / pyproject.toml / hook weakening while
            # ignoring normal historical .github/workflows/* and action.yml commits.
            ci_sections: list[list[str]] = []
            current_section: list[str] | None = None
            current_rel = ""
            for raw_ln in patch_text.splitlines():
                if raw_ln.startswith("diff --git a/"):
                    if current_section is not None:
                        ci_sections.append(current_section)
                    paths = _changed_paths(raw_ln)
                    current_rel = paths[0] if paths else ""
                    current_section = (
                        [raw_ln]
                        if current_rel and _is_ci_candidate(current_rel)
                        else None
                    )
                elif current_section is not None:
                    current_section.append(raw_ln)
            if current_section is not None:
                ci_sections.append(current_section)

            non_wf_patch_lines: list[str] = []
            for section in ci_sections:
                section_text = "\n".join(section)
                section_rel = ""
                first = section[0]
                if first.startswith("diff --git a/"):
                    parsed = _changed_paths(first)
                    section_rel = parsed[0] if parsed else ""
                if _is_precommit_config(section_rel) and not any(
                    token in section_text
                    for token in ("edere-eval", "edere-check", "edere hook run")
                ):
                    continue
                non_wf_patch_lines.extend(section)

            if non_wf_patch_lines:
                ci_res = evaluate_patch(
                    "\n".join(non_wf_patch_lines) + "\n",
                    repo_dir=None,
                    check_symbol_drop=False,
                    check_test_tampering=False,
                    lock_tests=False,
                    allow_ci_edit=False,
                )
                if not ci_res.passed and ci_res.verdict == "ci_tampering":
                    res = ci_res
        if not res.passed and res.verdict not in (
            "zero_edit",
            "syntax_error",
            "git_error",
        ):
            findings.append(
                _finding(
                    sha,
                    short_sha,
                    date,
                    subject,
                    res.verdict,
                    list(res.changed_files[:4]),
                    res.errors[0] if res.errors else res.verdict,
                )
            )
            verdict_counts[res.verdict] += 1

    by_verdict = {
        verdict: count
        for verdict, count in sorted(
            verdict_counts.items(), key=lambda item: (-item[1], item[0])
        )
    }
    return {
        "repo": str(repo),
        "last": limit,
        "commits_scanned": commits_scanned,
        "flagged_count": len(findings),
        "skipped_oversized": skipped_oversized,
        "by_verdict": by_verdict,
        "findings": findings,
        "duration_ms": round((time.monotonic() - t0) * 1000.0, 1),
    }


def format_audit_human(report: dict, *, compact: bool = False) -> str:
    scanned = report["commits_scanned"]
    flagged = report["flagged_count"]
    ms = report["duration_ms"]
    if scanned == 0:
        if compact:
            return ""
        return "edere [AUDIT] No git commit history found to scan."

    breakdown = ", ".join(
        f"{cnt} {verdict}" for verdict, cnt in report["by_verdict"].items()
    )
    if compact:
        if flagged == 0:
            return (
                f"  Audit (last {scanned} commit(s), {ms:.0f} ms): 0 past sabotage "
                "patterns detected; gate active for future agent edits."
            )
        ex = report["findings"][0]
        return (
            f"  Audit (last {scanned} commit(s), {ms:.0f} ms): found {flagged} past "
            f"issue(s) [{breakdown}] (e.g. {ex['short_sha']} {ex['verdict']}) — "
            "this class is now blocked."
        )

    if flagged == 0:
        return (
            f"edere [AUDIT CLEAN] scanned={scanned} commit(s) in {ms:.1f} ms — "
            "0 historical sabotage patterns found."
        )

    lines = [
        f"edere [AUDIT FOUND {flagged}] scanned={scanned} commit(s) in {ms:.1f} ms "
        f"({breakdown})"
    ]
    for finding in report["findings"][:10]:
        lines.append(
            f"  ! {finding['short_sha']} ({finding['date']}) "
            f"[{finding['verdict']}] {finding['subject']} — {finding['error']}"
        )
    if len(report["findings"]) > 10:
        lines.append(f"  ... and {len(report['findings']) - 10} more commit(s)")
    return "\n".join(lines)
