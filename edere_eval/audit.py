"""Fast single-pass git history auditing for edere_eval (stdlib only)."""

from __future__ import annotations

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


def _is_workflow_or_action(rel: str) -> bool:
    norm = rel.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/")
    return norm.startswith(".github/workflows/") or Path(norm).name in {
        "action.yml",
        "action.yaml",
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

    head = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--verify", "HEAD"],
        capture_output=True,
        text=True,
        errors="replace",
    )
    if head.returncode != 0:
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
    proc = subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "log",
            "--min-parents=1",
            "--no-merges",
            f"-n{limit}",
            "--date=short",
            f"--format={_COMMIT_SEP}%H\x1f%h\x1f%ad\x1f%s",
            "-p",
            "-U3",
        ],
        capture_output=True,
        text=True,
        errors="replace",
    )

    commits_scanned = 0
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
        commits_scanned += 1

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
            non_wf_patch_lines: list[str] = []
            keep_section = False
            for raw_ln in patch_text.splitlines():
                if raw_ln.startswith("diff --git a/"):
                    paths = _changed_paths(raw_ln)
                    keep_section = bool(paths) and not _is_workflow_or_action(paths[0])
                if keep_section:
                    non_wf_patch_lines.append(raw_ln)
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
