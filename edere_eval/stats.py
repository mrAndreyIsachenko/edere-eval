"""Local-only blocked-event statistics (no network imports)."""
from __future__ import annotations

import json
import subprocess
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from collections.abc import Sequence


def resolve_git_common_dir(repo_dir: Path) -> Path | None:
    repo = Path(repo_dir)
    try:
        result = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "--git-common-dir"],
            capture_output=True,
            text=True,
        )
    except OSError:
        return None
    if result.returncode != 0 or not result.stdout.strip():
        return None
    if not (repo / ".git").exists():
        try:
            check = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", "--is-inside-work-tree"],
                capture_output=True,
                text=True,
            )
        except OSError:
            return None
        if check.returncode != 0 or check.stdout.strip() != "true":
            return None
    common = Path(result.stdout.strip())
    if not common.is_absolute():
        common = repo.resolve() / common
    return common.resolve()


def stats_log_path(repo_dir: Path) -> Path | None:
    common = resolve_git_common_dir(repo_dir)
    return common / "edere" / "blocked.jsonl" if common is not None else None


def record_blocked_event(
    repo_dir: Path,
    *,
    event: str,
    verdict: str,
    changed_files: Sequence[str] | None = None,
    client: str = "claude",
    details: Sequence[str] | None = None,
    now: float | None = None,
) -> Path | None:
    log_path = stats_log_path(repo_dir)
    if log_path is None:
        return None
    ts = float(now if now is not None else time.time())
    entry = {
        "ts": round(ts, 3),
        "iso": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(),
        "client": str(client),
        "event": str(event),
        "verdict": str(verdict),
        "files": list(changed_files or []),
        "detail": str(details[0]) if details else "",
    }
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, separators=(",", ":")) + "\n")
    except OSError:
        return None
    return log_path


def _ordered(counter: Counter) -> dict[str, int]:
    return dict(sorted(counter.items(), key=lambda item: (-item[1], item[0])))


def read_stats(repo_dir: Path, *, days: float = 30.0, now: float | None = None) -> dict:
    log_path = stats_log_path(repo_dir)
    cutoff = (now if now is not None else time.time()) - days * 86400.0 if days > 0 else None
    verdicts: Counter = Counter()
    events: Counter = Counter()
    clients: Counter = Counter()
    files: Counter = Counter()
    total = 0
    if log_path is not None and log_path.is_file():
        try:
            lines = log_path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError):
            lines = []
        for line in lines:
            try:
                entry = json.loads(line)
                ts = float(entry.get("ts"))
            except (ValueError, TypeError, json.JSONDecodeError):
                continue
            if cutoff is not None and ts < cutoff:
                continue
            total += 1
            verdicts[str(entry.get("verdict", ""))] += 1
            events[str(entry.get("event", ""))] += 1
            clients[str(entry.get("client", ""))] += 1
            for path in entry.get("files") or []:
                files[str(path)] += 1
    top_files = dict(sorted(files.items(), key=lambda item: (-item[1], item[0]))[:5])
    return {
        "repo": str(Path(repo_dir).resolve()),
        "days": days,
        "total_blocked": total,
        "by_verdict": _ordered(verdicts),
        "by_event": _ordered(events),
        "by_client": _ordered(clients),
        "top_files": top_files,
        "log_path": str(log_path) if log_path else None,
    }


def format_stats_human(report: dict) -> str:
    total = report["total_blocked"]
    days = int(report["days"])
    if total == 0:
        return f"edere [STATS] 0 agent breakages intercepted in the last {days} day(s)."
    lines = [f"edere [STATS] {total} agent breakage(s) intercepted in the last {days} day(s):"]
    for verdict, count in report["by_verdict"].items():
        lines.append(f"  - {verdict}: {count}")
    lines.append(
        "  -> Local hooks guard this machine; protect main & cloud PRs with "
        "https://github.com/apps/edere-guard"
    )
    return "\n".join(lines)
