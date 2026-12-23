"""Quiet, cached PyPI update notification for interactive CLI runs."""

from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.request
from pathlib import Path

_TTL_SECONDS = 86400.0
_TRUE_VALUES = {"1", "true", "yes", "on"}


def parse_version_tuple(version: str) -> tuple[int, ...]:
    """Extract leading dot-separated integer segments from a version string."""
    cleaned = str(version or "").strip()
    if cleaned[:1] in {"v", "V"}:
        cleaned = cleaned[1:]
    match = re.match(r"^(\d+(?:\.\d+)*)", cleaned)
    if not match:
        return ()
    return tuple(int(part) for part in match.group(1).split("."))


def _write_cache(cache_path: Path, checked_at: float, latest: str) -> None:
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(
            json.dumps({"checked_at": checked_at, "latest_version": latest}),
            encoding="utf-8",
        )
    except Exception:
        pass


def maybe_notify_pypi_update(
    *,
    current_version: str | None = None,
    stderr=None,
    env: dict[str, str] | None = None,
    cache_path: Path | None = None,
    index_url: str = "https://pypi.org/pypi/edere-eval/json",
    ttl_seconds: float = _TTL_SECONDS,
    timeout_seconds: float = 0.4,
    require_tty: bool = True,
    now: float | None = None,
) -> str | None:
    """Check PyPI at most once per TTL and print a quiet upgrade hint."""
    if current_version is None:
        from . import __version__

        current_version = __version__

    if stderr is None:
        stderr = sys.stderr

    explicit_env = env is not None
    eff_env = os.environ if env is None else env
    ts = time.time() if now is None else now

    if str(eff_env.get("EDERE_NO_UPDATE_CHECK") or "").strip().lower() in _TRUE_VALUES:
        return None
    if str(eff_env.get("CI") or "").strip().lower() in {"1", "true"}:
        return None
    if str(eff_env.get("GITHUB_ACTIONS") or "").strip().lower() == "true":
        return None
    if not explicit_env and eff_env.get("PYTEST_CURRENT_TEST"):
        return None
    if require_tty and (
        not hasattr(stderr, "isatty") or not stderr.isatty()
    ):
        return None

    if cache_path is None:
        cache_root = eff_env.get("XDG_CACHE_HOME") or (Path.home() / ".cache")
        cache_path = Path(cache_root) / "edere" / "version_check.json"

    if cache_path.is_file():
        try:
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
            if isinstance(cached, dict):
                checked_at = cached.get("checked_at")
                if isinstance(checked_at, (int, float)) and (
                    (ts - float(checked_at)) < ttl_seconds
                ):
                    return None
        except Exception:
            pass

    try:
        request = urllib.request.Request(
            index_url,
            headers={
                "Accept": "application/json",
                "User-Agent": f"edere-eval/{current_version}",
            },
        )
        with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
            data = json.loads(response.read().decode("utf-8"))
        latest = str(((data.get("info") or {}).get("version")) or "").strip()
    except Exception:
        _write_cache(cache_path, ts, str(current_version))
        return None

    _write_cache(cache_path, ts, latest)
    if parse_version_tuple(latest) > parse_version_tuple(str(current_version)):
        stderr.write(
            f"[edere] update available: {current_version} -> {latest} "
            "(upgrade: uv tool upgrade edere-eval | pip install -U edere-eval)\n"
        )
        return latest
    return None
