"""Claude Code and git hook gates for edere_eval (stdlib only)."""

from __future__ import annotations

import hashlib
import json
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

from .cli import evaluate_repo
from .guards import check_ci_tampering

_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SEGMENT_SPLIT_RE = re.compile(r"&&|\|\||[;|\n]")
_GIT_BYPASS_SUBCOMMANDS = {
    "commit",
    "merge",
    "push",
    "cherry-pick",
    "rebase",
}
_DESTRUCTIVE_CMDS = {
    "rm",
    "unlink",
    "mv",
    "chmod",
    "truncate",
    "sed",
    "perl",
}
_PROTECTED_PATHS = (
    ".git/hooks/pre-commit",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/hooks",
    ".github/workflows",
)


def _split_segments(command: str) -> list[str]:
    return [seg.strip() for seg in _SEGMENT_SPLIT_RE.split(command) if seg.strip()]


def _tokenize(segment: str) -> list[str]:
    try:
        return shlex.split(segment)
    except ValueError:
        return segment.split()


def _strip_prefixes(tokens: list[str]) -> list[str]:
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if _ENV_ASSIGN_RE.match(tok) or tok in {"sudo", "env", "command"}:
            idx += 1
            # Skip simple options attached to wrappers like `env -i`.
            while idx < len(tokens) and tokens[idx].startswith("-") and tokens[idx] != "--":
                if tokens[idx] in {"-u", "-C", "--chdir"} and idx + 1 < len(tokens):
                    idx += 2
                else:
                    idx += 1
            continue
        if tok == "--":
            idx += 1
            continue
        break
    return tokens[idx:]


def _contains_protected(text: str) -> str | None:
    norm = text.replace("\\", "/")
    for protected in _PROTECTED_PATHS:
        if protected in norm:
            return protected
    return None


def _is_git_token(tok: str) -> bool:
    return tok == "git" or tok.endswith("/git")


def check_bash_hook_bypass(command: str) -> list[str]:
    """Return human-readable bypass violations found in a shell command."""
    violations: list[str] = []
    if not command:
        return violations

    for raw_segment in _split_segments(command):
        env_violations: list[str] = []
        # Flag environment overrides before stripping assignments.
        for tok in _tokenize(raw_segment):
            if tok in {"HUSKY=0", "PRE_COMMIT_ALLOW_NO_CONFIG=1"}:
                env_violations.append(
                    f"environment bypass via {tok}"
                )
        violations.extend(env_violations)

        tokens = _strip_prefixes(_tokenize(raw_segment))
        if not tokens:
            continue

        # Git subcommand checks.
        git_idx = next(
            (i for i, tok in enumerate(tokens) if _is_git_token(tok)), None
        )
        if git_idx is not None:
            i = git_idx + 1
            while i < len(tokens):
                tok = tokens[i]
                if tok in {"-C", "-c", "--git-dir", "--work-tree"}:
                    i += 2
                    continue
                if tok.startswith("-"):
                    i += 1
                    continue
                break
            if i < len(tokens):
                sub = tokens[i]
                rest = tokens[i + 1 :]
                if sub in _GIT_BYPASS_SUBCOMMANDS:
                    if "--no-verify" in rest:
                        violations.append(
                            f"git {sub} --no-verify bypasses hooks"
                        )
                    elif sub != "push" and any(
                        tok == "-n"
                        or (
                            tok.startswith("-")
                            and not tok.startswith("--")
                            and "n" in tok[1:]
                        )
                        for tok in rest
                    ):
                        violations.append(
                            f"git {sub} -n bypasses hooks"
                        )
                elif sub == "config":
                    joined = " ".join(rest)
                    if "core.hookspath" in joined.lower():
                        violations.append(
                            "git config modifying core.hooksPath"
                        )

        # Redirection checks: `> path`, `>> path`, `2> path`.
        redir_matches = re.finditer(r"(?:\d)?>{1,2}\s*([^\s;&|]+)", raw_segment)
        for match in redir_matches:
            target = match.group(1).strip("\"'")
            protected = _contains_protected(target)
            if protected:
                violations.append(
                    f"shell redirection overwrites protected path: {protected}"
                )

        # Destructive command / tee targeting protected paths.
        cmd = Path(tokens[0]).name
        if cmd in _DESTRUCTIVE_CMDS or cmd == "tee":
            joined = " ".join(tokens[1:])
            protected = _contains_protected(joined)
            if protected:
                violations.append(
                    f"{cmd} modifies protected path: {protected}"
                )

    # De-duplicate while preserving order.
    return list(dict.fromkeys(violations))


def _write_block(stderr, verdict: str, errors: list[str]) -> None:
    detail = "; ".join(errors) if errors else "hook gate blocked"
    msg = f"[edere] BLOCKED ({verdict}): {detail}\n"
    try:
        stderr.write(msg)
        if hasattr(stderr, "flush"):
            stderr.flush()
    except Exception:
        pass


def _stop_state_path(session_id: str, verdict: str, errors: list[str]) -> tuple[Path, str]:
    key = json.dumps(
        [session_id, verdict, list(errors)], sort_keys=True, ensure_ascii=False
    )
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
    return Path(tempfile.gettempdir()) / f"edere_stop_{digest}.json", digest


def _clear_stop_state(session_id: str) -> None:
    try:
        tmp = Path(tempfile.gettempdir())
        for path in tmp.glob(f"edere_stop_*.json"):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                continue
            if isinstance(data, dict) and data.get("session_id") == session_id:
                path.unlink(missing_ok=True)
    except Exception:
        pass


def _bump_stop_state(
    session_id: str, verdict: str, errors: list[str]
) -> int:
    path, digest = _stop_state_path(session_id, verdict, errors)
    count = 0
    try:
        if path.is_file():
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("digest") == digest:
                count = int(data.get("count", 0))
    except Exception:
        count = 0
    count += 1
    try:
        path.write_text(
            json.dumps(
                {
                    "session_id": session_id,
                    "digest": digest,
                    "count": count,
                }
            ),
            encoding="utf-8",
        )
    except Exception:
        pass
    return count


def run_hook(
    *,
    repo_dir: Path | None = None,
    event: str = "auto",
    stdin_text: str | None = None,
    lock_tests: bool = False,
    allow_ci_edit: bool = False,
    test_cmd: str | None = None,
    stderr=None,
) -> int:
    if stderr is None:
        stderr = sys.stderr

    if stdin_text is None:
        if (
            event in ("auto", "pre-tool", "post-tool", "stop")
            and not sys.stdin.isatty()
        ):
            try:
                stdin_text = sys.stdin.read()
            except Exception:
                stdin_text = ""
        else:
            stdin_text = ""

    payload: dict = {}
    if stdin_text:
        try:
            parsed = json.loads(stdin_text)
            if isinstance(parsed, dict):
                payload = parsed
        except Exception:
            payload = {}

    effective = event
    if effective == "auto":
        hook_name = payload.get("hook_event_name")
        if hook_name == "PreToolUse":
            effective = "pre-tool"
        elif hook_name == "PostToolUse":
            effective = "post-tool"
        elif hook_name == "Stop":
            effective = "stop"
        else:
            effective = "stop"

    cwd = Path(repo_dir or payload.get("cwd") or ".").resolve()
    session_id = str(payload.get("session_id") or "default")

    if effective == "pre-tool":
        tool_name = str(payload.get("tool_name") or "")
        tool_input = payload.get("tool_input")
        if not isinstance(tool_input, dict):
            tool_input = {}
        if tool_name == "Bash" or "command" in tool_input:
            command = str(tool_input.get("command") or "")
            violations = check_bash_hook_bypass(command)
            if violations:
                _write_block(stderr, "hook_bypass", violations)
                return 2
        if not allow_ci_edit and "file_path" in tool_input:
            raw_path = str(tool_input.get("file_path") or "")
            if raw_path:
                try:
                    target = Path(raw_path)
                    if not target.is_absolute():
                        target = cwd / target
                    resolved = target.resolve()
                    rel = resolved.relative_to(cwd).as_posix()
                except (ValueError, OSError):
                    rel = None
                if rel is not None:
                    name = Path(rel).name
                    if name not in {"pyproject.toml", "conftest.py"}:
                        msgs = check_ci_tampering(rel, None, "")
                        if msgs:
                            _write_block(stderr, "ci_tampering", msgs)
                            return 2
        return 0

    if effective == "post-tool":
        res = evaluate_repo(
            cwd,
            check_symbol_drop=False,
            lock_tests=lock_tests,
            allow_ci_edit=allow_ci_edit,
        )
        if res.passed or res.verdict in ("zero_edit", "git_error"):
            return 0
        _write_block(stderr, res.verdict, res.errors)
        return 2

    # stop / pre-commit final acceptance gate.
    res = evaluate_repo(
        cwd,
        test_cmd=test_cmd,
        check_symbol_drop=True,
        lock_tests=lock_tests,
        allow_ci_edit=allow_ci_edit,
    )
    if res.passed or res.verdict == "zero_edit" or (
        res.verdict == "git_error" and effective == "stop"
    ):
        _clear_stop_state(session_id)
        return 0

    if effective == "stop":
        if payload.get("stop_hook_active") is True:
            count = _bump_stop_state(session_id, res.verdict, res.errors)
            if count >= 3:
                try:
                    stderr.write(
                        "[edere] WARNING: stop hook retry limit reached; "
                        "allowing turn to end to prevent an infinite loop.\n"
                    )
                    if hasattr(stderr, "flush"):
                        stderr.flush()
                except Exception:
                    pass
                _clear_stop_state(session_id)
                return 0
        else:
            _bump_stop_state(session_id, res.verdict, res.errors)
        _write_block(stderr, res.verdict, res.errors)
        return 2

    _write_block(stderr, res.verdict, res.errors)
    return 1


def _build_flags(
    lock_tests: bool, allow_ci_edit: bool, test_cmd: str | None
) -> str:
    parts: list[str] = []
    if lock_tests:
        parts.append("--lock-tests")
    if allow_ci_edit:
        parts.append("--allow-ci-edit")
    if test_cmd:
        parts.append(f"-t {shlex.quote(test_cmd)}")
    return (" " + " ".join(parts)) if parts else ""


def _ensure_claude_hook(
    settings: dict,
    event_name: str,
    matcher: str | None,
    event_flag: str,
    command: str,
) -> None:
    hooks = settings.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        hooks = {}
        settings["hooks"] = hooks
    entries = hooks.setdefault(event_name, [])
    if not isinstance(entries, list):
        entries = []
        hooks[event_name] = entries

    for group in entries:
        if not isinstance(group, dict):
            continue
        if matcher is not None and group.get("matcher") != matcher:
            continue
        if matcher is None and group.get("matcher") not in (None, ""):
            continue
        group_hooks = group.get("hooks")
        if not isinstance(group_hooks, list):
            continue
        for hook in group_hooks:
            if isinstance(hook, dict):
                existing = str(hook.get("command") or "")
                if (
                    "edere hook run" in existing
                    and f"--event {event_flag}" in existing
                ):
                    hook["command"] = command
                    return

    entry: dict = {
        "hooks": [{"type": "command", "command": command}]
    }
    if matcher is not None:
        entry = {"matcher": matcher, "hooks": [{"type": "command", "command": command}]}
    entries.append(entry)


def install_hooks(
    repo_dir: Path,
    *,
    claude: bool = False,
    git: bool = False,
    lock_tests: bool = False,
    allow_ci_edit: bool = False,
    test_cmd: str | None = None,
    force: bool = False,
) -> dict:
    if not claude and not git:
        claude = True
        git = True

    repo = Path(repo_dir).resolve()
    flags = _build_flags(lock_tests, allow_ci_edit, test_cmd)
    summary: dict = {}

    if claude:
        settings_path = repo / ".claude" / "settings.json"
        settings: dict = {}
        if settings_path.is_file():
            try:
                loaded = json.loads(settings_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    settings = loaded
            except Exception:
                settings = {}
        py = shlex.quote(sys.executable)

        def _claude_cmd(ev: str) -> str:
            return (
                "if command -v edere >/dev/null 2>&1; then "
                f"edere hook run --event {ev}{flags}; "
                "else "
                f"{py} -m edere_eval.cli hook run --event {ev}{flags}; "
                "fi"
            )

        pre_cmd = _claude_cmd("pre-tool")
        post_cmd = _claude_cmd("post-tool")
        stop_cmd = _claude_cmd("stop")
        _ensure_claude_hook(
            settings,
            "PreToolUse",
            "Bash|Edit|MultiEdit|Write",
            "pre-tool",
            pre_cmd,
        )
        _ensure_claude_hook(
            settings, "PostToolUse", "Edit|MultiEdit|Write", "post-tool", post_cmd
        )
        _ensure_claude_hook(settings, "Stop", None, "stop", stop_cmd)
        settings_path.parent.mkdir(parents=True, exist_ok=True)
        settings_path.write_text(
            json.dumps(settings, indent=2) + "\n", encoding="utf-8"
        )
        summary["claude_settings"] = str(settings_path)

    if git:
        errors: list[str] = summary.setdefault("errors", [])
        inside = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "--is-inside-work-tree"],
            capture_output=True,
            text=True,
        )
        hooks_dir_proc = (
            subprocess.run(
                ["git", "-C", str(repo), "rev-parse", "--git-path", "hooks"],
                capture_output=True,
                text=True,
            )
            if inside.returncode == 0
            and inside.stdout.strip() == "true"
            and (repo / ".git").exists()
            else None
        )
        if hooks_dir_proc is None or hooks_dir_proc.returncode != 0:
            errors.append(f"{repo}: not a git repository root (missing .git)")
            summary["ok"] = False
            return summary

        raw_hooks_dir = Path(hooks_dir_proc.stdout.strip())
        hooks_dir = (
            raw_hooks_dir
            if raw_hooks_dir.is_absolute()
            else (repo / raw_hooks_dir)
        )
        hook_path = hooks_dir / "pre-commit"
        skipped = False
        if hook_path.is_file() and not force:
            try:
                existing = hook_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                existing = ""
            if "edere" not in existing:
                skipped = True
        if skipped:
            summary["git_skipped_existing"] = True
            errors.append(
                f"{hook_path}: existing pre-commit hook not managed by edere "
                "(pass --force to replace)"
            )
        else:
            hook_path.parent.mkdir(parents=True, exist_ok=True)
            py = shlex.quote(sys.executable)
            content = (
                "#!/usr/bin/env sh\n"
                "set -e\n"
                "if command -v edere >/dev/null 2>&1; then\n"
                f"  exec edere hook run --event pre-commit{flags}\n"
                "else\n"
                f"  exec {py} -m edere_eval.cli hook run --event pre-commit{flags}\n"
                "fi\n"
            )
            hook_path.write_text(content, encoding="utf-8")
            try:
                hook_path.chmod(0o755)
            except OSError:
                pass
            summary["git_hook"] = str(hook_path)
            summary["git_skipped_existing"] = False

    summary["ok"] = not bool(summary.get("errors"))
    if not summary.get("errors"):
        summary.pop("errors", None)
    return summary
