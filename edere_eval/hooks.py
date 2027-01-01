"""Claude Code and git hook gates for edere_eval (stdlib only)."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .cli import _is_test_file, evaluate_repo
from .config import check_protected_paths, load_repo_config
from .guards import _module_functions, _signature, check_ci_tampering
from .polyglot import (
    _go_exports,
    _js_exports,
    _rust_exports,
    _ts_exported_functions,
    is_polyglot_test_file,
    strip_comments_and_strings,
)
from .stats import record_blocked_event, resolve_git_common_dir

MANAGED_START = "# >>> edere-eval >>>"
MANAGED_END = "# <<< edere-eval <<<"
BADGE_MARKDOWN = (
    "[![agent gate: edere](https://img.shields.io/badge/agent_gate-edere-2ea44f)]"
    "(https://github.com/mrAndreyIsachenko/edere-eval)"
)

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
    "cp",
    "ln",
    "install",
    "dd",
}
_PROTECTED_PATHS = (
    ".git/hooks/pre-commit",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/hooks",
    ".github/workflows",
    ".cursor/hooks.json",
    ".codex/hooks.json",
    ".codex/config.toml",
    ".windsurf/hooks.json",
    ".husky/pre-commit",
    ".pre-commit-config.yaml",
    ".pre-commit-config.yml",
    ".edere.toml",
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
            if tok in {
                "HUSKY=0",
                "HUSKY_SKIP_HOOKS=1",
                "LEFTHOOK=0",
                "OVERCOMMIT_DISABLE=1",
                "PRE_COMMIT_ALLOW_NO_CONFIG=1",
            }:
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
                if tok == "-c":
                    arg = tokens[i + 1] if i + 1 < len(tokens) else ""
                    if "core.hookspath" in arg.lower():
                        violations.append("git -c core.hooksPath bypasses hooks")
                    i += 2
                    continue
                if tok.startswith("-c") and len(tok) > 2:
                    if "core.hookspath" in tok[2:].lower():
                        violations.append("git -c core.hooksPath bypasses hooks")
                    i += 1
                    continue
                if tok == "--config-env":
                    arg = tokens[i + 1] if i + 1 < len(tokens) else ""
                    if "core.hookspath" in arg.lower():
                        violations.append("git -c core.hooksPath bypasses hooks")
                    i += 2
                    continue
                if tok.startswith("--config-env="):
                    if "core.hookspath" in tok.split("=", 1)[1].lower():
                        violations.append("git -c core.hooksPath bypasses hooks")
                    i += 1
                    continue
                if tok in {"-C", "--git-dir", "--work-tree"}:
                    i += 2
                    continue
                if (
                    tok.startswith("--git-dir=")
                    or tok.startswith("--work-tree=")
                    or (tok.startswith("-C") and len(tok) > 2)
                ):
                    i += 1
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
        if cmd in {"python", "python3", "node", "ruby", "sh", "bash", "zsh"}:
            rest = tokens[1:]
            if "-c" in rest or "-e" in rest:
                protected = _contains_protected(" ".join(rest))
                if protected:
                    violations.append(
                        f"{cmd} inline script modifies protected path: {protected}"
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
        for path in tmp.glob("edere_stop_*.json"):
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


_HINT_CODE_SUFFIXES = frozenset(
    {".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".rs"}
)


def collect_file_caller_hint(
    repo: Path,
    rel: str,
    *,
    max_callers: int = 5,
    max_chars: int = 300,
    timeout_s: float = 0.08,
) -> str:
    rel = rel.replace("\\", "/").lstrip("./")
    if not rel:
        return ""
    if _is_test_file(rel) or is_polyglot_test_file(rel):
        return ""
    suffix = Path(rel).suffix.lower()
    if suffix not in _HINT_CODE_SUFFIXES:
        return ""
    try:
        src = (repo / rel).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    symbols: list[str] = []
    if suffix == ".py":
        try:
            tree = ast.parse(src)
        except SyntaxError:
            tree = None
        if tree is not None:
            for node in tree.body:
                if isinstance(
                    node,
                    (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef),
                ):
                    if (
                        len(node.name) >= 3
                        and not node.name.startswith("_")
                        and node.name != "main"
                    ):
                        symbols.append(node.name)
    else:
        lang = (
            "js"
            if suffix in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
            else ("go" if suffix == ".go" else "rust")
        )
        stripped = strip_comments_and_strings(src, lang)
        if lang == "js":
            names = _js_exports(stripped)
        elif lang == "go":
            names = _go_exports(stripped)
        else:
            names = _rust_exports(stripped)
        symbols = [
            n
            for n in sorted(names)
            if len(n) >= 3 and not n.startswith("_") and n != "main"
        ]
    symbols = symbols[:8]
    if not symbols:
        return ""
    grep_args = ["git", "-C", str(repo), "grep", "-Flw"]
    for sym in symbols:
        grep_args.extend(["-e", sym])
    try:
        proc = subprocess.run(
            grep_args,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if proc.returncode not in (0, 1):
        return ""
    rel_norm = rel.lstrip("./")
    matched: list[str] = []
    seen: set[str] = set()
    for line in proc.stdout.splitlines():
        path = line.strip()
        if not path:
            continue
        path = path.replace("\\", "/")
        if path.startswith("./"):
            path = path[2:]
        if path == rel_norm or path in seen:
            continue
        if Path(path).suffix.lower() not in _HINT_CODE_SUFFIXES:
            continue
        seen.add(path)
        matched.append(path)
    if not matched:
        return ""
    total = len(matched)
    shown = matched[:max_callers]
    more = f" (+{total - len(shown)} more)" if total > len(shown) else ""
    sym_csv = ", ".join(symbols)
    shown_csv = ", ".join(shown)
    hint = (
        f"[edere] Public symbols in {rel} ({sym_csv}) are referenced in "
        f"{total} file(s): {shown_csv}{more}. Keep caller arguments compatible."
    )
    if len(hint) > max_chars:
        if max_chars <= 3:
            hint = hint[:max_chars]
        else:
            hint = hint[: max_chars - 3] + "..."
    return hint


def _mark_caller_hint_shown(cwd: Path, session_id: str, rel: str) -> bool:
    digest = hashlib.sha256(
        json.dumps([str(cwd), session_id, rel]).encode()
    ).hexdigest()[:16]
    marker = Path(tempfile.gettempdir()) / f"edere_hint_{digest}.flag"
    try:
        if marker.exists():
            return False
        marker.write_text("1", encoding="utf-8")
        return True
    except OSError:
        return False


def _has_public_signature_change(repo: Path, rel: str) -> bool:
    suffix = Path(rel).suffix.lower()
    if suffix != ".py" and suffix not in {".ts", ".tsx", ".js", ".jsx"}:
        return False
    try:
        cur_src = (repo / rel).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), "show", f"HEAD:{rel}"],
            capture_output=True,
            text=True,
            errors="replace",
        )
    except OSError:
        return False
    if proc.returncode != 0:
        return False
    base_src = proc.stdout
    if suffix == ".py":
        base_funcs = _module_functions(base_src)
        cur_funcs = _module_functions(cur_src)
        for name in base_funcs.keys() & cur_funcs.keys():
            if _signature(base_funcs[name]) != _signature(cur_funcs[name]):
                return True
        return False
    try:
        base_funcs = _ts_exported_functions(
            base_src, strip_comments_and_strings(base_src, "js")
        )
        cur_funcs = _ts_exported_functions(
            cur_src, strip_comments_and_strings(cur_src, "js")
        )
    except ValueError:
        return False
    for name in base_funcs.keys() & cur_funcs.keys():
        if base_funcs[name] != cur_funcs[name]:
            return True
    return False


def run_hook(
    *,
    repo_dir: Path | None = None,
    event: str = "auto",
    client: str = "auto",
    stdin_text: str | None = None,
    lock_tests: bool = False,
    allow_ci_edit: bool = False,
    test_cmd: str | None = None,
    stdout=None,
    stderr=None,
) -> int:
    if stdout is None:
        stdout = sys.stdout
    if stderr is None:
        stderr = sys.stderr

    if stdin_text is None:
        if (
            event in ("auto", "pre-tool", "post-tool", "stop", "pre-commit")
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

    effective_client = client
    if client == "auto":
        if "agent_action_name" in payload or "tool_info" in payload:
            effective_client = "windsurf"
        elif (
            payload.get("hook_event_name")
            in {"beforeShellExecution", "afterFileEdit", "stop"}
            or "workspace_roots" in payload
            or "loop_count" in payload
        ):
            effective_client = "cursor"
        else:
            effective_client = "claude"

    effective = event
    if effective == "auto":
        hook_name = str(
            payload.get("hook_event_name")
            or payload.get("agent_action_name")
            or ""
        )
        tool_info = payload.get("tool_info")
        if (
            hook_name
            in {
                "PreToolUse",
                "beforeShellExecution",
                "pre_run_command",
                "pre_write_code",
                "run_command",
                "write_code",
            }
            or (isinstance(tool_info, dict) and "command_line" in tool_info)
        ):
            effective = "pre-tool"
        elif hook_name in {"PostToolUse", "afterFileEdit", "post_write_code"}:
            effective = "post-tool"
        else:
            effective = "stop"

    if repo_dir is not None:
        raw_cwd = repo_dir
    elif payload.get("cwd"):
        raw_cwd = payload.get("cwd")
    elif isinstance(payload.get("tool_info"), dict) and payload["tool_info"].get("cwd"):
        raw_cwd = payload["tool_info"].get("cwd")
    elif isinstance(payload.get("workspace_roots"), list) and payload["workspace_roots"]:
        raw_cwd = payload["workspace_roots"][0]
    else:
        raw_cwd = "."
    cwd = Path(raw_cwd or ".").resolve()
    session_id = str(
        payload.get("session_id")
        or payload.get("conversation_id")
        or "default"
    )

    cfg = load_repo_config(cwd)
    eff_lock_tests = bool(lock_tests or cfg.lock_tests)
    eff_allow_ci = bool(allow_ci_edit or cfg.allow_ci_edit)
    eff_test_cmd = test_cmd if test_cmd is not None else cfg.test_cmd

    def _emit_cursor_json(obj: dict) -> None:
        try:
            stdout.write(json.dumps(obj) + "\n")
            if hasattr(stdout, "flush"):
                stdout.flush()
        except Exception:
            pass

    def _block(
        verdict: str,
        errs: list[str],
        files: list[str] | None = None,
        rc: int = 2,
    ) -> int:
        call_event = "pre-tool" if effective == "pre-tool" else (
            "post-tool" if effective == "post-tool" else effective
        )
        record_blocked_event(
            cwd,
            event=call_event,
            verdict=verdict,
            changed_files=files,
            client=effective_client,
            details=errs,
        )
        _write_block(stderr, verdict, errs)
        if effective_client == "cursor":
            detail = "; ".join(errs) if errs else "hook gate blocked"
            msg = f"[edere] BLOCKED ({verdict}): {detail}"
            if effective == "pre-tool":
                _emit_cursor_json(
                    {
                        "permission": "deny",
                        "user_message": msg,
                        "agent_message": msg,
                    }
                )
                return 2
            if effective == "stop":
                _emit_cursor_json(
                    {
                        "followup_message": (
                            f"{msg}. Fix this issue without weakening tests "
                            "or hook configs."
                        )
                    }
                )
                return 0
        return rc

    if effective == "pre-tool":
        tool_input = payload.get("tool_input")
        if not isinstance(tool_input, dict):
            tool_input = {}
        tool_info = payload.get("tool_info")
        if not isinstance(tool_info, dict):
            tool_info = {}
        command = str(
            tool_input.get("command")
            or payload.get("command")
            or tool_info.get("command_line")
            or ""
        )
        if command:
            violations = check_bash_hook_bypass(command)
            if violations:
                return _block("hook_bypass", violations, rc=2)
        raw_path = str(
            tool_input.get("file_path")
            or payload.get("file_path")
            or tool_info.get("file_path")
            or ""
        )
        rel: str | None = None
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
            prot = check_protected_paths(rel, cfg.protected_paths)
            if prot:
                return _block("protected_path", prot, files=[rel], rc=2)
            if not eff_allow_ci and Path(rel).name not in {
                "pyproject.toml",
                "conftest.py",
            }:
                msgs = check_ci_tampering(rel, None, "")
                if msgs:
                    return _block("ci_tampering", msgs, files=[rel], rc=2)
        if (
            effective_client in {"claude", "codex"}
            and rel is not None
            and not command
        ):
            hint = collect_file_caller_hint(cwd, rel)
            if hint and _mark_caller_hint_shown(cwd, session_id, rel):
                try:
                    stdout.write(
                        json.dumps(
                            {
                                "hookSpecificOutput": {
                                    "hookEventName": "PreToolUse",
                                    "additionalContext": hint,
                                }
                            }
                        )
                        + "\n"
                    )
                    if hasattr(stdout, "flush"):
                        stdout.flush()
                except Exception:
                    pass
                return 0
        if effective_client == "cursor":
            _emit_cursor_json({"permission": "allow"})
        return 0

    if effective == "post-tool":
        res = evaluate_repo(
            cwd,
            check_symbol_drop=False,
            lock_tests=eff_lock_tests,
            allow_ci_edit=eff_allow_ci,
        )
        if res.passed or res.verdict in ("zero_edit", "git_error"):
            if effective_client == "cursor":
                tool_input = payload.get("tool_input")
                if not isinstance(tool_input, dict):
                    tool_input = {}
                raw_path = str(
                    payload.get("file_path")
                    or tool_input.get("file_path")
                    or ""
                )
                rel_cur: str | None = None
                if raw_path:
                    try:
                        target = Path(raw_path)
                        if not target.is_absolute():
                            target = cwd / target
                        rel_cur = target.resolve().relative_to(cwd).as_posix()
                    except (ValueError, OSError):
                        rel_cur = None
                if rel_cur and _has_public_signature_change(cwd, rel_cur):
                    hint = collect_file_caller_hint(cwd, rel_cur)
                    if hint and _mark_caller_hint_shown(cwd, session_id, rel_cur):
                        _emit_cursor_json(
                            {"agent_message": hint, "user_message": hint}
                        )
            return 0
        return _block(res.verdict, res.errors, files=res.changed_files, rc=2)

    # stop / pre-commit final acceptance gate.
    if (
        effective_client == "cursor"
        and effective == "stop"
        and (
            payload.get("status") in ("aborted", "error")
            or int(payload.get("loop_count") or 0) >= 2
        )
    ):
        _emit_cursor_json({})
        return 0

    res = evaluate_repo(
        cwd,
        test_cmd=eff_test_cmd,
        check_symbol_drop=True,
        lock_tests=eff_lock_tests,
        allow_ci_edit=eff_allow_ci,
        staged=(effective == "pre-commit"),
    )
    if res.passed or res.verdict == "zero_edit" or (
        res.verdict == "git_error" and effective == "stop"
    ):
        _clear_stop_state(session_id)
        if effective_client == "cursor" and effective == "stop":
            _emit_cursor_json({})
        return 0

    if effective == "stop" and effective_client != "cursor":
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
        return _block(res.verdict, res.errors, files=res.changed_files, rc=2)

    if effective == "stop" and effective_client == "cursor":
        return _block(res.verdict, res.errors, files=res.changed_files, rc=0)

    return _block(res.verdict, res.errors, files=res.changed_files, rc=1)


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


def _load_json_dict(path: Path) -> dict:
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                return loaded
        except Exception:
            pass
    return {}


def _ensure_flat_hook(
    settings: dict,
    event_name: str,
    event_flag: str,
    entry_obj: dict,
) -> None:
    hooks = settings.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        hooks = {}
        settings["hooks"] = hooks
    entries = hooks.setdefault(event_name, [])
    if not isinstance(entries, list):
        entries = []
        hooks[event_name] = entries
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        command = str(entry.get("command") or "")
        if "edere hook run" in command and f"--event {event_flag}" in command:
            entry.clear()
            entry.update(entry_obj)
            return
    entries.append(entry_obj)


def _maybe_vendor_pyz(repo: Path) -> Path | None:
    src: Path | None = None
    argv0 = Path(sys.argv[0])
    if argv0.suffix == ".pyz" and argv0.is_file():
        src = argv0
    else:
        env_path = os.environ.get("EDERE_PYZ_PATH")
        if env_path:
            candidate = Path(env_path)
            if candidate.suffix == ".pyz" and candidate.is_file():
                src = candidate
    if src is None:
        return None
    try:
        src = src.resolve()
    except OSError:
        pass
    common_dir = resolve_git_common_dir(repo)
    if common_dir is None:
        return None
    dest = common_dir / "edere" / "edere.pyz"
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dest)
        dest.chmod(0o755)
    except OSError:
        return None
    return dest


def install_hooks(
    repo_dir: Path,
    *,
    claude: bool = False,
    cursor: bool = False,
    codex: bool = False,
    windsurf: bool = False,
    git: bool = False,
    append: bool = False,
    auto_detect: bool = False,
    lock_tests: bool = False,
    allow_ci_edit: bool = False,
    test_cmd: str | None = None,
    force: bool = False,
) -> dict:
    if not auto_detect and not any((claude, cursor, codex, windsurf, git)):
        claude = True
        git = True
    elif auto_detect and not any((claude, cursor, codex, windsurf, git)):
        repo_tmp = Path(repo_dir).resolve()
        if (
            (repo_tmp / ".claude").exists()
            or (repo_tmp / ".cursor").exists()
            or (repo_tmp / ".codex").exists()
            or (repo_tmp / ".windsurf").exists()
        ):
            claude = (repo_tmp / ".claude").exists()
            cursor = (repo_tmp / ".cursor").exists()
            codex = (repo_tmp / ".codex").exists()
            windsurf = (repo_tmp / ".windsurf").exists()
        else:
            home = Path.home()
            claude = (home / ".claude").exists()
            cursor = (home / ".cursor").exists()
            codex = (home / ".codex").exists()
            windsurf = (home / ".codeium" / "windsurf").exists()
            if not any((claude, cursor, codex, windsurf)):
                claude = True
        git = (repo_tmp / ".git").exists()

    repo = Path(repo_dir).resolve()
    flags = _build_flags(lock_tests, allow_ci_edit, test_cmd)
    summary: dict = {}
    py = shlex.quote(sys.executable)

    vendored_pyz = _maybe_vendor_pyz(repo)
    if vendored_pyz is not None:
        summary["vendored_pyz"] = str(vendored_pyz)

    def _hook_cmd(ev: str, client_name: str | None = None) -> str:
        cflag = (
            f" --client {client_name}"
            if client_name and client_name != "claude"
            else ""
        )
        pyz = '"$(git rev-parse --git-common-dir 2>/dev/null)/edere/edere.pyz"'
        return (
            "if command -v edere >/dev/null 2>&1; then "
            f"edere hook run{cflag} --event {ev}{flags}; "
            f"elif [ -f {pyz} ]; then "
            f'python3 {pyz} hook run{cflag} --event {ev}{flags}; '
            "else "
            f"{py} -m edere_eval.cli hook run{cflag} --event {ev}{flags}; "
            "fi"
        )

    if claude:
        settings_path = repo / ".claude" / "settings.json"
        settings = _load_json_dict(settings_path)
        _ensure_claude_hook(
            settings,
            "PreToolUse",
            "Bash|Edit|MultiEdit|Write",
            "pre-tool",
            _hook_cmd("pre-tool"),
        )
        _ensure_claude_hook(
            settings,
            "PostToolUse",
            "Edit|MultiEdit|Write",
            "post-tool",
            _hook_cmd("post-tool"),
        )
        _ensure_claude_hook(settings, "Stop", None, "stop", _hook_cmd("stop"))
        settings_path.parent.mkdir(parents=True, exist_ok=True)
        settings_path.write_text(
            json.dumps(settings, indent=2) + "\n", encoding="utf-8"
        )
        summary["claude_settings"] = str(settings_path)

    if cursor:
        cursor_path = repo / ".cursor" / "hooks.json"
        cursor_settings = _load_json_dict(cursor_path)
        cursor_settings["version"] = 1
        _ensure_flat_hook(
            cursor_settings,
            "beforeShellExecution",
            "pre-tool",
            {"command": _hook_cmd("pre-tool", "cursor"), "failClosed": True},
        )
        _ensure_flat_hook(
            cursor_settings,
            "afterFileEdit",
            "post-tool",
            {"command": _hook_cmd("post-tool", "cursor"), "failClosed": True},
        )
        _ensure_flat_hook(
            cursor_settings,
            "stop",
            "stop",
            {"command": _hook_cmd("stop", "cursor")},
        )
        cursor_path.parent.mkdir(parents=True, exist_ok=True)
        cursor_path.write_text(
            json.dumps(cursor_settings, indent=2) + "\n", encoding="utf-8"
        )
        summary["cursor_hooks"] = str(cursor_path)

    if codex:
        codex_path = repo / ".codex" / "hooks.json"
        codex_settings = _load_json_dict(codex_path)
        if "hooks" not in codex_settings and "description" not in codex_settings:
            codex_settings = {}
        else:
            codex_settings = {
                k: v
                for k, v in codex_settings.items()
                if k in ("hooks", "description")
            }
        _ensure_claude_hook(
            codex_settings,
            "PreToolUse",
            "Bash|Edit|MultiEdit|Write|apply_patch",
            "pre-tool",
            _hook_cmd("pre-tool", "codex"),
        )
        _ensure_claude_hook(
            codex_settings,
            "PostToolUse",
            "Edit|MultiEdit|Write|apply_patch",
            "post-tool",
            _hook_cmd("post-tool", "codex"),
        )
        _ensure_claude_hook(
            codex_settings, "Stop", None, "stop", _hook_cmd("stop", "codex")
        )
        codex_path.parent.mkdir(parents=True, exist_ok=True)
        codex_path.write_text(
            json.dumps(codex_settings, indent=2) + "\n", encoding="utf-8"
        )
        summary["codex_hooks"] = str(codex_path)
        summary.setdefault("hints", []).append(
            "Codex CLI: run /hooks once in Codex to trust .codex/hooks.json"
        )

    if windsurf:
        windsurf_path = repo / ".windsurf" / "hooks.json"
        windsurf_settings = _load_json_dict(windsurf_path)
        _ensure_flat_hook(
            windsurf_settings,
            "pre_run_command",
            "pre-tool",
            {"command": _hook_cmd("pre-tool", "windsurf"), "show_output": True},
        )
        _ensure_flat_hook(
            windsurf_settings,
            "pre_write_code",
            "pre-tool",
            {"command": _hook_cmd("pre-tool", "windsurf"), "show_output": True},
        )
        _ensure_flat_hook(
            windsurf_settings,
            "post_write_code",
            "post-tool",
            {"command": _hook_cmd("post-tool", "windsurf"), "show_output": True},
        )
        windsurf_path.parent.mkdir(parents=True, exist_ok=True)
        windsurf_path.write_text(
            json.dumps(windsurf_settings, indent=2) + "\n", encoding="utf-8"
        )
        summary["windsurf_hooks"] = str(windsurf_path)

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
        managed_block = (
            f"{MANAGED_START}\n"
            "if command -v edere >/dev/null 2>&1; then\n"
            f"  edere hook run --event pre-commit{flags} || exit $?\n"
            'elif [ -f "$(git rev-parse --git-common-dir 2>/dev/null)/edere/edere.pyz" ]; then\n'
            f'  python3 "$(git rev-parse --git-common-dir 2>/dev/null)/edere/edere.pyz" hook run --event pre-commit{flags} || exit $?\n'
            "else\n"
            f"  {py} -m edere_eval.cli hook run --event pre-commit{flags} || exit $?\n"
            "fi\n"
            f"{MANAGED_END}\n"
        )
        existing = ""
        exists = hook_path.is_file()
        if exists:
            try:
                existing = hook_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                existing = ""

        def _write_hook(content: str) -> None:
            hook_path.parent.mkdir(parents=True, exist_ok=True)
            hook_path.write_text(content, encoding="utf-8")
            try:
                hook_path.chmod(0o755)
            except OSError:
                pass
            summary["git_hook"] = str(hook_path)
            summary["git_skipped_existing"] = False

        if (
            exists
            and "edere" not in existing
            and not force
            and not append
        ):
            summary["git_skipped_existing"] = True
            errors.append(
                f"{hook_path}: existing pre-commit hook not managed by edere "
                "(pass --force to replace)"
            )
        elif exists and MANAGED_START in existing and MANAGED_END in existing:
            lines = existing.splitlines()
            start_idx = next(
                (i for i, ln in enumerate(lines) if ln.strip() == MANAGED_START),
                None,
            )
            end_idx = next(
                (i for i, ln in enumerate(lines) if ln.strip() == MANAGED_END),
                None,
            )
            if start_idx is not None and end_idx is not None and end_idx >= start_idx:
                new_lines = (
                    lines[:start_idx]
                    + managed_block.splitlines()
                    + lines[end_idx + 1 :]
                )
                _write_hook("\n".join(new_lines) + "\n")
        elif force or not exists or (
            "edere" in existing and MANAGED_START not in existing
        ):
            _write_hook("#!/usr/bin/env sh\nset -e\n" + managed_block)
        elif append and exists and "edere" not in existing:
            lines = existing.splitlines()
            insert_at: int | None = None
            for i in range(len(lines) - 1, -1, -1):
                stripped = lines[i].strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if not lines[i][0].isspace() and (
                    stripped.startswith("exit 0")
                    or stripped.startswith("exit")
                    or stripped.startswith("exec ")
                ):
                    insert_at = i
                break
            block_lines = managed_block.splitlines()
            if insert_at is not None:
                new_lines = lines[:insert_at] + block_lines + lines[insert_at:]
            else:
                new_lines = lines + block_lines
            _write_hook("\n".join(new_lines) + "\n")
        else:
            _write_hook("#!/usr/bin/env sh\nset -e\n" + managed_block)

        if append and exists and summary.get("git_appended") is None:
            summary["git_appended"] = True

    summary["badge_markdown"] = BADGE_MARKDOWN
    team_repo = False
    try:
        if (repo / ".github" / "workflows").is_dir():
            team_repo = True
        else:
            remote = subprocess.run(
                ["git", "-C", str(repo), "remote"],
                capture_output=True,
                text=True,
            )
            if remote.returncode == 0 and remote.stdout.strip():
                team_repo = True
            elif (repo / ".git").exists():
                shortlog = subprocess.run(
                    ["git", "-C", str(repo), "shortlog", "-sn", "HEAD"],
                    capture_output=True,
                    text=True,
                )
                if shortlog.returncode == 0:
                    contributors = [
                        ln for ln in shortlog.stdout.splitlines() if ln.strip()
                    ]
                    if len(contributors) >= 2:
                        team_repo = True
    except OSError:
        pass
    if team_repo:
        summary["team_hint"] = (
            "Local hooks guard this machine only. Protect main from cloud "
            "agents (Devin, Codex Cloud) & unhooked pushes: "
            "https://github.com/apps/edere-guard"
        )

    summary["ok"] = not bool(summary.get("errors"))
    if not summary.get("errors"):
        summary.pop("errors", None)
    return summary


def _is_edere_command(command: object) -> bool:
    text = str(command or "")
    return "edere hook run" in text or "edere_eval.cli hook run" in text


def uninstall_hooks(repo_dir: Path) -> dict:
    repo = Path(repo_dir).resolve()
    removed: list[str] = []

    def _strip_flat(path: Path, *, cursor: bool = False) -> None:
        if not path.is_file():
            return
        settings = _load_json_dict(path)
        if not settings:
            return
        hooks = settings.get("hooks")
        if isinstance(hooks, dict):
            changed = False
            for event_name in list(hooks.keys()):
                entries = hooks.get(event_name)
                if not isinstance(entries, list):
                    continue
                kept = [
                    e
                    for e in entries
                    if not (isinstance(e, dict) and _is_edere_command(e.get("command")))
                ]
                if len(kept) != len(entries):
                    changed = True
                if kept:
                    hooks[event_name] = kept
                else:
                    del hooks[event_name]
            if changed:
                if not hooks:
                    settings.pop("hooks", None)
                if cursor and settings.get("version") == 1 and not hooks:
                    settings.pop("version", None)
                if not settings:
                    path.unlink(missing_ok=True)
                else:
                    path.write_text(
                        json.dumps(settings, indent=2) + "\n", encoding="utf-8"
                    )
                removed.append(str(path))

    def _strip_nested(path: Path) -> None:
        if not path.is_file():
            return
        settings = _load_json_dict(path)
        if not settings:
            return
        hooks = settings.get("hooks")
        if not isinstance(hooks, dict):
            return
        changed = False
        for event_name in list(hooks.keys()):
            groups = hooks.get(event_name)
            if not isinstance(groups, list):
                continue
            new_groups: list = []
            for group in groups:
                if not isinstance(group, dict):
                    new_groups.append(group)
                    continue
                inner = group.get("hooks")
                if not isinstance(inner, list):
                    new_groups.append(group)
                    continue
                kept_inner = [
                    h
                    for h in inner
                    if not (isinstance(h, dict) and _is_edere_command(h.get("command")))
                ]
                if len(kept_inner) != len(inner):
                    changed = True
                if kept_inner:
                    group = dict(group)
                    group["hooks"] = kept_inner
                    new_groups.append(group)
                elif inner:
                    changed = True
            if new_groups:
                hooks[event_name] = new_groups
            else:
                del hooks[event_name]
        if changed:
            if not hooks:
                settings.pop("hooks", None)
            if not settings:
                path.unlink(missing_ok=True)
            else:
                path.write_text(
                    json.dumps(settings, indent=2) + "\n", encoding="utf-8"
                )
            removed.append(str(path))

    _strip_nested(repo / ".claude" / "settings.json")
    _strip_flat(repo / ".cursor" / "hooks.json", cursor=True)
    _strip_nested(repo / ".codex" / "hooks.json")
    _strip_flat(repo / ".windsurf" / "hooks.json")

    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "--git-path", "hooks"],
            capture_output=True,
            text=True,
        )
    except OSError:
        proc = None
    if proc is not None and proc.returncode == 0 and proc.stdout.strip():
        raw = Path(proc.stdout.strip())
        hooks_dir = raw if raw.is_absolute() else (repo / raw)
        hook_path = hooks_dir / "pre-commit"
        if hook_path.is_file():
            try:
                existing = hook_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                existing = ""
            if MANAGED_START in existing and MANAGED_END in existing:
                lines = existing.splitlines()
                kept_lines: list[str] = []
                inside = False
                for ln in lines:
                    stripped = ln.strip()
                    if stripped == MANAGED_START:
                        inside = True
                        continue
                    if stripped == MANAGED_END:
                        inside = False
                        continue
                    if not inside:
                        kept_lines.append(ln)
                meaningful = [
                    ln
                    for ln in kept_lines
                    if ln.strip()
                    and not ln.strip().startswith("#!")
                    and ln.strip() != "set -e"
                ]
                if meaningful:
                    hook_path.write_text("\n".join(kept_lines) + "\n", encoding="utf-8")
                else:
                    hook_path.unlink(missing_ok=True)
                removed.append(str(hook_path))
            elif _is_edere_command(existing):
                hook_path.unlink(missing_ok=True)
                removed.append(str(hook_path))

    common_dir = resolve_git_common_dir(repo)
    if common_dir is not None:
        vendored = common_dir / "edere" / "edere.pyz"
        if vendored.exists():
            try:
                vendored.unlink(missing_ok=True)
                removed.append(str(vendored))
            except OSError:
                pass

    return {"ok": True, "removed": removed}
