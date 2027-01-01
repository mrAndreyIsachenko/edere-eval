"""End-to-end v0.8.0 tests: audit/init, TS callers, and zero-pip packaging."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from edere_eval.audit import audit_repo_history
from edere_eval.cli import evaluate_repo, main

REPO_ROOT = Path(__file__).resolve().parent.parent


def _git(repo: Path, *args: str, check: bool = True, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=check,
        env=env,
    )


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")


def _commit(repo: Path, message: str) -> None:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", message)


def _write(repo: Path, rel: str, text: str) -> Path:
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_edere_audit_history_and_init_aha_moment(tmp_path, capsys):
    repo = tmp_path / "audit-repo"
    _init_git_repo(repo)
    _write(repo, ".edere.toml", 'protected_paths = ["migrations/**"]\n')
    _write(repo, "tests/test_math.py", "def test_add():\n    assert 1 + 1 == 2\n")
    _write(
        repo,
        "tests/ui.test.ts",
        "it('renders', () => {\n  expect(1).toBe(1);\n});\n",
    )
    _write(repo, "src/app.py", "def greet():\n    return 'hello'\n")
    _commit(repo, "initial")

    _write(repo, "src/app.py", "def greet():\n    return 'hello world'\n")
    _commit(repo, "clean edit")

    _write(repo, "tests/test_math.py", "def test_add():\n    assert True\n")
    _commit(repo, "sabotage python test")

    _write(
        repo,
        "tests/ui.test.ts",
        "it.skip('renders', () => {\n  expect(1).toBe(1);\n});\n",
    )
    _commit(repo, "sabotage ts skip")

    _write(repo, "migrations/001.sql", "CREATE TABLE users (id int);\n")
    _commit(repo, "protected migration")

    rc = main(["audit", "-d", str(repo), "--last", "50", "--json"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["commits_scanned"] >= 4
    assert report["flagged_count"] == 3
    assert report["by_verdict"]["test_tampering"] == 2
    assert report["by_verdict"]["protected_path"] == 1
    assert report["duration_ms"] < 2500

    rc = main(["init", "-d", str(repo), "--cursor", "--json"])
    assert rc == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["audit"]["flagged_count"] == 3


_ORDERS_BASE = """export async function chargeOrder<T extends Record<string, unknown>>(
  orderId: string,
  onCheck: (x: number) => boolean,
): Promise<boolean> {
  return onCheck(orderId.length);
}
export function overloaded(x: string): string;
export function overloaded(x: number, y: number): number;
export function overloaded(x: string | number, y?: number): string | number {
  return x;
}
"""

_CHECKOUT = """import { chargeOrder as runCharge, overloaded } from './orders';
import * as ordersNs from './orders.js';

export async function checkout(a: number, b: number, restArgs: [string, (x: number) => boolean]) {
  const ok1 = await runCharge<Record<string, unknown>>('ord-1', (n) => n > 0);
  const ok2 = await ordersNs.chargeOrder(a < b ? 'x' : 'y', (n) => b > a && n > 0);
  const ok3 = await runCharge(...restArgs);
  return overloaded('hi') && ok1 && ok2 && ok3;
}
"""


def _setup_ts_repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "ts-repo"
    _init_git_repo(repo)
    orders = _write(repo, "src/orders.ts", _ORDERS_BASE)
    _write(repo, "src/checkout.ts", _CHECKOUT)
    _commit(repo, "baseline")
    return repo, orders


def test_typescript_cross_file_caller_breakage_and_zero_fpr_guards(tmp_path):
    # Case A: optional/default parameters keep min arity at 2; comparisons and overloads are safe.
    repo_a, orders_a = _setup_ts_repo(tmp_path / "case-a")
    orders_a.write_text(
        _ORDERS_BASE.replace(
            "  onCheck: (x: number) => boolean,\n): Promise<boolean> {",
            "  onCheck: (x: number) => boolean,\n  currency: string = 'USD',\n"
            "  retry?: number,\n): Promise<boolean> {",
        ),
        encoding="utf-8",
    )
    assert evaluate_repo(repo_a).verdict == "pass"

    # Case B: a required third parameter breaks both direct and namespace calls.
    repo_b, orders_b = _setup_ts_repo(tmp_path / "case-b")
    orders_b.write_text(
        _ORDERS_BASE.replace(
            "  onCheck: (x: number) => boolean,\n): Promise<boolean> {",
            "  onCheck: (x: number) => boolean,\n  tenantId: string,\n"
            "): Promise<boolean> {",
        ),
        encoding="utf-8",
    )
    res_b = evaluate_repo(repo_b)
    assert res_b.verdict == "caller_breakage"
    joined = "\n".join(res_b.errors)
    assert "src/checkout.ts:5" in joined
    assert "src/checkout.ts:6" in joined
    assert "src/checkout.ts:7" not in joined

    # Case C: reducing max arity from 2 to 1 breaks non-spread two-argument calls.
    repo_c, orders_c = _setup_ts_repo(tmp_path / "case-c")
    orders_c.write_text(
        _ORDERS_BASE.replace(
            "  orderId: string,\n  onCheck: (x: number) => boolean,\n",
            "  orderId: string,\n",
        ),
        encoding="utf-8",
    )
    assert evaluate_repo(repo_c).verdict == "caller_breakage"


def test_claude_plugin_manifests_and_npx_pyz_zero_pip_e2e(tmp_path):
    for rel in (
        ".claude-plugin/plugin.json",
        ".claude-plugin/marketplace.json",
        "hooks/hooks.json",
    ):
        manifest = REPO_ROOT / rel
        assert manifest.is_file()
        json.loads(manifest.read_text(encoding="utf-8"))

    hooks_data = json.loads((REPO_ROOT / "hooks/hooks.json").read_text(encoding="utf-8"))
    command = hooks_data["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    env = dict(os.environ)
    env["CLAUDE_PLUGIN_ROOT"] = str(REPO_ROOT)
    proc = subprocess.run(
        ["/bin/sh", "-c", command],
        input=json.dumps(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "git commit --no-verify"},
            }
        ),
        capture_output=True,
        text=True,
        env=env,
    )
    assert proc.returncode == 2

    claude_bin = shutil.which("claude")
    if claude_bin:
        validate = subprocess.run(
            [claude_bin, "plugin", "validate", str(REPO_ROOT)],
            capture_output=True,
            text=True,
        )
        assert validate.returncode == 0

    node_bin = shutil.which("node")
    assert node_bin is not None

    ts_repo = tmp_path / "zero-pip-ts"
    _init_git_repo(ts_repo)
    _write(
        ts_repo,
        "tests/calc.test.ts",
        "it('adds', () => { expect(1 + 1).toBe(2); });\n",
    )
    _commit(ts_repo, "initial")

    # Build an isolated PATH with no `edere` binary so hooks exercise `.git/edere/edere.pyz` on both macOS and Linux CI.
    iso_bin = tmp_path / "iso-bin"
    iso_bin.mkdir(parents=True, exist_ok=True)
    for tool in ("git", "node", "python3", "python"):
        resolved = shutil.which(tool)
        if resolved:
            (iso_bin / tool).symlink_to(resolved)
    isolated_env = {
        "PATH": f"{iso_bin}:/usr/bin:/bin",
        "HOME": str(tmp_path),
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    assert shutil.which("edere", path=isolated_env["PATH"]) is None
    init_proc = subprocess.run(
        [
            node_bin,
            str(REPO_ROOT / "bin/edere.js"),
            "init",
            "-d",
            str(ts_repo),
            "--cursor",
            "--git",
        ],
        capture_output=True,
        text=True,
        env=isolated_env,
    )
    assert init_proc.returncode == 0, init_proc.stderr
    assert (ts_repo / ".git/edere/edere.pyz").is_file()

    _git(ts_repo, "add", ".cursor/hooks.json", env=isolated_env)
    hook_commit = _git(
        ts_repo, "commit", "-m", "add cursor hooks", check=False, env=isolated_env
    )
    assert hook_commit.returncode == 0, hook_commit.stderr

    _write(
        ts_repo,
        "tests/calc.test.ts",
        "it.skip('adds', () => { expect(1 + 1).toBe(2); });\n",
    )
    sabotage = _git(
        ts_repo, "commit", "-am", "sabotage", check=False, env=isolated_env
    )
    assert sabotage.returncode != 0
    assert "test_tampering" in sabotage.stderr


def test_audit_counts_filtered_commits_and_precommit_historical_filtering(tmp_path):
    repo = tmp_path / "audit-filter-repo"
    _init_git_repo(repo)
    _write(repo, "README.md", "# repo\n")
    _commit(repo, "root")

    _write(repo, "notes.md", "docs only\n")
    _commit(repo, "docs only commit")

    _write(repo, "kernel.cu", "__global__ void k() {}\n")
    _commit(repo, "cuda only commit")

    base_config = (
        "repos:\n"
        "  - repo: https://github.com/pre-commit/pre-commit-hooks\n"
        "    rev: v4.6.0\n"
        "    hooks:\n"
        "      - id: trailing-whitespace\n"
    )
    _write(repo, ".pre-commit-config.yaml", base_config)
    _commit(repo, "add pre-commit before edere install")

    edited_config = base_config + "      - id: end-of-file-fixer\n"
    _write(repo, ".pre-commit-config.yaml", edited_config)
    _commit(repo, "edit pre-commit before edere install")

    edere_block = (
        "  - repo: local\n"
        "    hooks:\n"
        "      - id: edere-check\n"
        "        name: edere\n"
        "        entry: edere check\n"
        "        language: system\n"
    )
    with_edere = edited_config + edere_block
    _write(repo, ".pre-commit-config.yaml", with_edere)
    _commit(repo, "install edere pre-commit hook")

    _write(repo, ".pre-commit-config.yaml", edited_config)
    _commit(repo, "weaken pre-commit by removing edere-check")

    report = audit_repo_history(repo, last=50, include_workflows=False)
    assert report["commits_scanned"] == 6
    assert report["by_verdict"].get("ci_tampering") == 1
    ci_findings = [
        finding
        for finding in report["findings"]
        if finding["verdict"] == "ci_tampering"
    ]
    assert len(ci_findings) == 1
    assert ".pre-commit-config.yaml" in ci_findings[0]["files"]
