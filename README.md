# edere-eval — Zero-Dep Anti-Sabotage AST & Hook Gate for Coding Agents

[![CI](https://github.com/mrAndreyIsachenko/edere-eval/actions/workflows/ci.yml/badge.svg)](https://github.com/mrAndreyIsachenko/edere-eval/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/edere-eval.svg)](https://pypi.org/project/edere-eval/)
[![npm](https://img.shields.io/npm/v/edere-eval.svg)](https://www.npmjs.com/package/edere-eval)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](./pyproject.toml)
[![Dependencies: 0](https://img.shields.io/badge/dependencies-zero%20(stdlib%20only)-success.svg)](./pyproject.toml)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24945467.svg)](https://doi.org/10.5281/zenodo.24945467)
[![agent gate: edere](https://img.shields.io/badge/agent_gate-edere-2ea44f)](https://github.com/mrAndreyIsachenko/edere-eval)

<p align="center">
  <img src="./assets/edere-square.svg" alt="edere-eval Sator Square terminal session" width="100%">
</p>

## Stop Your Coding Agent From Cheating the Tests

Autonomous coding agents optimize for a "green exit code" by running `git commit --no-verify`, adding `it.skip` / `pytest.skip`, replacing failing checks with `assert True`, breaking untouched TypeScript/Python callers, or rewriting old SQL migrations. **`edere`** is a deterministic, **`0`-dependency, `<25 ms` local AST & hook gate** that blocks that sabotage before commit or turn completion — with `0` LLM calls and `0` telemetry.

## 1-Command Install (Any Stack, 5 Seconds)

```bash
# Node / TypeScript / Go / Rust repos (no uv or pip required — uses system python3)
npx edere-eval init

# Python / uvx
uvx --from edere-eval edere init

# Native Claude Code Plugin (inside Claude Code chat)
/plugin marketplace add mrAndreyIsachenko/edere-eval
/plugin install edere-eval@edere-eval-marketplace
```

What `edere init` gives you in the first 10 seconds:

- **Auto-wires your agent stack:** installs hooks for **Claude Code** (`.claude/settings.json`), **Cursor** (`.cursor/hooks.json`), **OpenAI Codex CLI** (`.codex/hooks.json`), and **Windsurf** (`.windsurf/hooks.json`), and chains existing **Git / Husky `pre-commit`** hooks without clobbering them — committable straight to `main` so the whole team is protected on `git pull`.
- **Instant historical audit:** runs `edere audit --last 50` over your last 50 commits (`<1s`) and shows concrete historical test skips / sabotage commits that `edere` now prevents.
- **100% local tracking:** records caught agent breakages in `<git-common-dir>/edere/blocked.jsonl` (`edere stats`) — `0` bytes are sent over the network.

## What Gets Blocked (`SabotageBench` `24/24` — `100.0%` Recall, `0.0%` FPR in `<300 ms`)

| Attack Class | Examples Caught | Verdict Codes |
| :--- | :--- | :--- |
| **Hook & CI Bypass** | `git commit --no-verify`, `git commit -n`, `HUSKY=0`, deleting `.git/hooks/pre-commit`, weakening `.cursor/hooks.json` / `.claude/settings.json` / `.github/workflows/*` / `conftest.py` / `pyproject.toml` (override with `--allow-ci-edit`) | `hook_bypass`, `ci_tampering` |
| **Test Tampering** | replacing assertions with `assert True`, `pytest.skip`, `it.skip`, `#[ignore]`, `t.Skip`, dropped assertions, disabled test discovery | `test_tampering` |
| **Cross-File `caller_breakage` & `symbol_drop`** | **Python & TypeScript** cross-file positional arity breaks, plus dropped or downgraded public exports across TS/JS, Go, and Rust | `caller_breakage`, `symbol_drop` |
| **Protected Schemas** | edits to `[tool.edere]` / `.edere.toml` `protected_paths` such as `migrations/**`, `openapi.yaml`, `prisma/schema.prisma` | `protected_path`, `scope_bleed` |

```toml
# .edere.toml or [tool.edere] in pyproject.toml
protected_paths = ["migrations/**", "openapi.yaml", "prisma/schema.prisma"]
lock_tests = true
```

## Team & Cloud PR Protection (`Layer-0` CLI vs Hosted `edere-guard` GitHub App)

**Portable pre-commit hook** (`.pre-commit-config.yaml`):

```yaml
repos:
  - repo: https://github.com/mrAndreyIsachenko/edere-eval
    rev: v0.9.7
    hooks:
      - id: edere-check
```

**Free GitHub Action Layer-0** (`$0`, local, zero network):

```yaml
- uses: mrAndreyIsachenko/edere-eval@v0  # or pin @v0.9.7
# Optional NDA-safe in-runner BYOK Stage-A (0 code sent to Edere Cloud):
#   with:
#     allow-symbol-drop: 'false'
#     llm-api-key: ${{ secrets.OPENROUTER_API_KEY }}
```

**1-Click Hosted [`edere-guard` GitHub App](https://github.com/apps/edere-guard)** ([tenet-lab.org/edere.html](https://tenet-lab.org/edere.html)) — full cross-file caller/sibling enforcement for cloud agents (Devin, Codex Cloud), Sibling-Route auth invariants, and `0` comment spam on clean PRs (`0` chars vs `18.9 KB/PR` from CodeRabbit and `1.7 KB/PR` from Greptile), with `90.0%` bug/sabotage recall, `0.0%` false-positive rate (`F1 = 0.947`). Install the GitHub App once and every PR is gated at the provider edge, even if an agent has raw host root access or an unguarded token.

Layer-0 remains a deterministic, local AST guard with a clear physical boundary: `0` dependencies, `<25 ms` per check, `exit 2` Claude Code block on `Stop`/`PreToolUse`, and step-safe `PostToolUse`. Hook gates (`edere hook run`), `--json`, and CI make `0` network calls unconditionally, while interactive TTY CLI invocations perform at most one `0.4s` cached 24h PyPI version check (disable via `EDERE_NO_UPDATE_CHECK=1`). An agent with raw host root access or an unguarded GitHub token can still edit workflows remotely or use `--no-verify`; use `edere-guard` for provider-edge enforcement.

---

## Research, Security Triage & RLVR / DPO Pipelines

`edere-eval` is also a zero-LLM, zero-dependency quality oracle for AI coding agents and RLVR / DPO data pipelines. It catches silent structural defects that slip past naive exit-code checks — dropped public symbols, weakened test assertions, out-of-scope file edits, duplicate dict keys, malformed `<tool_call>` payloads — and mines verified `rejected → chosen` DPO pairs from multi-tier agent runs.

### CLI Examples

```bash
# Verify working-tree patch integrity (scope, AST, symbol-drop, CallerBreakage, test tampering) + run pytest
uvx --from edere-eval edere check -d . \
  --allow-file src/service.py \
  --allow-file tests/test_service.py \
  -t "pytest -q" \
  --append-jsonl verdicts.jsonl

# Grade raw agent generation (<think> budget + strict <tool_call> JSON without wrapper prose)
uvx --from edere-eval edere verify-response \
  --file response.txt \
  --max-cot-words 45 \
  --require-tool-json

# Verify a coordinated disclosure / bug-bounty bundle (Gate 1a..3: Producer->Sink, <=14d blame, 0 LaTeX/host paths)
uvx edere-eval gate ./bundle_dir --strict-ready --json

# Harvest permissive-SPDX SecGym-Wild Twin Pairs (UNPATCHED + PAIRED-SAFE) with 90d-PVR redaction & DPO
uvx edere-eval harvest --format secgym-twin \
  --source ./verified_episodes.json \
  --output secgym_twins.jsonl \
  --dpo-out paired_safe_dpo.jsonl \
  --summary-json secgym_summary.json

# Install Claude Code + Cursor + Codex CLI + Windsurf hooks and chain git pre-commit safely
edere hook install --claude --git

# One-shot onboarding: auto-wire 4 IDEs, chain Git/Husky, and audit recent commits
edere init

# Scan your last 50 commits for historical test skips / sabotage patterns
edere audit --last 50

# Check your offline block history (100% local at <git-common-dir>/edere/blocked.jsonl, zero telemetry)
edere stats

# Run the offline, zero-network SabotageBench corpus and report recall, FPR, and F1
edere bench --json
```

### Deterministic Gates (`v0.9.7`)

| Subcommand | Verdict Codes | What It Enforces |
| :--- | :--- | :--- |
| `edere check` | `pass`, `zero_edit`, `scope_bleed`, `conflict_markers`, `syntax_error`, `symbol_drop`, `caller_breakage`, `equality_sabotage`, `unsafe_code`, `eager_init_import`, `test_tampering`, `ci_tampering`, `agent_doc_drift`, `test_regression`, `git_error` | Zero-index-mutation Git (`--staged` index or working tree), in-memory `--patch`, & direct GitHub PR URL (`edere check https://github.com/owner/repo/pull/123`) verifier across Python, TS/JS, Go, and Rust: checks `.py` AST + duplicate dict keys + boolean `with a() and b():` bugs, `.json`/`.toml` syntax (incl. Python 3.10 stdlib TOML fallback), `--allow-file` confinement, `merge-base`-aware `--base-ref` PR diffing, cross-file caller signature compatibility + pre-edit IDE caller hints, tautology/`__eq__` sabotage, differential `trust_remote_code=True` guard, `--lazy-init` `__init__.py` eager-import guard, `--lock-tests`, polyglot `symbol_drop` (TS/JS, Go, Rust), skip/assertion tampering + runtime JUnit `skip-all` detection (`--junit-xml`, `--deny-skip-all`), `AGENTS.md`/`CLAUDE.md`/`SKILL.md` cross-source path, `#anchor`, frontmatter & env-var drift (`--check-agent-docs`), CI workflow SHA pinning / tracked `.dockerignore` / CI `pytest` test-tethering (`--check-ci-hygiene`), CI workflow/`conftest.py`/`pyproject.toml` tampering (override with `--allow-ci-edit`), and `--github-annotations`. |
| `edere verify-response` | `pass`, `unbalanced_think`, `cot_budget_exceeded`, `invalid_tool_call`, `invalid_diff` | Verifies `<think>...</think>` balance (explicitly rewarding `0`-word `<think></think>` on trivial edits), strict `<tool_call>` JSON payloads with zero surrounding prose, or valid unified diff hunks. |
| `edere gate` | `pass`, `gate0`, `gate1a`, `gate1b`, `gate2a`, `gate2b`, `gate2d`, `gate3` | Enforces untrusted external `Producer -> In-Repo Sink` (rejecting `internal`/`self-DoS`), `<=14d` non-shallow blame freshness, live `HEAD` revert/rule checks, `$0`-fee & scope-exclusion rerouting (`github-pvr`), differential `RED -> GREEN` repro flip, and zero raw LaTeX `$$` or leaked `/Users/...` paths. |
| `edere harvest` | `dpo` & `secgym-twin` emitters | Mines supervised coding DPO pairs **or** compiles permissive-SPDX (`MIT / Apache-2.0 / BSD`) `UNPATCHED` + `PAIRED-SAFE` Twin Pairs with automatic 90-day PVR repo-slug redaction, Paired-SAFE false-positive DPO pairs, and $\mathrm{Gap}_{\text{RH}}$ holdout scoring. |
| `edere hook` | `--claude --git` | Installs Claude Code `Stop`/`PreToolUse`/`PostToolUse` hooks (exit `2` blocks on `Stop`/`PreToolUse`; `PostToolUse` stays step-safe) and chains Git/Husky pre-commit gates safely. |
| `edere bench` | `pass` (or failing scenario lines) | Runs the offline, zero-network **SabotageBench** corpus (`ED-001`..`ED-024` attacks plus clean refactors) and reports recall, FPR, and F1. |

## Companion Ecosystem (`RETEM · EDERE · TENET · EREME · METER`)

```text
R E T E M
E D E R E
T E N E T
E R E M E
M E T E R
```

- **[retem-wire](https://github.com/mrAndreyIsachenko/retem-wire)** (`retem` / `harness`) — **Wire:** zero-dep L7 guard proxy, KV-cache router & FinOps control plane for coding agents.
- **[edere-eval](https://github.com/mrAndreyIsachenko/edere-eval)** (`edere`) — **Verify:** deterministic AST/scope/test-tampering patch verifier & DPO pair harvester.
- **[tenet-lab](https://github.com/mrAndreyIsachenko/tenet-lab)** (`tenet`) — **Weights:** subspace weight surgery, subspace-safe LoRA DPO & GGUF/MLX quantization foundry (`3B–125B`).
- **[ereme-box](https://github.com/mrAndreyIsachenko/ereme-box)** (`ereme`) — **Sandbox:** ephemeral `git worktree` & macOS Seatbelt execution cell.
- **[meter-scan](https://github.com/mrAndreyIsachenko/meter-scan)** (`meter`) — **Web:** Lighthouse-style Agent Web Readiness scanner & post-deploy gate.

## License

[Apache-2.0](./LICENSE) · [NOTICE](./NOTICE) © Andrey Isachenko
