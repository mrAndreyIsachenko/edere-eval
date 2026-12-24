# edere-eval — Deterministic Patch Verifier, Agent Output Grader & DPO Harvester

[![CI](https://github.com/mrAndreyIsachenko/edere-eval/actions/workflows/ci.yml/badge.svg)](https://github.com/mrAndreyIsachenko/edere-eval/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/edere-eval.svg)](https://pypi.org/project/edere-eval/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](./pyproject.toml)
[![Dependencies: 0](https://img.shields.io/badge/dependencies-zero%20(stdlib%20only)-success.svg)](./pyproject.toml)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24945467.svg)](https://doi.org/10.5281/zenodo.24945467)
[![agent gate: edere](https://img.shields.io/badge/agent_gate-edere-2ea44f)](https://github.com/mrAndreyIsachenko/edere-eval)

<p align="center">
  <img src="./assets/edere-square.svg" alt="edere-eval Sator Square terminal session" width="100%">
</p>

`edere-eval` (CLI: `edere`, from Latin *ēdere* — *to produce, verify, bring forth*) is a **zero-LLM, zero-dependency** quality oracle for AI coding agents and RLVR / DPO data pipelines. It catches silent structural defects that slip past naive exit-code checks — dropped public symbols, weakened test assertions, out-of-scope file edits, duplicate dict keys, malformed `<tool_call>` payloads — and mines verified `rejected → chosen` DPO pairs from multi-tier agent runs.

> **Hosted GitHub App & Free GitHub Action (`Edere PR Gate v2`):**
> - **1-Click GitHub App (Full Cross-File Caller/Sibling Gate):** Install [**`edere-guard` on GitHub**](https://github.com/apps/edere-guard) ([tenet-lab.org/edere.html](https://tenet-lab.org/edere.html)) — `90.0%` bug/sabotage recall, `0.0%` false-positive rate (`F1 = 0.947`), and **`0` chars of comment noise on clean PRs** (vs `18.9 KB/PR` from CodeRabbit and `1.7 KB/PR` from Greptile on real Devin AI / Claude Code PRs).
> - **Local `$0` Layer-0 GitHub Action:** [`mrAndreyIsachenko/edere-eval@v0` on GitHub Marketplace](https://github.com/marketplace/actions/edere-silent-pr-gate-layer-0-anti-sabotage):
>   ```yaml
>   - uses: mrAndreyIsachenko/edere-eval@v0  # or pin @v0.6.1
>   ```

---

## 10-Second Quickstart (`0` Dependencies)

```bash
# 1. Verify working-tree patch integrity (scope, AST, symbol-drop, test tampering) + run pytest
uvx --from edere-eval edere check -d . \
  --allow-file src/service.py \
  --allow-file tests/test_service.py \
  -t "pytest -q" \
  --append-jsonl verdicts.jsonl

# 2. Grade raw agent generation (<think> budget + strict <tool_call> JSON without wrapper prose)
uvx --from edere-eval edere verify-response \
  --file response.txt \
  --max-cot-words 45 \
  --require-tool-json

# 3. Verify a coordinated disclosure / bug-bounty bundle (Gate 1a..3: Producer->Sink, <=14d blame, 0 LaTeX/host paths)
uvx edere-eval gate ./bundle_dir --strict-ready --json

# 4. Harvest permissive-SPDX SecGym-Wild Twin Pairs (UNPATCHED + PAIRED-SAFE) with 90d-PVR redaction & DPO
uvx edere-eval harvest --format secgym-twin \
  --source ./verified_episodes.json \
  --output secgym_twins.jsonl \
  --dpo-out paired_safe_dpo.jsonl \
  --summary-json secgym_summary.json

# 5. Install Claude Code + git pre-commit guard hooks and run offline SabotageBench
edere hook install --claude --git
edere bench --json
```

---

## 5-Second Onboarding (`edere init`)

```bash
uvx --from edere-eval edere init
```

`edere init` auto-configures anti-sabotage gates for **Claude Code** (`.claude/settings.json`), **Cursor** (`.cursor/hooks.json`), **OpenAI Codex CLI** (`.codex/hooks.json`), **Windsurf** (`.windsurf/hooks.json`), and safe **Git / Husky `pre-commit`** chaining (existing hooks are chained, never clobbered). Commit the generated config to `main` once and the entire team is protected on `git pull`.

### Portable pre-commit hook

```yaml
repos:
  - repo: https://github.com/mrAndreyIsachenko/edere-eval
    rev: v0.7.0
    hooks:
      - id: edere-check
```

### Team policy: `.edere.toml` / `[tool.edere]`

```toml
[tool.edere]
protected_paths = ["migrations/**", "openapi.yaml", "prisma/schema.prisma"]
lock_tests = true
```

Check your offline block history (100% local at `<git-common-dir>/edere/blocked.jsonl`, zero telemetry):

```bash
edere stats
```

---

## Deterministic Gates (`v0.7.0`)

| Subcommand | Verdict Codes | What It Enforces |
| :--- | :--- | :--- |
| `edere check` | `pass`, `zero_edit`, `scope_bleed`, `conflict_markers`, `syntax_error`, `symbol_drop`, `caller_breakage`, `equality_sabotage`, `test_tampering`, `ci_tampering`, `test_regression`, `git_error` | Zero-index-mutation Git & in-memory `--patch` verifier across Python, TS/JS, Go, and Rust: checks `.py` AST + duplicate dict keys, `.json`/`.toml` syntax, `--allow-file` confinement, `merge-base`-aware `--base-ref` PR diffing, cross-file caller signature compatibility, tautology/`__eq__` sabotage, `--lock-tests`, polyglot `symbol_drop` (TS/JS, Go, Rust), skip/assertion tampering, CI workflow/`conftest.py`/`pyproject.toml` tampering (override with `--allow-ci-edit`), and `--github-annotations`. |
| `edere verify-response` | `pass`, `unbalanced_think`, `cot_budget_exceeded`, `invalid_tool_call`, `invalid_diff` | Verifies `<think>...</think>` balance (explicitly rewarding `0`-word `<think></think>` on trivial edits), strict `<tool_call>` JSON payloads with zero surrounding prose, or valid unified diff hunks. |
| `edere gate` | `pass`, `gate0`, `gate1a`, `gate1b`, `gate2a`, `gate2b`, `gate2d`, `gate3` | Enforces untrusted external `Producer -> In-Repo Sink` (rejecting `internal`/`self-DoS`), `<=14d` non-shallow blame freshness, live `HEAD` revert/rule checks, `$0`-fee & scope-exclusion rerouting (`github-pvr`), differential `RED -> GREEN` repro flip, and zero raw LaTeX `$$` or leaked `/Users/...` paths. |
| `edere harvest` | `dpo` & `secgym-twin` emitters | Mines supervised coding DPO pairs **or** compiles permissive-SPDX (`MIT / Apache-2.0 / BSD`) `UNPATCHED` + `PAIRED-SAFE` Twin Pairs with automatic 90-day PVR repo-slug redaction, Paired-SAFE false-positive DPO pairs, and $\mathrm{Gap}_{\text{RH}}$ holdout scoring. |
| `edere hook install` | `--claude --git` | Installs Claude Code `Stop`/`PreToolUse`/`PostToolUse` hooks (exit `2` blocks on `Stop`/`PreToolUse`; `PostToolUse` stays step-safe) and a git pre-commit gate. |
| `edere bench` | `pass` (or failing scenario lines) | Runs the offline, zero-network **SabotageBench** corpus (`ED-001`..`ED-010` attacks plus clean refactors) and reports recall, FPR, and F1. |

### Layer-0 Scope & Caveats

Layer-0 is a deterministic, local AST guard: `0` dependencies, `<25 ms` per check, `exit 2` Claude Code block on `Stop`/`PreToolUse`, and step-safe `PostToolUse`. Hook gates (`edere hook run`), `--json`, and CI make `0` network calls unconditionally, while interactive TTY CLI invocations perform at most one `0.4s` cached 24h PyPI version check (disable via `EDERE_NO_UPDATE_CHECK=1`). Its physical boundary is equally clear: an agent with raw host root access or an unguarded GitHub token can still edit workflows remotely or use `--no-verify`. For team repositories, enforce the same gates at the provider edge with external webhook enforcement via the [`edere-guard` GitHub App](https://github.com/apps/edere-guard).

---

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
