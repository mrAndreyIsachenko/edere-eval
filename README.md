# edere-eval — Deterministic Patch Verifier, Agent Output Grader & DPO Harvester

[![CI](https://github.com/mrAndreyIsachenko/edere-eval/actions/workflows/ci.yml/badge.svg)](https://github.com/mrAndreyIsachenko/edere-eval/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/edere-eval.svg)](https://pypi.org/project/edere-eval/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](./pyproject.toml)
[![Dependencies: 0](https://img.shields.io/badge/dependencies-zero%20(stdlib%20only)-success.svg)](./pyproject.toml)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24945467.svg)](https://doi.org/10.5281/zenodo.24945467)

<p align="center">
  <img src="./assets/edere-square.svg" alt="edere-eval Sator Square terminal session" width="100%">
</p>

`edere-eval` (CLI: `edere`, from Latin *ēdere* — *to produce, verify, bring forth*) is a **zero-LLM, zero-dependency** quality oracle for AI coding agents and RLVR / DPO data pipelines. It catches silent structural defects that slip past naive exit-code checks — dropped public symbols, weakened test assertions, out-of-scope file edits, duplicate dict keys, malformed `<tool_call>` payloads — and mines verified `rejected → chosen` DPO pairs from multi-tier agent runs.

> **Hosted GitHub App (`Edere PR Gate`):** Install [**`edere-guard` on GitHub**](https://github.com/apps/edere-guard) ([tenet-lab.org/edere.html](https://tenet-lab.org/edere.html)) to enforce zero-nitpick `Layer-0` anti-test-tampering checks (`$0`, `<200 ms`) plus cross-file `Caller / Sibling` & `Fix-Bypass` invariant verification automatically on every pull request (`Contents: Read-only`; unlimited free checks on public OSS repositories, 10 free PR checks on private repositories).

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
  --out secgym_twins.jsonl \
  --dpo-out paired_safe_dpo.jsonl \
  --summary-json secgym_summary.json
```

---

## Deterministic Gates (`v0.3.0`)

| Subcommand | Verdict Codes | What It Enforces |
| :--- | :--- | :--- |
| `edere check` | `pass`, `zero_edit`, `scope_bleed`, `conflict_markers`, `syntax_error`, `symbol_drop`, `test_tampering`, `test_regression` | Validates `.py` AST + duplicate dict keys, `.json` and `.toml` syntax, `--allow-file` path confinement, `HEAD` vs working-tree public function/class survival, and test `assert` / `test_*` non-deletion before running `-t`. |
| `edere verify-response` | `pass`, `unbalanced_think`, `cot_budget_exceeded`, `invalid_tool_call`, `invalid_diff` | Verifies `<think>...</think>` balance (explicitly rewarding `0`-word `<think></think>` on trivial edits), strict `<tool_call>` JSON payloads with zero surrounding prose, or valid unified diff hunks. |
| `edere gate` | `pass`, `gate0`, `gate1a`, `gate1b`, `gate2a`, `gate2b`, `gate2d`, `gate3` | Enforces untrusted external `Producer -> In-Repo Sink` (rejecting `internal`/`self-DoS`), `<=14d` non-shallow blame freshness, live `HEAD` revert/rule checks, `$0`-fee & scope-exclusion rerouting (`github-pvr`), differential `RED -> GREEN` repro flip, and zero raw LaTeX `$$` or leaked `/Users/...` paths. |
| `edere harvest` | `dpo` & `secgym-twin` emitters | Mines supervised coding DPO pairs **or** compiles permissive-SPDX (`MIT / Apache-2.0 / BSD`) `UNPATCHED` + `PAIRED-SAFE` Twin Pairs with automatic 90-day PVR repo-slug redaction, Paired-SAFE false-positive DPO pairs, and $\mathrm{Gap}_{\text{RH}}$ holdout scoring. |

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

[MIT](./LICENSE) © Andrey Isachenko
