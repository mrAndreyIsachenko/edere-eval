# edere-eval — Deterministic Patch AST Verifier & Agent Outcome Grader

[![CI](https://github.com/mrAndreyIsachenko/edere-eval/actions/workflows/ci.yml/badge.svg)](https://github.com/mrAndreyIsachenko/edere-eval/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/edere-eval.svg)](https://pypi.org/project/edere-eval/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

`edere-eval` (CLI: `edere`, from Latin *ēdere* — *to produce, edit, bring forth*) deterministically grades AI coding patches before merge or SFT/DPO dataset ingestion: catches `zero_edit` no-ops, unresolved merge markers, Python `SyntaxError`s, silent duplicate dictionary keys, and test regressions.

```bash
uvx --from edere-eval edere check -d . -t "pytest -q" --append-jsonl evals.jsonl
```

## Companion Ecosystem (`RETEM · EDERE · TENET · EREME · METER`)

- **[tenet-lab](https://github.com/mrAndreyIsachenko/tenet-lab)** (`tenet`) — Weight surgery & quantization foundry (`3B–125B`)
- **[retem-wire](https://github.com/mrAndreyIsachenko/retem-wire)** (`retem`) — Zero-dep L7 guard proxy & FinOps harness for coding agents
- **[meter-scan](https://github.com/mrAndreyIsachenko/meter-scan)** (`meter`) — Agent readiness scanner for the external web
- **[ereme-box](https://github.com/mrAndreyIsachenko/ereme-box)** (`ereme`) & **[edere-eval](https://github.com/mrAndreyIsachenko/edere-eval)** (`edere`) — Sandbox & patch evaluation primitives

## License

[MIT](./LICENSE) © Andrey Isachenko
