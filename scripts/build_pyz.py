#!/usr/bin/env python3
"""Build a zero-dependency executable zipapp for edere-eval."""

from __future__ import annotations

import shutil
import sys
import tempfile
import zipapp
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def build_pyz(output_path: Path | None = None) -> Path:
    target = Path(output_path) if output_path is not None else REPO_ROOT / "bin" / "edere.pyz"
    target = target.resolve()
    target.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as tmp:
        staging = Path(tmp)
        shutil.copytree(
            REPO_ROOT / "edere_eval",
            staging / "edere_eval",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
        )
        for name in ("LICENSE", "NOTICE"):
            artifact = REPO_ROOT / name
            if artifact.exists():
                shutil.copy2(artifact, staging / name)

        (staging / "__main__.py").write_text(
            "import sys\nfrom edere_eval.cli import main\nsys.exit(main())\n",
            encoding="utf-8",
        )

        zipapp.create_archive(
            staging,
            target=target,
            interpreter="/usr/bin/env python3",
            compressed=True,
        )

    target.chmod(0o755)
    return target


if __name__ == "__main__":
    cli_target = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    built = build_pyz(cli_target)
    print(built)
