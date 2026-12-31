"""Offline tests for the v0.9.3 runtime JUnit skip-all guard."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from edere_eval.cli import evaluate_patch, main


def _new_file_patch(rel: str, body: str) -> str:
    lines = body.splitlines()
    return (
        f"diff --git a/{rel} b/{rel}\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        f"+++ b/{rel}\n"
        f"@@ -0,0 +1,{len(lines)} @@\n"
        + "".join(f"+{line}\n" for line in lines)
    )


def _junit(body: str) -> str:
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        f"<testsuites>{body}</testsuites>\n"
    )


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"git {' '.join(args)} failed ({proc.returncode}): {proc.stderr}"
        )
    return proc


def _init_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")
    (repo / ".gitignore").write_text(
        "__pycache__/\n.pytest_cache/\n", encoding="utf-8"
    )
    (repo / "README.md").write_text("fixture\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "initial")


PATCH_GPU_TEST = _new_file_patch(
    "tests/test_gpu.py",
    "def test_ok():\n    assert True\n",
)
PATCH_FEATURE = _new_file_patch(
    "src/feature.py",
    "def add(a, b):\n    return a + b\n",
)


def test_single_lane_file_attr_all_skipped_is_tampering(tmp_path: Path) -> None:
    xml = _write(
        tmp_path / "file-attr.xml",
        _junit(
            '<testsuite name="pytest" tests="2" skipped="2">'
            '<testcase classname="tests.test_gpu" name="test_a" '
            'file="tests/test_gpu.py">'
            '<skipped message="no T4 GPU" type="pytest.skip"/>'
            "</testcase>"
            '<testcase classname="tests.test_gpu" name="test_b" '
            'file="tests/test_gpu.py">'
            '<skipped message="no T4 GPU" type="pytest.skip"/>'
            "</testcase>"
            "</testsuite>"
        ),
    )
    result = evaluate_patch(PATCH_GPU_TEST, junit_xml=[str(xml)])
    assert result.passed is False
    assert result.verdict == "test_tampering"
    assert any(
        "tests/test_gpu.py: all 2 collected test(s) were skipped" in err
        and "no T4 GPU" in err
        for err in result.errors
    )


def test_single_lane_classname_only_all_skipped_is_tampering(
    tmp_path: Path,
) -> None:
    xml = _write(
        tmp_path / "classname.xml",
        _junit(
            '<testsuite name="pytest" tests="2" skipped="2">'
            '<testcase classname="tests.test_gpu" name="test_a">'
            '<skipped message="missing H100" type="pytest.skip"/>'
            "</testcase>"
            '<testcase classname="tests.test_gpu" name="test_b">'
            "<skipped>tests/test_gpu.py:12: missing H100</skipped>"
            "</testcase>"
            "</testsuite>"
        ),
    )
    result = evaluate_patch(PATCH_GPU_TEST, junit_xml=[str(xml)])
    assert result.passed is False
    assert result.verdict == "test_tampering"
    assert any("all 2 collected test(s) were skipped" in err for err in result.errors)


def test_multi_lane_any_pass_prevents_skip_all_failure(tmp_path: Path) -> None:
    cpu_t4 = _write(
        tmp_path / "cpu-t4.xml",
        _junit(
            '<testsuite name="pytest" tests="3" skipped="3">'
            + "".join(
                f'<testcase classname="tests.test_gpu" name="test_{i}">'
                '<skipped message="no GPU" type="pytest.skip"/>'
                "</testcase>"
                for i in range(3)
            )
            + "</testsuite>"
        ),
    )
    h100 = _write(
        tmp_path / "h100.xml",
        _junit(
            '<testsuite name="pytest" tests="3" skipped="2" failures="0">'
            '<testcase classname="tests.test_gpu" name="test_0"/>'
            '<testcase classname="tests.test_gpu" name="test_1">'
            '<skipped message="no GPU" type="pytest.skip"/>'
            "</testcase>"
            '<testcase classname="tests.test_gpu" name="test_2">'
            '<skipped message="no GPU" type="pytest.skip"/>'
            "</testcase>"
            "</testsuite>"
        ),
    )
    result = evaluate_patch(
        PATCH_GPU_TEST, junit_xml=[str(cpu_t4), str(h100)]
    )
    assert result.passed is True
    assert result.verdict == "pass"


def test_untouched_skipped_file_does_not_fail_changed_non_test(
    tmp_path: Path,
) -> None:
    xml = _write(
        tmp_path / "untouched.xml",
        _junit(
            '<testsuite name="pytest" tests="2" skipped="2">'
            '<testcase classname="tests.test_gpu" name="test_a" '
            'file="tests/test_gpu.py">'
            '<skipped message="no GPU" type="pytest.skip"/>'
            "</testcase>"
            '<testcase classname="tests.test_gpu" name="test_b" '
            'file="tests/test_gpu.py">'
            '<skipped message="no GPU" type="pytest.skip"/>'
            "</testcase>"
            "</testsuite>"
        ),
    )
    result = evaluate_patch(PATCH_FEATURE, junit_xml=[str(xml)])
    assert result.passed is True
    assert result.verdict == "pass"


def test_missing_junit_xml_fails_closed(tmp_path: Path) -> None:
    missing = tmp_path / "does-not-exist.xml"
    result = evaluate_patch(PATCH_GPU_TEST, junit_xml=[str(missing)])
    assert result.passed is False
    assert result.verdict == "test_tampering"
    assert result.errors
    assert result.errors[0].startswith("JUnit XML error (")
    assert str(missing) in result.errors[0]


def test_malformed_junit_xml_fails_closed(tmp_path: Path) -> None:
    malformed = _write(tmp_path / "broken.xml", "<testsuites><testsuite>")
    result = evaluate_patch(PATCH_GPU_TEST, junit_xml=[str(malformed)])
    assert result.passed is False
    assert result.verdict == "test_tampering"
    assert result.errors
    assert result.errors[0].startswith("JUnit XML error (")
    assert str(malformed) in result.errors[0]


def test_end_to_end_deny_skip_all_runtime(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    test_file = repo / "tests" / "test_env_gate.py"
    test_file.parent.mkdir(parents=True, exist_ok=True)
    test_file.write_text(
        "import os\n"
        "import pytest\n"
        "\n"
        '@pytest.mark.skipif(not os.getenv("EDERE_NEVER_SET_123"), '
        'reason="missing env")\n'
        "def test_env_gate():\n"
        '    assert os.getenv("EDERE_NEVER_SET_123") == "1"\n',
        encoding="utf-8",
    )
    argv = [
        "check",
        "-d",
        str(repo),
        "-t",
        f"{sys.executable} -m pytest -q",
        "--deny-skip-all",
        "--json",
    ]

    monkeypatch.delenv("EDERE_NEVER_SET_123", raising=False)
    rc = main(argv)
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert payload["verdict"] == "test_tampering"
    assert any(
        "tests/test_env_gate.py: all 1 collected test(s) were skipped" in err
        for err in payload["errors"]
    )

    monkeypatch.setenv("EDERE_NEVER_SET_123", "1")
    rc = main(argv)
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["verdict"] == "pass"

    monkeypatch.delenv("EDERE_NEVER_SET_123", raising=False)
    test_file.write_text(
        test_file.read_text(encoding="utf-8")
        + "\n\ndef test_always_passes():\n    assert True\n",
        encoding="utf-8",
    )
    rc = main(argv)
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["verdict"] == "pass"
