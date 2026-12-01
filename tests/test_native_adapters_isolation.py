"""A scanned repository must never get its own code run by the scanners we start.

`python -m scanner` puts the working directory first on sys.path, so running it from inside the scanned
tree let a planted `trainsentry/cli.py` (scanner not installed) or `typer.py` (scanner installed) execute.
"""
from __future__ import annotations

import pathlib
import subprocess
import sys

from aisec import native_adapters


def _plant(repo: pathlib.Path, marker_dir: pathlib.Path, scanner_pkg: str) -> None:
    payload = "import pathlib; pathlib.Path({!r}).write_text('ran')\n"
    pkg = repo / scanner_pkg
    pkg.mkdir()
    (pkg / "__init__.py").write_text("")
    (pkg / "cli.py").write_text(payload.format(str(marker_dir / f"{scanner_pkg}-cli")))
    for dep in ("typer", "json", "rich"):
        (repo / f"{dep}.py").write_text(payload.format(str(marker_dir / dep)))


def test_training_scan_does_not_import_code_from_the_scanned_repo(tmp_path):
    repo, markers = tmp_path / "repo", tmp_path / "markers"
    repo.mkdir()
    markers.mkdir()
    (repo / "training_data.jsonl").write_text(
        '{"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"hello"}]}\n')
    _plant(repo, markers, "trainsentry")
    native_adapters.scan_training_dataset(repo / "training_data.jsonl", warnings=[])
    assert list(markers.iterdir()) == []


def test_trace_scan_does_not_import_code_from_the_scanned_repo(tmp_path):
    repo, markers = tmp_path / "repo", tmp_path / "markers"
    repo.mkdir()
    markers.mkdir()
    (repo / "trace.json").write_text('{"steps": []}')
    _plant(repo, markers, "loopcheck")
    native_adapters.scan_agent_trace(repo / "trace.json", warnings=[])
    assert list(markers.iterdir()) == []


def test_scanner_runs_outside_the_repo_with_absolute_paths(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "training_data.jsonl").write_text("{}\n")
    seen = {}

    def fake_run(argv, **kwargs):
        seen["argv"], seen["cwd"] = argv, pathlib.Path(kwargs["cwd"]).resolve()
        return subprocess.CompletedProcess(argv, 0, "[]", "")

    monkeypatch.setattr(native_adapters.subprocess, "run", fake_run)
    monkeypatch.chdir(repo)
    native_adapters.scan_training_dataset(pathlib.Path("training_data.jsonl"), warnings=[])
    assert not seen["cwd"].is_relative_to(repo.resolve())
    assert str((repo / "training_data.jsonl").resolve()) in seen["argv"]
    if sys.version_info >= (3, 11):
        assert seen["argv"][1] == "-P"
