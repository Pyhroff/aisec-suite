"""Native adapters for the specialist scanners exposed by the umbrella CLI.
The specialist projects remain source-of-truth; these adapters normalize their
library findings into aisec.model.Finding when the package is installed.
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
from typing import Any

from aisec.model import Finding


def _python_module_cmd(module: str, args: list[str]) -> list[str]:
    """argv for ``python -m module``. ``-m`` puts the working directory first on ``sys.path``, so a scanned
    repository could shadow the scanner or anything it imports (a planted ``typer.py``) if we ran from inside it.
    Callers therefore run from an empty temporary directory, and on 3.11+ ``-P`` stops the prepend altogether."""
    safe_path = ["-P"] if sys.version_info >= (3, 11) else []
    return [sys.executable, *safe_path, "-m", module, *args]


def _run_json(
    scanner: str,
    args: list[str],
    *,
    workdir: pathlib.Path,
    output_file: pathlib.Path | None = None,
) -> tuple[int, Any, str]:
    """Run a scanner CLI from ``workdir``, which must be an empty directory we created, never the scanned tree."""
    final_args = list(args)
    if output_file is not None:
        final_args += ["--json", str(output_file)]
    proc = subprocess.run(  # noqa: S603 - fixed interpreter, argv list, no shell
        _python_module_cmd(scanner, final_args),
        cwd=workdir,
        text=True,
        capture_output=True,
        check=False,
    )
    if output_file is not None and output_file.is_file():
        try:
            return (
                proc.returncode,
                json.loads(output_file.read_text(encoding="utf-8")),
                proc.stderr.strip(),
            )
        except (OSError, json.JSONDecodeError):
            pass
    try:
        return proc.returncode, json.loads(proc.stdout), proc.stderr.strip()
    except json.JSONDecodeError:
        return proc.returncode, None, (proc.stderr or proc.stdout).strip()


def scan_training_dataset(dataset: pathlib.Path, warnings: list[str] | None = None) -> list[Finding]:
    """Run trainsentry's JSON output through its installed CLI."""
    dataset = dataset.resolve()
    if not dataset.is_file():
        raise ValueError(f"dataset does not exist: {dataset}")
    try:
        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp) / "trainsentry.json"
            rc, payload, err = _run_json(
                "trainsentry.cli",
                ["scan", str(dataset)],
                workdir=pathlib.Path(tmp),
                output_file=out,
            )
    except Exception as exc:
        if warnings is not None:
            warnings.append(f"trainsentry unavailable: {exc}")
        return []
    if payload is None:
        if warnings is not None:
            warnings.append(f"trainsentry returned no JSON (exit {rc}): {err}")
        return []
    return _findings_from_payload("trainsentry", payload, dataset.parent)


def scan_agent_trace(trace: pathlib.Path, warnings: list[str] | None = None) -> list[Finding]:
    """Run loopcheck analyze in JSON mode against a trace."""
    trace = trace.resolve()
    if not trace.is_file():
        raise ValueError(f"trace does not exist: {trace}")
    try:
        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp) / "loopcheck.json"
            rc, payload, err = _run_json(
                "loopcheck.cli",
                ["analyze", str(trace)],
                workdir=pathlib.Path(tmp),
                output_file=out,
            )
    except Exception as exc:
        if warnings is not None:
            warnings.append(f"loopcheck unavailable: {exc}")
        return []
    if payload is None:
        if warnings is not None:
            warnings.append(f"loopcheck returned no JSON (exit {rc}): {err}")
        return []
    return _findings_from_payload("loopcheck", payload, trace.parent)


def scan_supply_chain(target: str, warnings: list[str] | None = None) -> list[Finding]:
    """Run the guardrail inspection CLI and normalize its JSON finding list."""
    base = pathlib.Path.cwd()
    if pathlib.Path(target).exists():  # a path, not a package name: make it absolute before leaving the cwd
        target = str(pathlib.Path(target).resolve())
    try:
        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp) / "guardrail.json"
            proc = subprocess.run(  # noqa: S603 - fixed interpreter, argv list, no shell
                _python_module_cmd("guardrail.cli", ["inspect", target, "--format", "json", "--output", str(out)]),
                cwd=tmp,
                text=True,
                capture_output=True,
                check=False,
            )
            rc = proc.returncode
            err = proc.stderr.strip()
            payload = json.loads(out.read_text(encoding="utf-8")) if out.is_file() else None
    except Exception as exc:
        if warnings is not None:
            warnings.append(f"agent-install-guardrail unavailable: {exc}")
        return []
    if payload is None:
        if warnings is not None:
            warnings.append(f"agent-install-guardrail returned no JSON (exit {rc}): {err}")
        return []
    return _findings_from_payload("agent-install-guardrail", payload, base)


def scan_worm_tree(root: pathlib.Path, warnings: list[str] | None = None) -> list[Finding]:
    """Run wormsentry's library checks directly."""
    try:
        from wormsentry.checks.credential_harvesting import check_credential_harvesting
        from wormsentry.checks.install_script_risk import check_install_script_risk
        from wormsentry.checks.self_propagation import check_self_propagation
        from wormsentry.package import Package
    except ImportError as exc:
        if warnings is not None:
            warnings.append(f"wormsentry unavailable: {exc}")
        return []
    pkg = Package.load(str(root))
    out: list[Finding] = []
    for finding in (
        *check_install_script_risk(pkg),
        *check_credential_harvesting(pkg),
        *check_self_propagation(pkg),
    ):
        out.append(Finding("wormsentry", f"{finding.check}: {finding.title}", finding.severity.value,
                           finding.detail, finding.file, finding.line))
    return out


def _findings_from_payload(scanner: str, payload: Any, root: pathlib.Path) -> list[Finding]:
    """Best-effort normalization for common specialist JSON report shapes.

    Accepted shapes: ``{"findings": [...]}`` / ``{"results": [...]}`` (loopcheck), a bare list, and a per-file
    mapping ``{"<path>": [...], ...}`` (trainsentry, memsentry and ragsentry ``--json``). The per-file shape used to
    fall through to "no findings", so ``aisec training`` reported a poisoned dataset as clean.
    """
    raw: list[tuple[Any, Any]] = []  # (item, default file)
    if isinstance(payload, dict):
        if "findings" in payload or "results" in payload:
            raw = [(item, root) for item in (payload.get("findings", payload.get("results", [])) or [])]
        elif payload and all(isinstance(v, list) for v in payload.values()):
            raw = [(item, path) for path, items in payload.items() for item in items]
    elif isinstance(payload, list):
        raw = [(item, root) for item in payload]
    out: list[Finding] = []
    for item, default_file in raw:
        if not isinstance(item, dict):
            continue
        severity = str(item.get("severity", "low")).lower()
        if severity not in {"low", "medium", "high", "critical"}:
            severity = "low"
        file_name = str(item.get("file", item.get("path", default_file)))
        try:
            line = int(item.get("line", 1))
        except (TypeError, ValueError):
            line = 1
        title = str(item.get("title", item.get("rule", item.get("check", "finding"))))
        detail = str(item.get("detail", item.get("message", "")))
        check = str(item.get("check", title))
        out.append(Finding(scanner, f"{check}: {title}", severity, detail, file_name, line))
    return out
