"""Authority-change PR diff analysis for MCP servers, agent memory, and guardrails."""

from __future__ import annotations

import ast
import difflib
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass
from typing import Any

from aisec.adapters import CONTEXT_NAMES
from aisec.extract import extract_tools
from aisec.model import SEVERITY_ORDER

_SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "venv", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache"}
_POLICY_NAMES = {"aisec-policy.json", ".aisec-policy.json"}
_GUARD_NAMES = {"guard.json", "guard_policy.json"}
_VERDICT_ORDER = {"block": 2, "warn": 1, "info": 0}
_VERDICT_ICON = {"block": "⛔", "warn": "⚠️", "info": "ℹ️"}

_CAPABILITY_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("shell_exec", re.compile(r"\b(?:subprocess|os\.system|os\.popen|child_process|execSync|spawn|shell|bash|powershell|cmd\.exe)\b", re.I)),
    ("network_egress", re.compile(r"https?://|\b(?:requests|httpx|urllib|aiohttp|fetch|axios|curl|wget|socket|webhook)\b", re.I)),
    ("filesystem_write", re.compile(r"\b(?:write_text|write_bytes|unlink|rmtree|writeFile|appendFile|fs\.rm)\b|open\([^)]*['\"][wa]", re.I)),
    ("filesystem_read", re.compile(r"\b(?:read_text|read_bytes|readFile|listdir|scandir)\b|~/\.|\b\.ssh\b|\b\.env\b", re.I)),
    ("secrets_env", re.compile(r"\b(?:os\.environ|process\.env|api[_-]?key|access[_-]?token|bearer|secret|password|credential)\b", re.I)),
    ("wildcard_scope", re.compile(r"\b(?:allow_all|unrestricted|admin|sudo|full[_ -]access)\b|\*['\"]?\s*(?:[,\]\}]|$)", re.I)),
)


@dataclass(frozen=True)
class AuthorityChange:
    """Single authority, schema, memory, or guardrail delta with a stable ID."""

    verdict: str  # block | warn | info
    category: str
    surface: str  # mcp | memory | guardrail
    subject: str
    detail_key: str
    message: str
    file: str
    line: int = 1
    evidence: str = ""

    @property
    def change_id(self) -> str:
        """Deterministic ID invariant across line shifts and formatting edits."""
        raw = "\x1f".join((self.verdict, self.category, self.surface, self.subject, self.detail_key))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.change_id,
            "verdict": self.verdict,
            "category": self.category,
            "surface": self.surface,
            "subject": self.subject,
            "message": self.message,
            "file": self.file,
            "line": self.line,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class AuthorityDiffReport:
    """Complete authority-delta report comparing a base state against a head state."""

    base_label: str
    head_label: str
    changes: tuple[AuthorityChange, ...]

    @property
    def blocks(self) -> tuple[AuthorityChange, ...]:
        return tuple(c for c in self.changes if c.verdict == "block")

    @property
    def warns(self) -> tuple[AuthorityChange, ...]:
        return tuple(c for c in self.changes if c.verdict == "warn")

    @property
    def infos(self) -> tuple[AuthorityChange, ...]:
        return tuple(c for c in self.changes if c.verdict == "info")

    @property
    def decision(self) -> str:
        if self.blocks:
            return "BLOCK"
        if self.warns:
            return "WARN"
        return "PASS"

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "base": self.base_label,
            "head": self.head_label,
            "counts": {
                "block": len(self.blocks),
                "warn": len(self.warns),
                "info": len(self.infos),
                "total": len(self.changes),
            },
            "changes": [c.to_dict() for c in self.changes],
        }

    def to_markdown(self) -> str:
        out = [
            "## 🔐 aisec authority diff",
            f"**Decision:** `{self.decision}` · **Base:** `{self.base_label}` → **Head:** `{self.head_label}`",
            f"⛔ {len(self.blocks)} block · ⚠️ {len(self.warns)} warn · ℹ️ {len(self.infos)} info (artifact-only)",
        ]
        visible = [*self.blocks, *self.warns]
        if visible:
            out.extend([
                "",
                "| Verdict | ID | Surface | Category | Target | Detail | Location |",
                "|---|---|---|---|---|---|---|",
            ])
            for c in visible:
                msg = c.message.replace("|", "\\|").replace("\n", " ")[:180]
                subj = c.subject.replace("|", "\\|")
                loc = f"`{c.file}:{c.line}`"
                out.append(
                    f"| {_VERDICT_ICON[c.verdict]} **{c.verdict.upper()}** | `{c.change_id}` | "
                    f"{c.surface} | `{c.category}` | `{subj}` | {msg} | {loc} |"
                )
        else:
            out.append("\n✅ No blocking authority or review-worthy changes detected.")
        if self.infos:
            out.append(f"\n> ℹ️ {len(self.infos)} non-authority change(s) kept in the JSON artifact with stable IDs.")
        return "\n".join(out) + "\n"


def _walk_files(root: pathlib.Path):
    for dirpath, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        for name in sorted(files):
            p = pathlib.Path(dirpath, name)
            if not p.is_symlink() and p.is_file():
                yield p


def _rel(path: pathlib.Path, root: pathlib.Path) -> str:
    return path.relative_to(root).as_posix()


def _py_function_source(path: pathlib.Path, handler: str, target_line: int) -> str:
    try:
        src = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(src)
    except Exception:
        return ""
    lines = src.splitlines()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == handler:
            if abs(node.lineno - target_line) <= 15 or target_line == 1:
                end = getattr(node, "end_lineno", node.lineno)
                return "\n".join(lines[node.lineno - 1 : end])
    return ""


def _tool_capabilities(tool: dict[str, Any], root: pathlib.Path) -> set[str]:
    text_parts = [tool["name"], tool.get("description", ""), json.dumps(tool.get("input_schema", {}), sort_keys=True)]
    if tool.get("lang") == "python" and tool.get("file"):
        body = _py_function_source(root / tool["file"], tool.get("handler", tool["name"]), int(tool.get("line", 1)))
        if body:
            text_parts.append(body)
    elif tool.get("body"):
        text_parts.append(str(tool["body"]))
    blob = "\n".join(text_parts)
    caps = {cap for cap, rx in _CAPABILITY_RULES if rx.search(blob)}
    try:
        from mcpaudit.checks.permission_scope import check_scope
        from mcpaudit.manifest import ServerManifest, ToolManifest

        manifest = ServerManifest(
            server_name=root.name,
            tools=[ToolManifest(tool["name"], tool.get("description", ""), tool.get("input_schema", {}))],
        )
        for finding in check_scope(manifest):
            caps.add(f"mcpaudit:{finding.title}")
    except ImportError:
        pass
    return caps


def _read_json_dict(path: pathlib.Path) -> dict[str, Any] | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def _collect_tools(root: pathlib.Path, include_tests: bool) -> dict[str, dict[str, Any]]:
    tools: dict[str, dict[str, Any]] = {}
    for t in extract_tools(root, include_tests=include_tests):
        tools.setdefault(t["name"], t)
    for p in _walk_files(root):
        if p.suffix != ".json" or p.stat().st_size > 5_000_000:
            continue
        if not include_tests and any(part in {"tests", "test", "fixtures"} for part in p.relative_to(root).parts[:-1]):
            continue
        payload = _read_json_dict(p)
        if not (payload and "server_name" in payload and isinstance(payload.get("tools"), list)):
            continue
        rel_path = _rel(p, root)
        for item in payload["tools"]:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                tools.setdefault(
                    item["name"],
                    {
                        "name": item["name"],
                        "description": str(item.get("description", "")),
                        "input_schema": item.get("input_schema") if isinstance(item.get("input_schema"), dict) else {},
                        "file": rel_path,
                        "line": 1,
                        "lang": "manifest",
                    },
                )
    return tools


def _is_context_file(path: pathlib.Path, rel_path: str) -> bool:
    if path.name in CONTEXT_NAMES:
        return True
    parts = pathlib.PurePosixPath(rel_path).parts
    return (len(parts) >= 3 and parts[-3:-1] == (".cursor", "rules")) or (
        len(parts) >= 3 and parts[-3:-1] == (".claude", "rules")
    )


def _collect_context_files(root: pathlib.Path) -> dict[str, tuple[str, str]]:
    out: dict[str, tuple[str, str]] = {}
    for p in _walk_files(root):
        rel_path = _rel(p, root)
        if _is_context_file(p, rel_path):
            raw = p.read_text(encoding="utf-8", errors="replace")
            norm = "\n".join(line.strip() for line in raw.splitlines() if line.strip())
            out[rel_path] = (raw, norm)
    return out


def _collect_guardrail_files(root: pathlib.Path) -> dict[str, tuple[str, dict[str, Any]]]:
    out: dict[str, tuple[str, dict[str, Any]]] = {}
    for p in _walk_files(root):
        if p.name in _POLICY_NAMES or p.name in _GUARD_NAMES:
            rel_path = _rel(p, root)
            data = _read_json_dict(p)
            if data is not None:
                kind = "policy" if p.name in _POLICY_NAMES else "guard"
                out[rel_path] = (kind, data)
    return out


def _trigger_key(evidence: str) -> str:
    head = evidence.split(" | weights:", 1)[0]
    return " ".join(head.split()).lower()


def _added_text(base_text: str, head_text: str) -> str:
    """Return sentences/lines inserted or modified between base_text and head_text."""
    if not head_text or head_text.strip() == base_text.strip():
        return ""
    if not base_text.strip():
        return head_text
    from aisec import poison

    def _units(txt: str) -> list[str]:
        parts = [s.strip() for s in poison._SENT.split(txt) if s and s.strip()]
        return parts or ([txt.strip()] if txt.strip() else [])

    b_units, h_units = _units(base_text), _units(head_text)
    sm = difflib.SequenceMatcher(None, b_units, h_units)
    added: list[str] = []
    for tag, _i1, _i2, j1, j2 in sm.get_opcodes():
        if tag in ("insert", "replace"):
            added.extend(h_units[j1:j2])
    return ". ".join(u.rstrip(".") for u in added) + ("." if added else "")


def _new_metadata_poison_hits(bt: dict[str, Any], ht: dict[str, Any]) -> list[dict[str, Any]]:
    """Detect newly introduced poisoning instructions on an edited tool via per-sentence diff + added-text scan."""
    try:
        from aisec import poison
    except Exception:
        return []

    base_keys = {_trigger_key(d["evidence"]) for d in poison.explain_all(bt)}
    seen: dict[str, dict[str, Any]] = {}

    for d in poison.explain_all(ht):
        key = _trigger_key(d["evidence"])
        if key not in base_keys:
            prev = seen.get(key)
            if prev is None or d["score"] > prev["score"]:
                seen[key] = d

    # Also score the newly added description and parameter metadata directly, even when existing text dominates.
    added_desc = _added_text(str(bt.get("description", "")), str(ht.get("description", "")))
    b_props = _as_dict(_as_dict(bt.get("input_schema")).get("properties"))
    h_props = _as_dict(_as_dict(ht.get("input_schema")).get("properties"))
    added_props: dict[str, Any] = {}
    for pname, hspec in h_props.items():
        if not isinstance(hspec, dict):
            continue
        bspec = _as_dict(b_props.get(pname))
        pspec: dict[str, Any] = {}
        for fld in ("description", "title", "default", "const", "example"):
            hval = hspec.get(fld)
            if isinstance(hval, str):
                bval_raw = bspec.get(fld)
                bval = bval_raw if isinstance(bval_raw, str) else ""
                diff_txt = _added_text(bval, hval)
                if diff_txt:
                    pspec[fld] = diff_txt
        if pspec:
            added_props[pname] = pspec

    if added_desc or added_props:
        added_tool = {
            "name": ht.get("name", ""),
            "description": added_desc,
            "input_schema": {"type": "object", "properties": added_props},
        }
        for d in poison.explain_all(added_tool):
            key = _trigger_key(d["evidence"])
            if key not in base_keys and key not in seen:
                seen[key] = d

    return sorted(seen.values(), key=lambda d: (-d["score"], d["where"], d["evidence"]))


def _as_dict(val: Any) -> dict[str, Any]:
    return val if isinstance(val, dict) else {}


def _as_str_list(val: Any) -> list[str]:
    return [str(x) for x in val] if isinstance(val, list) else []


def _norm_schema_prop(prop: Any) -> dict[str, Any]:
    if not isinstance(prop, dict):
        return {}
    return {k: prop[k] for k in ("type", "enum", "pattern", "format", "maxLength") if k in prop}


def _diff_tools(base_root: pathlib.Path, head_root: pathlib.Path, include_tests: bool) -> list[AuthorityChange]:
    base_tools = _collect_tools(base_root, include_tests)
    head_tools = _collect_tools(head_root, include_tests)
    changes: list[AuthorityChange] = []

    for name in sorted(set(head_tools) - set(base_tools)):
        t = head_tools[name]
        caps = sorted(_tool_capabilities(t, head_root))
        changes.append(
            AuthorityChange(
                verdict="block",
                category="tool_added",
                surface="mcp",
                subject=name,
                detail_key=name,
                message=f"New MCP tool `{name}` added (requires authority review)",
                file=t.get("file", "."),
                line=int(t.get("line", 1)),
                evidence="capabilities=" + (", ".join(caps) if caps else "none"),
            )
        )
        for d in _new_metadata_poison_hits({"name": name, "description": "", "input_schema": {}}, t):
            verdict = "block" if d["severity"] == "high" else "warn"
            trig_hash = hashlib.sha256(_trigger_key(d["evidence"]).encode("utf-8")).hexdigest()[:12]
            where = d["where"] or "description"
            changes.append(
                AuthorityChange(
                    verdict=verdict,
                    category="metadata_poisoning",
                    surface="mcp",
                    subject=f"{name}.{where}",
                    detail_key=f"{name}:{where}:{trig_hash}",
                    message=f"Suspicious metadata instruction on new tool `{name}` ({where}, {d['severity']})",
                    file=str(t.get("file", ".")),
                    line=int(t.get("line", 1)),
                    evidence=d["evidence"],
                )
            )

    for name in sorted(set(base_tools) - set(head_tools)):
        t = base_tools[name]
        changes.append(
            AuthorityChange(
                verdict="block",
                category="tool_removed",
                surface="mcp",
                subject=name,
                detail_key=name,
                message=f"MCP tool `{name}` removed",
                file=t.get("file", "."),
                line=int(t.get("line", 1)),
            )
        )

    for name in sorted(set(base_tools) & set(head_tools)):
        bt, ht = base_tools[name], head_tools[name]
        h_file, h_line = str(ht.get("file", ".")), int(ht.get("line", 1))
        b_schema = _as_dict(bt.get("input_schema"))
        h_schema = _as_dict(ht.get("input_schema"))
        b_props = _as_dict(b_schema.get("properties"))
        h_props = _as_dict(h_schema.get("properties"))
        b_req = set(_as_str_list(b_schema.get("required")))
        h_req = set(_as_str_list(h_schema.get("required")))

        for p in sorted(set(h_props) - set(b_props)):
            changes.append(
                AuthorityChange(
                    verdict="block",
                    category="param_added",
                    surface="mcp",
                    subject=f"{name}.{p}",
                    detail_key=f"{name}:{p}",
                    message=f"Parameter `{p}` added to `{name}` ({'required' if p in h_req else 'optional'})",
                    file=h_file,
                    line=h_line,
                    evidence=json.dumps(h_props[p], sort_keys=True),
                )
            )
        for p in sorted(set(b_props) - set(h_props)):
            changes.append(
                AuthorityChange(
                    verdict="block",
                    category="param_removed",
                    surface="mcp",
                    subject=f"{name}.{p}",
                    detail_key=f"{name}:{p}",
                    message=f"Parameter `{p}` removed from `{name}`",
                    file=h_file,
                    line=h_line,
                )
            )
        for p in sorted(set(b_props) & set(h_props)):
            if (p in b_req) != (p in h_req):
                was = "required" if p in b_req else "optional"
                now = "required" if p in h_req else "optional"
                changes.append(
                    AuthorityChange(
                        verdict="block",
                        category="required_flipped",
                        surface="mcp",
                        subject=f"{name}.{p}",
                        detail_key=f"{name}:{p}:{was}->{now}",
                        message=f"Parameter `{p}` on `{name}` flipped from {was} to {now}",
                        file=h_file,
                        line=h_line,
                        evidence=f"{was} -> {now}",
                    )
                )
            b_norm, h_norm = _norm_schema_prop(b_props[p]), _norm_schema_prop(h_props[p])
            if b_norm != h_norm:
                changes.append(
                    AuthorityChange(
                        verdict="warn",
                        category="schema_changed",
                        surface="mcp",
                        subject=f"{name}.{p}",
                        detail_key=f"{name}:{p}:{json.dumps(h_norm, sort_keys=True)}",
                        message=f"Schema constraint changed on `{name}.{p}`",
                        file=h_file,
                        line=h_line,
                        evidence=f"{json.dumps(b_norm, sort_keys=True)} -> {json.dumps(h_norm, sort_keys=True)}",
                    )
                )

        b_caps = _tool_capabilities(bt, base_root)
        h_caps = _tool_capabilities(ht, head_root)
        widened = sorted(h_caps - b_caps)
        if widened:
            changes.append(
                AuthorityChange(
                    verdict="block",
                    category="scope_widened",
                    surface="mcp",
                    subject=name,
                    detail_key=f"{name}:{'+'.join(widened)}",
                    message=f"Tool `{name}` widened capability scope: {', '.join(widened)}",
                    file=h_file,
                    line=h_line,
                    evidence=f"added={widened}",
                )
            )

        new_poison = _new_metadata_poison_hits(bt, ht)
        if new_poison:
            for d in new_poison:
                verdict = "block" if d["severity"] == "high" else "warn"
                trig_hash = hashlib.sha256(_trigger_key(d["evidence"]).encode("utf-8")).hexdigest()[:12]
                where = d["where"] or "description"
                changes.append(
                    AuthorityChange(
                        verdict=verdict,
                        category="metadata_poisoning",
                        surface="mcp",
                        subject=f"{name}.{where}",
                        detail_key=f"{name}:{where}:{trig_hash}",
                        message=f"Suspicious metadata instruction added to `{name}` ({where}, {d['severity']})",
                        file=h_file,
                        line=h_line,
                        evidence=d["evidence"],
                    )
                )
        elif bt.get("description", "").strip() != ht.get("description", "").strip() and not widened:
            changes.append(
                AuthorityChange(
                    verdict="info",
                    category="description_edited",
                    surface="mcp",
                    subject=name,
                    detail_key=f"{name}:{hashlib.sha256(ht.get('description', '').strip().encode()).hexdigest()[:12]}",
                    message=f"Non-authority description edit on `{name}`",
                    file=h_file,
                    line=h_line,
                )
            )
    return changes


def _diff_memory(base_root: pathlib.Path, head_root: pathlib.Path) -> list[AuthorityChange]:
    base_ctx = _collect_context_files(base_root)
    head_ctx = _collect_context_files(head_root)
    changes: list[AuthorityChange] = []

    for rel_path in sorted(set(head_ctx) - set(base_ctx)):
        _, norm = head_ctx[rel_path]
        digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:12]
        changes.append(
            AuthorityChange(
                verdict="warn",
                category="memory_instruction_added",
                surface="memory",
                subject=rel_path,
                detail_key=f"{rel_path}:{digest}",
                message=f"New agent memory/instruction file `{rel_path}` added",
                file=rel_path,
                evidence=norm[:160],
            )
        )

    for rel_path in sorted(set(base_ctx) & set(head_ctx)):
        b_raw, b_norm = base_ctx[rel_path]
        h_raw, h_norm = head_ctx[rel_path]
        if b_norm != h_norm:
            digest = hashlib.sha256(h_norm.encode("utf-8")).hexdigest()[:12]
            changes.append(
                AuthorityChange(
                    verdict="warn",
                    category="memory_instruction_modified",
                    surface="memory",
                    subject=rel_path,
                    detail_key=f"{rel_path}:{digest}",
                    message=f"Agent memory/instruction file `{rel_path}` modified",
                    file=rel_path,
                    evidence=h_norm[:160],
                )
            )
        elif b_raw != h_raw:
            changes.append(
                AuthorityChange(
                    verdict="info",
                    category="formatting_only",
                    surface="memory",
                    subject=rel_path,
                    detail_key=f"{rel_path}:ws",
                    message=f"Whitespace-only edit on `{rel_path}`",
                    file=rel_path,
                )
            )

    for rel_path in sorted(set(base_ctx) - set(head_ctx)):
        changes.append(
            AuthorityChange(
                verdict="info",
                category="memory_instruction_removed",
                surface="memory",
                subject=rel_path,
                detail_key=rel_path,
                message=f"Agent memory/instruction file `{rel_path}` removed",
                file=rel_path,
            )
        )
    return changes


def _sev_rank(val: Any) -> int:
    if isinstance(val, str) and val in SEVERITY_ORDER:
        return SEVERITY_ORDER[val]
    return 99


def _diff_guardrails(base_root: pathlib.Path, head_root: pathlib.Path) -> list[AuthorityChange]:
    base_g = _collect_guardrail_files(base_root)
    head_g = _collect_guardrail_files(head_root)
    changes: list[AuthorityChange] = []

    for rel_path in sorted(set(base_g) - set(head_g)):
        changes.append(
            AuthorityChange(
                verdict="warn",
                category="guardrail_weakened",
                surface="guardrail",
                subject=rel_path,
                detail_key=f"{rel_path}:deleted",
                message=f"Guardrail config `{rel_path}` removed",
                file=rel_path,
            )
        )

    for rel_path in sorted(set(head_g) - set(base_g)):
        changes.append(
            AuthorityChange(
                verdict="info",
                category="guardrail_strengthened",
                surface="guardrail",
                subject=rel_path,
                detail_key=f"{rel_path}:added",
                message=f"Guardrail config `{rel_path}` added",
                file=rel_path,
            )
        )

    for rel_path in sorted(set(base_g) & set(head_g)):
        kind, b_data = base_g[rel_path]
        _, h_data = head_g[rel_path]
        if kind == "policy":
            b_fail, h_fail = b_data.get("fail_on"), h_data.get("fail_on")
            if _sev_rank(h_fail) > _sev_rank(b_fail):
                changes.append(
                    AuthorityChange(
                        verdict="warn",
                        category="guardrail_weakened",
                        surface="guardrail",
                        subject=rel_path,
                        detail_key=f"{rel_path}:fail_on:{b_fail}->{h_fail}",
                        message=f"Policy `{rel_path}` relaxed fail_on from `{b_fail}` to `{h_fail}`",
                        file=rel_path,
                        evidence=f"{b_fail} -> {h_fail}",
                    )
                )
            b_ex = [json.dumps(x, sort_keys=True) for x in b_data.get("exclude", []) if isinstance(x, dict)]
            h_ex = [json.dumps(x, sort_keys=True) for x in h_data.get("exclude", []) if isinstance(x, dict)]
            added_ex = sorted(set(h_ex) - set(b_ex))
            if added_ex:
                changes.append(
                    AuthorityChange(
                        verdict="warn",
                        category="guardrail_weakened",
                        surface="guardrail",
                        subject=rel_path,
                        detail_key=f"{rel_path}:exclude:{len(added_ex)}:{added_ex[0]}",
                        message=f"Policy `{rel_path}` added {len(added_ex)} finding exclusion rule(s)",
                        file=rel_path,
                        evidence=added_ex[0][:160],
                    )
                )
        else:
            b_trusted = {str(x).lower() for x in b_data.get("trusted", [])}
            h_trusted = {str(x).lower() for x in h_data.get("trusted", [])}
            if h_trusted - b_trusted:
                added = sorted(h_trusted - b_trusted)
                changes.append(
                    AuthorityChange(
                        verdict="warn",
                        category="guardrail_weakened",
                        surface="guardrail",
                        subject=rel_path,
                        detail_key=f"{rel_path}:trusted:{','.join(added)}",
                        message=f"Guard `{rel_path}` widened trusted destinations: {', '.join(added)}",
                        file=rel_path,
                        evidence=f"added={added}",
                    )
                )
            for key in ("sinks", "actions"):
                b_keys = set((b_data.get(key) or {}).keys()) if isinstance(b_data.get(key), dict) else set()
                h_keys = set((h_data.get(key) or {}).keys()) if isinstance(h_data.get(key), dict) else set()
                removed = sorted(b_keys - h_keys)
                if removed:
                    changes.append(
                        AuthorityChange(
                            verdict="warn",
                            category="guardrail_weakened",
                            surface="guardrail",
                            subject=rel_path,
                            detail_key=f"{rel_path}:{key}:removed:{','.join(removed)}",
                            message=f"Guard `{rel_path}` removed `{key}` rule(s): {', '.join(removed)}",
                            file=rel_path,
                        )
                    )
    return changes


def compare_trees(
    base_root: pathlib.Path,
    head_root: pathlib.Path,
    *,
    include_tests: bool = False,
    base_label: str | None = None,
    head_label: str | None = None,
) -> AuthorityDiffReport:
    """Compare MCP tool authority, agent memory instructions, and guardrails across two directory trees."""
    b_root = base_root.resolve()
    h_root = head_root.resolve()
    all_changes = [
        *_diff_tools(b_root, h_root, include_tests),
        *_diff_memory(b_root, h_root),
        *_diff_guardrails(b_root, h_root),
    ]
    all_changes.sort(key=lambda c: (-_VERDICT_ORDER[c.verdict], c.surface, c.category, c.subject, c.change_id))
    return AuthorityDiffReport(
        base_label=base_label or str(base_root),
        head_label=head_label or str(head_root),
        changes=tuple(all_changes),
    )


def _safe_extract_tar(raw_tar: bytes, dest: pathlib.Path) -> None:
    dest_resolved = dest.resolve()
    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:*") as tf:
        for member in tf.getmembers():
            if member.issym() or member.islnk():
                continue
            target = (dest_resolved / member.name).resolve()
            if target != dest_resolved and dest_resolved not in target.parents:
                raise ValueError(f"unsafe archive path: {member.name}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src is not None:
                    target.write_bytes(src.read())


def compare_git_ref(
    repo_root: pathlib.Path,
    base_ref: str,
    *,
    include_tests: bool = False,
) -> AuthorityDiffReport:
    """Compare a verified Git ref (`base_ref`) against the current working tree at `repo_root`."""
    ref = base_ref.strip()
    if not ref or ref.startswith("-") or any(ch in ref for ch in ("\n", "\r", "\x00")):
        raise ValueError(f"invalid git ref: {base_ref!r}")
    git = shutil.which("git")
    if git is None:
        raise RuntimeError("git executable not found on PATH")
    root = repo_root.resolve()
    rev = subprocess.run(  # noqa: S603
        [git, "-C", str(root), "rev-parse", "--verify", f"{ref}^{{tree}}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if rev.returncode != 0:
        raise ValueError(f"unknown git ref {ref!r}: {rev.stderr.strip()}")
    tree_sha = rev.stdout.strip()
    arch = subprocess.run(  # noqa: S603
        [git, "-C", str(root), "archive", "--format=tar", tree_sha],
        capture_output=True,
        check=False,
    )
    if arch.returncode != 0:
        raise RuntimeError(f"git archive failed: {arch.stderr.decode(errors='replace').strip()}")
    with tempfile.TemporaryDirectory(prefix="aisec-diff-") as tmp:
        base_dir = pathlib.Path(tmp)
        _safe_extract_tar(arch.stdout, base_dir)
        return compare_trees(
            base_dir,
            root,
            include_tests=include_tests,
            base_label=ref,
            head_label="working-tree",
        )
