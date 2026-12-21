"""Statically extract MCP tool definitions (name, description, input schema) from source code.

No code is executed. Supports Python FastMCP-style decorators (via ast) and TypeScript/JavaScript
registerTool()/addTool()/server.tool() calls with zod or JSON schemas, plus generic
{name, description, inputSchema} object literals. Best-effort: a 90-repo study found about 60% of
repos yielded tools, so treat "no tools found" as "unknown", not "safe".
"""
from __future__ import annotations

import ast
import os
import pathlib
import re
from typing import Any

_ALWAYS_SKIP = {"node_modules", ".git", "dist", "build", "venv", ".venv", "__pycache__", "docs"}
_TEST_DIRS = {"tests", "test", "__tests__", "examples", "example", "e2e", "bench", "fixtures", "scripts"}
_TEST_FILE = re.compile(r"\.(spec|test)\.[jt]sx?$")
_STR = r'(?:"((?:[^"\\]|\\.)*)"|\'((?:[^\'\\]|\\.)*)\'|`((?:[^`\\]|\\.)*)`)'
_ANCHOR = re.compile(r"(?:registerTool|addTool|defineTool|definePageTool|\.tool)\s*\(\s*")


def _lit(m):
    return next(g for g in m.groups() if g is not None)


def _files(root: pathlib.Path, exts, include_tests: bool):
    """Yield files matching exts under root.

    Performance note: Prunes ignored directory subtrees (like node_modules, .git, venv)
    in-place during top-down os.walk traversal instead of using root.rglob('*') which reads
    and stats every entry inside ignored directories.
    """
    skip = set(_ALWAYS_SKIP) | (set() if include_tests else _TEST_DIRS)
    for dirpath, dirs, files in os.walk(root, followlinks=False):
        # Sorted so results do not depend on filesystem order: de-duplication keeps the first tool of a given name.
        dirs[:] = sorted(d for d in dirs if d not in skip)
        for name in sorted(files):
            ext = os.path.splitext(name)[1]
            if ext in exts:
                if not include_tests and _TEST_FILE.search(name):
                    continue
                p = pathlib.Path(dirpath, name)
                if not p.is_symlink() and p.is_file() and p.stat().st_size < 400_000:
                    yield p


_MAX_SRC = 400_000  # cap on source retained per module for reachability analysis


def _py_tools(path: pathlib.Path) -> list[dict]:
    try:
        text = path.read_text(errors="ignore")
        tree = ast.parse(text)
    except Exception:  # SyntaxError, RecursionError, ValueError (null bytes)
        return []
    out = []
    capped = text[:_MAX_SRC]  # one shared copy per module, not one per tool
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        dec = None
        for d in fn.decorator_list:
            base = d.func if isinstance(d, ast.Call) else d
            if (isinstance(base, ast.Attribute) and base.attr == "tool") or (isinstance(base, ast.Name) and base.id == "tool"):
                dec = d
                break
        if dec is None:
            continue
        name, desc = fn.name, ast.get_docstring(fn) or ""
        if isinstance(dec, ast.Call):
            for kw in dec.keywords:
                if kw.arg == "name" and isinstance(kw.value, ast.Constant):
                    name = str(kw.value.value)
                if kw.arg == "description" and isinstance(kw.value, ast.Constant):
                    desc = str(kw.value.value)
            if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                name = dec.args[0].value
        props = {}
        required: list[str] = []
        n_pos_req = len(fn.args.args) - len(fn.args.defaults)
        pos_defaults: list[ast.expr | None] = [None] * n_pos_req + list(fn.args.defaults)
        for a, default_expr in zip(fn.args.args, pos_defaults, strict=True):
            if a.arg in ("self", "cls", "ctx", "context"):
                continue
            ann_str = ast.unparse(a.annotation) if a.annotation else ""
            if "Context" in ann_str:
                continue
            prop_schema, field_req = _py_param_schema_from_ast(a.annotation, default_expr)
            props[a.arg] = prop_schema
            is_req = field_req if field_req is not None else (default_expr is None)
            if is_req:
                required.append(a.arg)
        for a, kw_default in zip(fn.args.kwonlyargs, fn.args.kw_defaults, strict=True):
            if a.arg in ("self", "cls", "ctx", "context"):
                continue
            ann_str = ast.unparse(a.annotation) if a.annotation else ""
            if "Context" in ann_str:
                continue
            prop_schema, field_req = _py_param_schema_from_ast(a.annotation, kw_default)
            props[a.arg] = prop_schema
            is_req = field_req if field_req is not None else (kw_default is None)
            if is_req:
                required.append(a.arg)
        schema: dict[str, Any] = {"type": "object", "properties": props}
        if required:
            schema["required"] = required
        out.append(dict(name=name, description=desc, input_schema=schema, line=fn.lineno,
                        lang="python", module_src=capped, handler=fn.name))
    return out


def _is_field_call(node: ast.AST | None) -> bool:
    if not isinstance(node, ast.Call):
        return False
    fn = node.func
    return (isinstance(fn, ast.Name) and fn.id == "Field") or (isinstance(fn, ast.Attribute) and fn.attr == "Field")


def _extract_field_call(call: ast.Call) -> tuple[dict[str, Any], bool]:
    """Extract string metadata from a Pydantic/FastMCP Field(...) call and whether it declares a required param."""
    meta: dict[str, Any] = {}
    has_default = False
    if call.args:
        first = call.args[0]
        if not (isinstance(first, ast.Constant) and first.value is Ellipsis):
            has_default = True
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                meta["default"] = first.value
    for kw in call.keywords:
        if kw.arg == "default":
            if not (isinstance(kw.value, ast.Constant) and kw.value.value is Ellipsis):
                has_default = True
                if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                    meta["default"] = kw.value.value
        elif kw.arg == "default_factory":
            has_default = True
        elif kw.arg in ("description", "title", "const"):
            if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                meta[kw.arg] = kw.value.value
        elif kw.arg == "examples" and isinstance(kw.value, (ast.List, ast.Tuple)):
            str_examples = [
                el.value for el in kw.value.elts if isinstance(el, ast.Constant) and isinstance(el.value, str)
            ]
            if str_examples:
                meta["example"] = " ".join(str_examples)
    return meta, not has_default


def _py_param_schema_from_ast(
    annotation: ast.expr | None, default_expr: ast.expr | None
) -> tuple[dict[str, Any], bool | None]:
    """Build parameter schema from Python AST annotation + default, capturing Field(...) and Annotated metadata."""
    base_ann = annotation
    meta: dict[str, Any] = {}
    field_required: bool | None = None

    if isinstance(annotation, ast.Subscript):
        val = annotation.value
        is_annotated = (isinstance(val, ast.Name) and val.id == "Annotated") or (
            isinstance(val, ast.Attribute) and val.attr == "Annotated"
        )
        if is_annotated and isinstance(annotation.slice, ast.Tuple) and annotation.slice.elts:
            base_ann = annotation.slice.elts[0]
            for extra in annotation.slice.elts[1:]:
                if isinstance(extra, ast.Call) and _is_field_call(extra):
                    fmeta, _ = _extract_field_call(extra)
                    meta.update(fmeta)
                elif isinstance(extra, ast.Constant) and isinstance(extra.value, str):
                    meta.setdefault("description", extra.value)

    if isinstance(default_expr, ast.Call) and _is_field_call(default_expr):
        fmeta, is_req = _extract_field_call(default_expr)
        meta.update(fmeta)
        field_required = is_req

    ann_str = ast.unparse(base_ann) if base_ann else ""
    schema = _py_param_schema(ann_str)
    # Populate concrete string literals for Literal[...] so poison checks see enum payloads too.
    if isinstance(base_ann, ast.Subscript) and ann_str.startswith("Literal["):
        elts = base_ann.slice.elts if isinstance(base_ann.slice, ast.Tuple) else [base_ann.slice]
        lits = [el.value for el in elts if isinstance(el, ast.Constant) and isinstance(el.value, str)]
        if lits:
            schema["enum"] = lits
    schema.update(meta)
    return schema, field_required


def _py_param_schema(ann: str) -> dict[str, Any]:
    s: dict[str, Any] = {"type": "string"}
    if ann.startswith("Literal["):
        s["enum"] = ["?"]
    elif re.search(r"\bint\b", ann):
        s = {"type": "integer"}
    elif re.search(r"\bfloat\b", ann):
        s = {"type": "number"}
    elif re.search(r"\bbool\b", ann):
        s = {"type": "boolean"}
    elif re.search(r"\b(list|List)\b", ann):
        s = {"type": "array"}
    elif re.search(r"\b(dict|Dict)\b", ann) or (ann and not re.search(r"\bstr\b", ann)):
        s = {"type": "object"}
    return s


# Bolt: Pre-compiled schema property regexes. Adding word boundary `\b` prevents catastrophic backtracking
# across long identifiers or strings (e.g. padded descriptions) where \w+ would otherwise backtrack character-by-character.
_ZOD_PROP_HEAD = re.compile(
    r"\b(\w+)\s*:\s*(?:z|zod)\s*\.\s*(string|number|boolean|enum|array|object|any|union|record)\s*\(([^)]*)\)"
)
_ZOD_VAL = re.compile(r"\.(?:regex|startsWith|endsWith|includes)\(")
_ZOD_LEN = re.compile(r"\.(?:max|length)\(")
_ZOD_FMT = re.compile(r"\.(?:url|email|uuid|datetime)\(")
_ZOD_DESCRIBE = re.compile(r"\.describe\s*\(\s*" + _STR + r"\s*\)")
_ZOD_KIND_TYPE = {"string": "string", "number": "number", "boolean": "boolean", "array": "array", "enum": "string"}

_JSON_PROP = re.compile(r"\b(\w+)\s*:\s*\{\s*type\s*:\s*['\"](\w+)[\'\"]([^{}]*)\}")
_JSON_ATTRS = [(f, re.compile(rf"\b{f}\s*:")) for f in ("enum", "pattern", "format", "maxLength")]
_JSON_DESC = re.compile(r"\bdescription\s*:\s*" + _STR)


_ZOD_OPTIONAL = re.compile(r"\.(?:optional|nullable|nullish|default)\(")
_JSON_REQUIRED = re.compile(r"\brequired\s*:\s*\[([^\]]*)\]")


def _zod_chain(block: str, start: int) -> str:
    """Scan a fluent Zod method chain (e.g. .url().describe('a, b').optional()) in linear time."""
    i, n = start, len(block)
    depth = 0
    quote: str | None = None
    while i < n:
        ch = block[i]
        if quote:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ('"', "'", "`"):
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and ch in ",;":
            break
        elif depth == 0 and ch == "\n":
            j = i + 1
            while j < n and block[j] in " \t\r":
                j += 1
            if j >= n or block[j] != ".":
                break
        i += 1
    return block[start:i]


def _zod_props_and_required(block: str) -> tuple[dict, list[str]]:
    # Bolt: Fast substring pre-filter skips regex scan if no property assignment or 'z' character is present (~20x faster).
    # Checking "z" not in block safely handles multiline formatting like `prop: z\n .string()` without missing any zod schema.
    if ":" not in block or "z" not in block:
        return {}, []
    props = {}
    required: list[str] = []
    for m in _ZOD_PROP_HEAD.finditer(block):
        key, kind, _arg = m.groups()
        chain = _zod_chain(block, m.end())
        s: dict[str, Any] = {"type": _ZOD_KIND_TYPE.get(kind, "object")}
        if kind == "enum":
            s["enum"] = ["?"]
        if _ZOD_VAL.search(chain):
            s["pattern"] = "?"
        if kind == "string" and _ZOD_LEN.search(chain):
            s["maxLength"] = 1
        if _ZOD_FMT.search(chain):
            s["format"] = "?"
        dm = _ZOD_DESCRIBE.search(chain)
        if dm:
            s["description"] = _lit(dm)
        props[key] = s
        if not _ZOD_OPTIONAL.search(chain):
            required.append(key)
    return props, required


def _zod_props(block: str) -> dict:
    props, _ = _zod_props_and_required(block)
    return props


def _json_props(block: str) -> dict:
    # Bolt: Fast substring pre-filter skips regex scan if no property assignment or type definition is present.
    if ":" not in block or "type" not in block:
        return {}
    props = {}
    for pm in _JSON_PROP.finditer(block):
        k, ty, tail = pm.groups()
        sc: dict[str, Any] = {"type": ty}
        for f, rx in _JSON_ATTRS:
            if rx.search(tail):
                sc[f] = "?"
        dm = _JSON_DESC.search(tail)
        if dm:
            sc["description"] = _lit(dm)
        props[k] = sc
    return props


def _ts_input_schema(block: str) -> dict[str, Any]:
    props, zod_req = _zod_props_and_required(block)
    json_props = _json_props(block)
    props.update({k: v for k, v in json_props.items() if k not in props})
    req = list(zod_req)
    rm = _JSON_REQUIRED.search(block)
    if rm:
        for item in re.findall(r"['\"`]([^'\"`]+)['\"`]", rm.group(1)):
            if item not in req:
                req.append(item)
    schema: dict[str, Any] = {"type": "object", "properties": props}
    if req:
        schema["required"] = req
    return schema


def _collect_consts(text: str, consts: dict) -> None:
    for m in re.finditer(r"(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*" + _STR + r"\s*(?:as const)?\s*[;\n]", text):
        consts[m.group(1)] = next(g for g in m.groups()[1:] if g is not None)


def _ts_tools(path: pathlib.Path, consts: dict) -> list[dict]:
    t = path.read_text(errors="ignore")
    out = []
    anchors = list(_ANCHOR.finditer(t))
    for i, m in enumerate(anchors):
        end = anchors[i + 1].start() if i + 1 < len(anchors) else len(t)
        win = t[m.end(): min(end, m.end() + 4500)]
        name = None
        if win.startswith("{"):
            nm = re.search(r"\bname\s*:\s*(?:" + _STR + r"|([A-Za-z_]\w*))", win[:600])
        else:
            nm = re.match(r"(?:" + _STR + r"|([A-Za-z_][\w.]*))\s*,", win)
        if nm:
            name = next((g for g in nm.groups()[:3] if g is not None), None) or consts.get(nm.group(4))
        if not name:
            continue
        desc = None
        dm = None if win.startswith("{") else re.match(r"(?:" + _STR + r")\s*,\s*" + _STR, win)
        if dm:
            desc = next(g for g in dm.groups()[3:] if g is not None)
        else:
            dd = re.search(r"description\s*:\s*" + _STR, win)
            if dd:
                desc = _lit(dd)
        if desc is None and end - m.end() > len(win):
            # The description is longer than the window. Dropping the tool here would let a padded description
            # hide a tool from every check, so look for it up to the next registration (bounded by the file cap).
            wide = t[m.end(): min(end, m.end() + _MAX_SRC)]
            dm = None if wide.startswith("{") else re.match(r"(?:" + _STR + r")\s*,\s*" + _STR, wide)
            if dm:
                desc = next(g for g in dm.groups()[3:] if g is not None)
            else:
                dd = re.search(r"description\s*:\s*" + _STR, wide)
                if dd:
                    desc = _lit(dd)
        if desc is None:
            continue
        out.append(dict(name=name, description=desc, input_schema=_ts_input_schema(win), line=t.count("\n", 0, m.start()) + 1,
                        lang="js", body=win, body_kind="callback", module_src=t[:_MAX_SRC]))
    out += _generic_tools(t, lambda pos: t.count("\n", 0, pos) + 1)
    return out


def _generic_tools(t: str, path_line_of) -> list[dict]:
    """Object-literal registrations: {name: "x", description: "...", inputSchema: {...}} (array-of-tools servers)."""
    out = []
    for dm in re.finditer(r"\bdescription\s*:\s*" + _STR, t):
        around = t[max(0, dm.start() - 400): dm.start()]
        after = t[dm.end(): dm.end() + 1800]
        nm = list(re.finditer(r"\bname\s*:\s*" + _STR, around))
        nm2 = re.match(r"\s*,?\s*(?:\w+\s*:[^\n]*\n\s*)?name\s*:\s*" + _STR, after)
        if nm:
            name = _lit(nm[-1])
        elif nm2:
            name = _lit(nm2)
        else:
            continue
        ctx = t[dm.start() - 200: dm.end() + 1500] if nm else after[:1500]
        if not re.search(r"\b(inputSchema|input_schema|schema|parameters)\s*:", ctx):
            continue
        if not re.fullmatch(r"[A-Za-z0-9_.:/-]{2,80}", name):
            continue
        out.append(dict(name=name, description=_lit(dm), input_schema=_ts_input_schema(after),
                        line=path_line_of(dm.start()), lang="js", body=after, body_kind="schema", module_src=t[:_MAX_SRC]))
    return out


def extract_tools(root: str | pathlib.Path, include_tests: bool = False) -> list[dict]:
    """Return de-duplicated tool dicts: name, description, input_schema, file (relative), line."""
    root = pathlib.Path(root)
    tools: list[dict] = []
    for p in _files(root, {".py"}, include_tests):
        for t in _py_tools(p):
            tools.append({**t, "file": p.relative_to(root).as_posix()})
    ts = list(_files(root, {".ts", ".js", ".mjs", ".tsx"}, include_tests))
    consts: dict = {}
    for p in ts:
        try:
            _collect_consts(p.read_text(errors="ignore"), consts)
        except Exception:  # noqa: S110 - an unreadable file must not abort the scan
            pass
    for p in ts:
        try:
            for t in _ts_tools(p, consts):
                tools.append({**t, "file": p.relative_to(root).as_posix()})
        except Exception:  # noqa: S110 - an unreadable file must not abort the scan
            pass
    seen, uniq = set(), []
    for t in tools:
        k = (t["name"], t["description"][:60])
        if k not in seen:
            seen.add(k)
            uniq.append({**t, "root": str(root)})   # lets reach follow calls into other files of the same repo
    return uniq
