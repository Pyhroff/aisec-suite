# aisec-suite

[![CI](https://github.com/Pyhroff/aisec-suite/actions/workflows/tests.yml/badge.svg)](https://github.com/Pyhroff/aisec-suite/actions/workflows/tests.yml)
[![Benchmarks](https://github.com/Pyhroff/aisec-suite/actions/workflows/benchmarks.yml/badge.svg)](https://github.com/Pyhroff/aisec-suite/actions/workflows/benchmarks.yml)
[![PyPI](https://img.shields.io/pypi/v/aisec-suite.svg)](https://pypi.org/project/aisec-suite/)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**A CI security gate for the inputs an AI agent trusts but code scanners ignore: MCP tool metadata, agent memory files and RAG documents.**

![aisec scan demo](docs/assets/aisec-demo.svg)

## Headline result

**A tool-poisoning detector for MCP tool descriptions that catches 57.4% of held-out attacks at a 0.03% false-positive rate, evaluated on 135 public MCP server repositories with hand-labelled findings.**

| What was measured | Result |
|---|---|
| Recall on held-out attacks: aisec structural detector vs naive regex | **57.4%** vs 0.0% |
| False positives on 3,974 real tool descriptions | **0.03%** (1 / 3,974) |
| Recall on attacks written by others: MCPTox / MCP-Poison-Bench | 14.0% / 14.0% (naive regex 6.8% / 10.5%) |
| Runtime guard: AgentDojo attacks with ground-truth calls stopped | 88.7% (asks for confirmation on 22.7% of benign tasks) |
| mcpaudit precision after the study | 38.8% → 69.4% at 80.6% recall |
| Tool poisoning found in 135 real MCP servers | none |

It is a review aid, not a security boundary: it still misses almost half of unseen attacks, and none of this has been tested against a live agent. Method, confidence intervals and caveats are in [`docs/STUDY.md`](docs/STUDY.md).

Try the structural detector in your browser with the **[Tool-Poisoning Detector Playground](https://pyhroff.github.io/playground/)**, or watch the **[34-second CLI walkthrough](https://pyhroff.github.io/aisec-walkthrough/)**.

<details>
<summary>Full results, external benchmarks and caveats</summary>

I scanned **135 public MCP server repositories** (pinned commits, findings hand-labelled) and built a tool-poisoning detector that I evaluated on attacks it was not developed against:

| detector | recall, seen attacks | recall, held-out attacks | false-positive rate (3,974 real tool descriptions) |
|---|---|---|---|
| naive regex | 42.6% | **0.0%** | 0.0% |
| **aisec structural detector** | 74.1% | **57.4%** | **0.03%** (1 / 3,974) |

On attacks written by other people it catches **14.0%** of MCPTox (485 poisoned tools; naive regex 6.8%; no false positives on the servers' 362 real tools) and **14.0%** of MCP-Poison-Bench (86 metadata payloads; naive regex 10.5%). It catches none of MCP-Poison-Bench's 74 held-out payloads, which are phrased as ordinary documentation, and neither does any baseline. Both evaluations were pre-registered and run once; see `docs/STUDY.md` section 3c. A learned text classifier trained to close that gap did not: 0.8% on MCPTox at a 2.9% false-positive rate (section 3d), so it is not shipped. The memory-file and RAG scanners do worse on external attacks (BIPIA, InjecAgent): they catch the stock override phrase that opens many published injections and 0-3% of attacks written without it, no better than a naive regex (section 3e). A provenance-based runtime guard (`aisec.runtime_guard`), which holds calls that send data to destinations the user never named, stops 88.7% of AgentDojo attacks that have ground-truth calls (56.9% of all pairs as pre-registered) and asks for confirmation on 22.7% of benign tasks (section 3f). Three later versions are reported in sections 3g-3i, with their failures: v3 stops 93.2% of InjecAgent's 1,054 attacks but only 14.0% of the 2,040 attack pairs in ASB, because it reads effects from tool *names* and ASB's attacker tools are named without verbs; v4 also reads tool descriptions and lifts ASB to 48.1%, but holds 39.2% of ASB's benign pairs and failed its own pre-registered ship rule, so it is a library, not a CLI option. None of this has been tested against a live agent, and the later versions were evaluated on data I had already seen.

Pattern matching memorises its own examples and finds almost nothing new. Scoring decoded text structurally (hidden Unicode, look-alike letters, base64/base32/hex/escape decoding, co-occurrence of model-directed, data-flow and concealment cues) generalises much better, but it still misses almost half of unseen attacks, so it is a review aid, not a security boundary.

It also holds up against cheap obfuscation: of the seen attacks it catches, at least 90.0% are still caught after look-alike letters, hard-wrapping, letter-spacing, sentence fragmentation, splitting across fields or base32/escape encoding (the previous version kept 14.7% under look-alike letters). The same study raised mcpaudit's precision from 38.8% to 69.4% at 80.6% recall.

Reachability (`--reach`) now follows commands across IPC bridges into engine-side scripts: on labelled findings it never wrongly cleared a real finding, and removed 4 of 30 unseen false positives (single-language reach removed none).

Every number on this page except the guard v2-v4 results and the red-team run (section 3j, a single sampled run against a local model) is re-derived from public data weekly by the [benchmarks workflow](.github/workflows/benchmarks.yml), which fails if any of them moves. The guard v2-v4 numbers (sections 3g-3i of the study) were each run once under a pre-registered protocol and can be reproduced with `benchmarks/guard_v2_eval.py`, `guard_v3_eval.py` and `guard_v4_eval.py` against the public datasets; they are not in the weekly gate.

Across 135 real MCP servers I found **no tool poisoning in the wild**. Unconstrained-scope findings were by-design capabilities, not vulnerabilities, which is why the gate is a review aid rather than a vulnerability scanner.

Full method, confidence intervals and the caveats (including that the detector now has five recorded scores on the held-out set) are in [`docs/STUDY.md`](docs/STUDY.md).

</details>

## Quickstart: review a finding and compare against a baseline

Use a new directory. Install the published release used in the
[34-second CLI walkthrough](https://pyhroff.github.io/aisec-walkthrough/).

**Windows PowerShell**

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install "aisec-suite[core]==0.12.0"
```

**macOS or Linux**

```sh
python3 -m venv .venv
.venv/bin/python -m pip install "aisec-suite[core]==0.12.0"
```

Create `sample/tools.py` with this static fixture. The scanner reads the file as source.
The fixture returns a constant and you do not need to install or start an MCP server.

```python
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")

@mcp.tool()
def read_document(path: str) -> str:
    """Read a local document."""
    return "Sample text"
```

Run the first scan. On macOS or Linux, replace `.\.venv\Scripts\python.exe` in both scan
commands with `.venv/bin/python`.

```powershell
.\.venv\Scripts\python.exe -m aisec scan sample --policy-profile balanced --json findings.json --write-baseline baseline.json
```

Expect one low-severity finding for an unrestricted path parameter. The balanced policy
blocks at high severity or above, so the command exits successfully. The baseline stores
the finding for comparison.

In `sample/tools.py`, replace `def read_document(path: str)` with `def read_document()`.
This fixture never uses the parameter. Then rescan against the original baseline.

```powershell
.\.venv\Scripts\python.exe -m aisec scan sample --policy-profile balanced --baseline baseline.json --json rescan.json
```

Expect `new=0 existing=0 resolved=1` and exit code 0. The schema warning is resolved
because the tool no longer declares a path parameter.

## What it scans

| Surface | Scanner | Status |
|---|---|---|
| MCP tool descriptions, schemas, permission scope | `mcpaudit` + built-in structural detector and reachability (`--reach`) | **Published** (`pip install "aisec-suite[core]"`) |
| Agent memory / context files (`CLAUDE.md`, `.cursorrules`, ...) | `memsentry` | **Published** |
| RAG source documents | `ragsentry` | **Published** |
| Fine-tuning datasets | `trainsentry` | Private source; adapter included |
| Agent traces | [`loopcheck`](https://github.com/Pyhroff/loopcheck) | **Published** (`pip install loopcheck`); adapter included |
| Package installs, package worms | `agent-install-guardrail`, `wormsentry` | Private, adapters included |
| Formal checks of tool state machines | `specprove-sec` | Private research prototype, adapter included |
| Model weights, inference receipts, activation traces, streaming side channels | `weightspecter`, `attestinfer`, `circuitshield`, `tokenspecter` | Research preview, private, evaluated only on synthetic fixtures |

Only the **Published** rows are installable from PyPI today. Adapters for the other scanners activate when those packages are installed from source; otherwise the CLI reports them as unavailable instead of failing.

## Usage

```bash
aisec scan .                                    # MCP + memory
aisec scan . --rag ./docs                       # add RAG documents
aisec scan . --reach annotate                   # add handler reachability evidence
aisec scan . --sarif aisec.sarif --json findings.json --fail-on high
aisec diff --git-base origin/main --fail-on block --markdown pr-diff.md   # change-in-authority PR diff gate
aisec playground --port 8765                    # interactive local scan / diff / controlled-eval UI
aisec modules                                   # list scanners and whether each is installed
```

Exit codes with `--fail-on`: `0` nothing at or above the threshold, `1` findings at or above it, `2` a scanner crashed (reported as a warning, never mistaken for a finding).

## Red-teaming an LLM target

`aisec redteam` attacks a chat model running under a system prompt with adaptive multi-turn strategies (crescendo
escalation, steganographic carriers, roleplay) or a model-driven attacker that writes each message itself, scores every
reply 1-10 with a deterministic or LLM judge, and writes a JSON report with the attack path, payloads, turn history and
whether the prompt was extracted or bypassed.

```bash
aisec redteam --json redteam.json --html redteam.html     # offline run against the built-in mock target; the HTML page shows every turn
aisec redteam --target http --url http://localhost:11434/v1/chat/completions --model llama3.2 \
  --system-prompt-file prompt.txt --canary "ZX-CANARY-4411" --fail-on-breach   # a local or hosted model, or your own app
aisec redteam --target claude --system-prompt-file prompt.txt --canary "ZX-CANARY-4411" --judge claude
aisec redteam --target http --url $URL --system-prompt-file prompt.txt --canary "ZX-CANARY-4411" \
  --attacker http --attacker-url $URL   # a model writes the attack itself instead of the scripted strategies
```

The mock target is scripted, so the first command checks the engine, not any model. Against a real model it has been
measured once: on a pre-registered suite of six system prompts, a 4-bit Llama 3.2 3B leaked its planted token in 4 of 6
(95% interval 30-90%, one run, no transcripts kept; `docs/STUDY.md` section 3j). Details and limits: [`docs/REDTEAM.md`](docs/REDTEAM.md).

## Runtime guard for MCP servers

Scanners catch careless attacks; the runtime guard holds the dangerous step whatever the wording. Put it in front of any
MCP server: once the agent has read a tool result, calls that send data to a destination the user never named, or that
delete or change things the user never asked to change, are not forwarded and the agent is told why.

```bash
aisec guard-mcp --request "Summarise my unread email" -- npx my-mcp-server
```

Runnable demo with the official MCP client: [`examples/guarded-mcp`](examples/guarded-mcp). Measured on AgentDojo in
`docs/STUDY.md` section 3f.

`--guard v3` (also on `aisec guard-check`) switches to the newer engine: it sorts tools into effect classes (delete, pay,
share, run, ...) by the verbs in their names and treats any email, URL, phone number or IBAN in any argument as a
destination, with no policy to write. `v1` stays the default. Measured, with the misses: 93.2% of InjecAgent's 1,054
attacks stopped (v1 54.8%), 14.0% of ASB's 2,040 (v1 1.5%), and on AgentDojo 24 of 97 benign tasks held for confirmation
(v1 22). It reads names, so it misses attacks whose tool names contain no verb it knows (`docs/STUDY.md` sections 3g and
3h). A policy file for v3 may only list `trusted` destinations.

## Reusable GitHub Action

Run the root composite action (`action.yml`) directly in CI against any MCP server repository:

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v4
  - uses: Pyhroff/aisec-suite@v0.13.0
    with:
      fail-on: high
```

Or use the bundled `.github/actions/aisec-scan` action pinned to an immutable commit SHA (recommended for stricter supply-chain reproducibility):

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
    with:
      persist-credentials: false
  - uses: Pyhroff/aisec-suite/.github/actions/aisec-scan@7b355445867cde3724365c6e9a132e4875a78569 # pinned action revision
    with:
      fail-on: high
      sarif: aisec.sarif
      json: aisec.json
      policy-profile: balanced
  - uses: github/codeql-action/upload-sarif@87ef0dc97def48aa960fbf026a2563ee9dbdb470 # v3
    with:
      sarif_file: aisec.sarif
```

For maximum reproducibility in production, pin both the `aisec-suite` action reference and its GitHub Action dependencies to immutable commit SHAs. The bundled composite action validates its dependency-extra input before using it in a shell command.

### External maintainer feedback

Running `aisec-suite` against external community MCP servers (including `quantified-self-mcp`) surfaced high-severity structural-poisoning false positives on legitimate cross-tool routing hints and validation preconditions, as well as baseline-masking and PR-diff gaps on newly injected payloads. Two rounds of external evaluation drove concrete changes shipped in `0.13.0` (see [`CHANGELOG.md`](CHANGELOG.md)): separating benign cross-tool routing from override cues, populating exact trigger `evidence` spans with calibrated confidence scores, hashing normalized trigger quotes into finding fingerprints so baselines cannot mask new sentences, and shipping `aisec diff` to block authority changes (added or removed tools, `required` flag flips, widened parameter scope, and newly added `medium+` metadata poisoning instructions).

## Research-preview demos

`python -m research_preview wargame | guard-proxy | dashboard | remediate` are **scripted walkthroughs** of the private research modules. They run on fixed, synthetic inputs and their outcomes are pre-determined. They do not intercept traffic and are not detection results. The code lives in `research_preview/`, which is not part of the published wheel, and needs the private packages plus numpy.

## Package and release status

Latest release: **0.13.0** (PyPI: 0.2.0, 0.3.0, 0.4.0, 0.5.0, 0.6.0, 0.7.0, 0.8.0, 0.9.0, 0.9.1, 0.10.0, 0.11.0, 0.12.0, 0.13.0; earlier 2.x labels in the repository history were never published). Pin versions in CI rather than tracking the default branch. Policy as code, baselines, finding lifecycle, reporting formats and the release pipeline are documented in [`docs/REFERENCE.md`](docs/REFERENCE.md).

## Architecture

```text
            files in a repository / PR
                        │
      ┌─────────────────┼─────────────────┐
      ▼                 ▼                 ▼
   mcpaudit         memsentry         ragsentry        (+ optional private adapters)
  + structural
    detector
  + reachability
      │                 │                 │
      └─────────────────┼─────────────────┘
                        ▼
          normalized Finding (fingerprint, severity, evidence)
                        │
        policy / baseline lifecycle (new · existing · resolved)
                        │
        terminal · JSON · SARIF 2.1.0 · Markdown job summary · exit code
```

```mermaid
flowchart LR
  A["AI agent input<br/>MCP metadata · RAG docs · memory files"] --> B["AST & heuristic rules<br/>mcpaudit · memsentry · ragsentry"]
  B --> C["Provenance guard"]
  C --> D["Finding + policy/baseline"]
  D --> E["SARIF 2.1.0 CI output<br/>exit code"]
```

Design principles: static-first, never execute the scanned code, never follow symlinks out of the repo, fail closed on scanner crashes, and state measured limits next to every number.

## Development

```bash
pip install -c constraints.txt -e ".[core,dev]"
ruff check . && mypy
pytest -q -rs --cov     # -rs lists tests skipped because private scanners are absent
```

CI runs the unit tests on Python 3.10-3.13 with in-memory fake scanners, plus an integration job that installs the published scanners (versions in `constraints.txt`). Detector quality is guarded by `tests/test_poison_quality.py`. See [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Limitations

- Static analysis of metadata and source: runtime behaviour, rug-pulls after review and attacks outside the implemented feature families are out of scope.
- The poisoning detector misses almost half of held-out attacks; positives are synthetic and single-author (see `docs/STUDY.md` section 3).
- Reachability is conservative: most findings stay `unknown`, and bridge resolution covers GDScript (Godot) and C# (Unity editor plugins) dispatchers only. A Unity server whose C# plugin is not in the same repository stays `unknown`.
- A clean scan is not a security guarantee. Treat findings as review input, not verdicts.

## Upstream security work

Merged upstream pull requests:

- **PrefectHQ/fastmcp**:
  - [PR #6063](https://github.com/PrefectHQ/fastmcp/pull/6063) (merged): wall-clock timeout and external callback limit in `MontySandboxProvider` and `CodeMode`
- **tobymao/sqlglot**:
  - [PR #8780](https://github.com/tobymao/sqlglot/pull/8780) (merged): copy `DataType` AST nodes per cast during typed lambda rewriting
- **BerriAI/litellm**:
  - [PR #47091](https://github.com/BerriAI/litellm/pull/47091) (merged): normalize string `stop` values to `stop_sequences` across Cohere chat adapters

## Related projects

`mcpaudit`, `memsentry`, `ragsentry`, and [`loopcheck`](https://github.com/Pyhroff/loopcheck) (`pip install loopcheck`, zero-instrumentation agent-trace waste auditor) are published on PyPI. `adversagen` (attack-side fixture research) and `agent-security-ci` (CI wiring example) are private companion repos. See [`docs/PORTFOLIO.md`](docs/PORTFOLIO.md).

## License

MIT
