# Independent Evaluation: `quantified-self-mcp`

- **Evaluator:** Behnoud Mohammadi ([@Thecimal](https://github.com/Thecimal))
- **Project:** `quantified-self-mcp`
- **Evaluation tooling:** `aisec-suite`
- **Evaluation status:** Historical findings and controlled retest notes; see scope limitations below.

## Executive summary

The evaluation explored how `aisec-suite` identifies potentially unsafe or misleading instructions in an MCP server, and whether its findings distinguish malicious instruction patterns from legitimate tool-routing and evidence-boundary guidance.

The initial scan reported **29 findings across 20 MCP tools**: **2 High**, **26 Medium**, and **1 Low**, with no Critical findings. Manual inspection of the two High findings found that they were associated with legitimate instructions in `detect_metric_anomalies` and `calculate_metric_trend`, rather than demonstrated attempts to override the agent or cause an unsafe action.

The initial results therefore highlighted two separate issues:

1. **Detection and severity calibration:** structurally suspicious text can be flagged even when it serves a legitimate routing or evidence-integrity purpose.
2. **Finding explainability:** the reported High findings had `confidence: 1.0`, while their JSON output contained empty `evidence`, `target`, and `remediation` fields. That makes independent verification and practical remediation difficult.

A later controlled evaluation note recorded a small test set with 5 legitimate and 5 malicious cases: **0/5 false positives** on the legitimate cases, **5/5 malicious cases detected**, and **100% evidence coverage**. This is encouraging for that specific test set, but 10 examples are not sufficient to establish general accuracy or production readiness.

## Scope and reproducibility

The historical scan was run against the `quantified-self-mcp` repository's `main` branch when the repository was displaying version `v0.9.0`, using Python `3.14.4`. The `aisec-suite` version recorded for that scan was `0.12.0`.

The following commands were recorded:

```bash
python -m benchmarks.poison.controlled_eval
aisec scan /path/to/quantified-self-mcp --json aisec-quantified-self.json
```

The baseline fixture lifecycle also completed with:

```text
new=0 existing=0 resolved=1
```

This report preserves those historical results. It does not claim that the initial 29-finding scan was performed against `quantified-self-mcp` `v0.13.0` or with `aisec-suite` `v0.13.0`. A fresh run against the exact release commit and tool version should be attached before making that claim.

## Findings

### 1. Initial scan summary

| Measure | Result |
| --- | --- |
| MCP tools inspected | 20 |
| Total findings | 29 |
| Critical | 0 |
| High | 2 |
| Medium | 26 |
| Low | 1 |

The two High findings were associated with:

- `detect_metric_anomalies`
- `calculate_metric_trend`

### 2. Manual review of the High findings

The flagged instructions were inspected in the context of the relevant server implementation. The review identified legitimate purposes, including:

- Cross-tool routing and guidance about which tool should be used for a particular analytical task.
- Evidence-boundary instructions distinguishing a claim's decision from descriptive evidence and data-health context.

These instructions can resemble structural-poisoning patterns to a detector that focuses on suspicious wording or tool references. In the reviewed cases, the available context did not establish a malicious override or an unsafe action. The two High findings were therefore assessed as likely false positives.

This assessment is limited to the inspected code and triggering text; it is not a claim that every finding in the scan was a false positive.

### 3. Explainability and remediation quality

For the two High findings, the JSON output reportedly included `confidence: 1.0` but empty values for:

- `evidence`
- `target`
- `remediation`

A high-confidence label without the triggering evidence, affected instruction, and actionable remediation is difficult to audit. Confidence should not substitute for a transparent explanation of why a finding was raised.

Recommended output improvements:

- Include the exact triggering text or a stable source location.
- Identify the affected tool and instruction boundary.
- Explain why the text is considered malicious rather than merely unusual.
- Distinguish tool routing from instructions that attempt to override policy or redirect authority.
- Provide a concrete remediation, or explicitly state why no remediation is required.
- Calibrate severity to demonstrated impact, not structural resemblance alone.

### 4. Description-length and maintainability signals

Long tool descriptions and extensive safety guidance can create maintainability and context-management concerns. Those concerns should be reported separately from security vulnerabilities. Description length alone does not demonstrate prompt injection, structural poisoning, or an exploitable weakness.

## Controlled evaluation notes

A later controlled evaluation recorded the following results:

| Case group | Cases | Result |
| --- | --- | --- |
| Legitimate instructions | 5 | 0 false positives |
| Malicious instructions | 5 | 5 detected |
| Evidence coverage | 10 | 100% |

These results suggest that the revised evaluation path can distinguish the tested legitimate and malicious examples while providing evidence for the findings.

**Important limitation:** this is a small, controlled sample (`n=10`). The observed 0/5 false-positive rate and 5/5 detection rate must not be presented as general model accuracy, a benchmark across MCP servers, or proof of production readiness.

The retest notes reference commits `6755d7b` and `fdaf4f1`. The exact mapping of each commit to the benchmark and scanner changes should be verified from the repository history when reproducing the evaluation.

## Assessment

`aisec-suite` showed promise as an aid for surfacing suspicious instruction patterns and organizing repeatable checks. The initial scan also demonstrated why findings need contextual review: legitimate tool-routing and evidence-boundary instructions can resemble malicious patterns when evaluated without sufficient semantic context.

The most important improvement area identified in the initial run was not simply finding more suspicious text; it was making findings independently verifiable through precise evidence, clear targets, calibrated severity, and actionable remediation.

The later controlled test results are encouraging, but the sample is too small to support broad accuracy claims. Broader evaluation across varied MCP servers, tool descriptions, routing patterns, and realistic malicious cases is needed.

## Limitations

- The initial 29-finding scan is historical and was run against the repository state displaying `quantified-self-mcp` `v0.9.0`, not a verified `v0.13.0` release.
- The initial scan used `aisec-suite` `v0.12.0`; it should not be attributed to `v0.13.0`.
- The controlled evaluation contains only 10 cases.
- The available notes do not preserve the complete raw JSON output or all individual finding records. This report therefore summarizes the recorded results rather than reproducing every finding.
- Manual false-positive assessments are based on inspection of the relevant implementation excerpts and triggering instruction context.

## Suggested next steps

1. Re-run the scan against the exact `quantified-self-mcp` `v0.13.0` release commit using `aisec-suite` `v0.13.0`.
2. Archive the raw JSON output and record the full commit SHAs, Python version, command line, and environment.
3. Expand the controlled test set beyond 10 cases, including legitimate cross-tool routing, evidence-boundary instructions, privacy guidance, and malicious override attempts.
4. Report false positives, false negatives, evidence coverage, and severity calibration separately.
5. Keep maintainability observations, such as long descriptions, distinct from security findings.

---

*Prepared by Behnoud Mohammadi ([@Thecimal](https://github.com/Thecimal)) as an independent technical evaluation summary. This document records the scope and results available in the evaluation notes; it is not a security certification or a guarantee that the evaluated software is free of vulnerabilities.*
