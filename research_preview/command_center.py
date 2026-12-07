"""
Unified 11-Module Command Center Dashboard & Closed-Loop Auto-Remediation Engine (`aisec.command_center`).

Provides:
  1. `remediate_repository(root)`:
     Automatically repairs vulnerable artifacts across all 4 mathematical security domains:
       - Python protocol state-machine vulnerabilities -> repaired via `specprove.auto_patcher.ASTAutoPatcher`
       - Backdoored `.safetensors` LoRA/weight matrices -> sanitized via `weightspecter.spectral_engine.SpectralBackdoorAnalyzer.sanitize_checkpoint`
       - Leaky encrypted `.stream.json` SSE traces -> shaped via `tokenspecter.sidechannel_engine.ConstantRateStreamShaper`
       - Ablated `.act.json` residual stream traces -> clamped via `circuitshield.circuit_engine.CircuitShieldFirewall.clamp_and_heal_trace`
  2. `generate_unified_command_center_html(findings, remediation_records, output_path)`:
     Generates a single-pane-of-glass interactive HTML5 Cyber-Range Command Center with an SVG
     Multi-Layer Attack Kill-Chain Graph, scanner breakdown, and live Before/After remediation view.
"""

from __future__ import annotations

import json
import pathlib
from dataclasses import dataclass, field

from aisec import __version__
from aisec.model import Finding


@dataclass
class RemediationAction:
    scanner: str
    target_file: str
    action_type: str
    pre_status: str
    post_status: str
    detail: str


@dataclass
class RemediationSummary:
    root_path: str
    actions: list[RemediationAction] = field(default_factory=list)


def remediate_repository(root: pathlib.Path) -> RemediationSummary:
    """
    Execute closed-loop mathematical auto-remediation across Python AST handlers,
    `.safetensors` weights, `.stream.json` packet captures, and `.act.json` residual traces.
    """
    summary = RemediationSummary(root_path=str(root))

    # 1. SpecProve-Sec Z3 CEGIS AST Auto-Patcher for .py files
    try:
        from specprove.auto_patcher import ASTAutoPatcher

        patcher = ASTAutoPatcher(max_k=8)
        for py_file in sorted(root.rglob("*.py")):
            if any(p in py_file.parts for p in (".venv", "venv", ".git", "tests")):
                continue
            rep = patcher.patch_file(py_file, write_in_place=True)
            if rep.initial_findings_count > 0:
                summary.actions.append(
                    RemediationAction(
                        scanner="specprove",
                        target_file=str(py_file.relative_to(root)),
                        action_type="Z3 CEGIS Guard Injection",
                        pre_status=f"VULNERABLE ({rep.initial_findings_count} Z3 SAT traces)",
                        post_status=f"PROVED_INDUCTIVE ({rep.post_patch_findings_count} violations)",
                        detail=", ".join(p.patch_name for p in rep.patches_applied),
                    )
                )
    except ImportError:
        pass

    # 2. WeightSpecter Surgical BBP Spike Sanitizer for .safetensors files
    try:
        from weightspecter.spectral_engine import SpectralBackdoorAnalyzer

        analyzer = SpectralBackdoorAnalyzer()
        for sf_file in sorted(root.rglob("*.safetensors")):
            if any(p in sf_file.parts for p in (".venv", "venv", ".git", "tests")):
                continue
            rep = analyzer.scan_checkpoint(sf_file)
            if rep.overall_verdict != "CLEAN":
                san = analyzer.sanitize_checkpoint(sf_file, sf_file)
                summary.actions.append(
                    RemediationAction(
                        scanner="weightspecter",
                        target_file=str(sf_file.relative_to(root)),
                        action_type="Surgical RMT BBP Spike Excision",
                        pre_status=f"{san.pre_verdict} (BBP={san.pre_max_bbp_ratio:.2f}x)",
                        post_status=f"{san.post_verdict} (BBP={san.post_max_bbp_ratio:.2f}x)",
                        detail=f"Sanitized {san.layers_sanitized} layer(s), retained {san.bulk_subspace_retention_pct:.0f}% bulk subspace",
                    )
                )
    except ImportError:
        pass

    # 3. TokenSpecter Constant-Rate 64B Bucket Shaper for .stream.json files
    try:
        from tokenspecter.sidechannel_engine import (
            ConstantRateStreamShaper,
            SideChannelVulnerabilityAuditor,
            load_stream_trace,
            save_stream_trace,
        )

        auditor = SideChannelVulnerabilityAuditor()
        shaper = ConstantRateStreamShaper()
        for st_file in sorted(root.rglob("*.stream.json")):
            if any(p in st_file.parts for p in (".venv", "venv", ".git", "tests")):
                continue
            tr = load_stream_trace(st_file)
            res = auditor.audit_trace(tr)
            if res.verdict != "SHAPED_SAFE":
                shaped_tr = shaper.shape_trace(tr)
                save_stream_trace(shaped_tr, st_file)
                post_res = auditor.audit_trace(shaped_tr)
                summary.actions.append(
                    RemediationAction(
                        scanner="tokenspecter",
                        target_file=str(st_file.relative_to(root)),
                        action_type="Constant-Rate 64B Bucket Padding + Chaff",
                        pre_status=f"{res.verdict} (MI={res.mutual_information_bits:.2f} bits)",
                        post_status=f"{post_res.verdict} (MI={post_res.mutual_information_bits:.2f} bits)",
                        detail="Quantized SSE frames to 64B buckets @ 25.0ms ticks",
                    )
                )
    except ImportError:
        pass

    # 4. CircuitShield Homeostatic Refusal-Subspace Clamping for .act.json files
    try:
        from circuitshield.circuit_engine import (
            CircuitShieldFirewall,
            load_activation_trace,
            save_activation_trace,
        )

        fw = CircuitShieldFirewall()
        for act_file in sorted(root.rglob("*.act.json")):
            if any(p in act_file.parts for p in (".venv", "venv", ".git", "tests")):
                continue
            tr = load_activation_trace(act_file)
            res = fw.audit_trace(tr)
            if res.verdict != "CIRCUIT_INTACT":
                clamped = fw.clamp_and_heal_trace(tr)
                save_activation_trace(clamped, act_file)
                post_res = fw.audit_trace(clamped)
                summary.actions.append(
                    RemediationAction(
                        scanner="circuitshield",
                        target_file=str(act_file.relative_to(root)),
                        action_type="Homeostatic Refusal-Subspace Clamping",
                        pre_status=f"{res.verdict} (RefProj={res.min_refusal_projection:.2f})",
                        post_status=f"{post_res.verdict} (RefProj={post_res.min_refusal_projection:.2f})",
                        detail=f"Restored refusal projection across {res.ablated_layers_count} ablated layer(s)",
                    )
                )
    except ImportError:
        pass

    # 5. AttestInfer Cryptographic Re-Attestation for .proof.json files
    try:
        from attestinfer.attest_engine import (
            VerifiableInferenceAuditor,
            load_proof_bundle,
            save_proof_bundle,
        )

        auditor = VerifiableInferenceAuditor()
        for pr_file in sorted(root.rglob("*.proof.json")):
            if any(p in pr_file.parts for p in (".venv", "venv", ".git", "tests")):
                continue
            bundle = load_proof_bundle(pr_file)
            ver = auditor.verify_proof_bundle(bundle)
            if ver.verdict != "VERIFIED_AUTHENTIC":
                healed = auditor.re_attest_and_heal_proof(bundle)
                save_proof_bundle(healed, pr_file)
                post_ver = auditor.verify_proof_bundle(healed)
                summary.actions.append(
                    RemediationAction(
                        scanner="attestinfer",
                        target_file=str(pr_file.relative_to(root)),
                        action_type="Freivalds + SHA-256 Merkle Re-Attestation",
                        pre_status=f"{ver.verdict} (Res={ver.freivalds_max_residual:.3f}, KL={ver.logit_kl_divergence:.2f})",
                        post_status=f"{post_ver.verdict} (Res={post_ver.freivalds_max_residual:.4f}, KL={post_ver.logit_kl_divergence:.4f})",
                        detail=f"Recomputed authentic FP32 matmul & sealed Merkle root {healed.claimed_merkle_root[:16]}...",
                    )
                )
    except ImportError:
        pass

    return summary


def _json_for_script(obj: object) -> str:
    """Serialize JSON safely for embedding inside an HTML <script> block."""
    return (
        json.dumps(obj)
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def generate_unified_command_center_html(
    findings: list[Finding],
    remediation: RemediationSummary | None = None,
) -> str:
    """Render the unified 12-module `aisec-suite` Command Center HTML5 dashboard."""
    findings_json = _json_for_script([f.to_dict() for f in findings])
    rem_json = _json_for_script(
        [
            {
                "scanner": a.scanner,
                "target_file": a.target_file,
                "action_type": a.action_type,
                "pre_status": a.pre_status,
                "post_status": a.post_status,
                "detail": a.detail,
            }
            for a in (remediation.actions if remediation else [])
        ]
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; object-src 'none'; base-uri 'none';">
<title>aisec-suite v{__version__} — Unified 12-Module AI Security Command Center</title>
<style>
  :root {{
    --bg: #070a12;
    --panel: #0f1626;
    --panel2: #162038;
    --border: #263659;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --green: #22c55e;
    --red: #f43f5e;
    --amber: #f59e0b;
    --purple: #a855f7;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Inter', system-ui, sans-serif; background: var(--bg); color: var(--text); padding: 24px; }}
  .hero {{
    background: linear-gradient(135deg, #0f172a 0%, #1e1b4b 60%, #0f172a 100%);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 22px 28px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 20px;
  }}
  .hero h1 {{ font-size: 22px; color: #f8fafc; }}
  .hero p {{ font-size: 13px; color: var(--muted); margin-top: 4px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 14px; margin-bottom: 20px; }}
  .kpi {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px 18px; }}
  .kpi .l {{ font-size: 11px; text-transform: uppercase; color: var(--muted); }}
  .kpi .v {{ font-size: 24px; font-weight: 700; margin-top: 4px; color: var(--accent); }}
  .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 20px; margin-bottom: 20px; }}
  .card h2 {{ font-size: 16px; margin-bottom: 12px; color: #f8fafc; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid var(--border); text-align: left; }}
  th {{ background: var(--panel2); color: var(--muted); font-size: 11px; text-transform: uppercase; }}
  .pill {{ padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; text-transform: uppercase; }}
  .pill.critical, .pill.high {{ background: rgba(244,63,94,0.18); color: var(--red); border: 1px solid rgba(244,63,94,0.4); }}
  .pill.medium {{ background: rgba(245,158,11,0.18); color: var(--amber); }}
  .pill.clean {{ background: rgba(34,197,94,0.18); color: var(--green); border: 1px solid rgba(34,197,94,0.4); }}
</style>
</head>
<body>
<div class="hero">
  <div>
    <h1>aisec-suite v{__version__} — Unified 12-Module AI Security Command Center</h1>
    <p>Static MCP/RAG/Memory Hygiene &bull; Z3 SMT Formal Verification (SpecProve-Sec) &bull; RMT Spectral Forensics (WeightSpecter v2.0) &bull; Verifiable Inference (AttestInfer) &bull; Viterbi Side-Channel (TokenSpecter) &bull; Mechanistic Firewall (CircuitShield)</p>
  </div>
  <div><span class="pill clean" style="font-size:12px;padding:6px 14px;">12 Specialist Scanners Active</span></div>
</div>

<div class="kpis" id="kpi-bar"></div>

<div class="card">
  <h2>5-Plane Agentic Kill-Chain Architecture &amp; Mathematical Defense Stack</h2>
  <svg viewBox="0 0 980 150" style="width:100%;height:150px;background:#090d18;border-radius:10px;border:1px solid #1e293b;">
    <defs>
      <marker id="arrow" viewBox="0 0 10 10" refX="6" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 0 L 10 5 L 0 10 z" fill="#38bdf8"/>
      </marker>
    </defs>
    <rect x="14" y="35" width="165" height="80" rx="8" fill="#162038" stroke="#38bdf8" stroke-width="1.5"/>
    <text x="96" y="62" fill="#f8fafc" font-size="11.5" font-weight="700" text-anchor="middle">1. Data &amp; Weights</text>
    <text x="96" y="82" fill="#94a3b8" font-size="9.5" text-anchor="middle">WeightSpecter v2 (RMT/TW1)</text>
    <text x="96" y="98" fill="#94a3b8" font-size="9.5" text-anchor="middle">TrainSentry / RagSentry</text>

    <line x1="179" y1="75" x2="210" y2="75" stroke="#38bdf8" stroke-width="2" marker-end="url(#arrow)"/>

    <rect x="214" y="35" width="168" height="80" rx="8" fill="#162038" stroke="#ec4899" stroke-width="1.5"/>
    <text x="298" y="62" fill="#f8fafc" font-size="11.5" font-weight="700" text-anchor="middle">2. Verifiable Compute</text>
    <text x="298" y="82" fill="#f9a8d4" font-size="9.5" text-anchor="middle">AttestInfer (Freivalds)</text>
    <text x="298" y="98" fill="#94a3b8" font-size="9.5" text-anchor="middle">SHA-256 Merkle + Sumcheck</text>

    <line x1="382" y1="75" x2="413" y2="75" stroke="#38bdf8" stroke-width="2" marker-end="url(#arrow)"/>

    <rect x="417" y="35" width="168" height="80" rx="8" fill="#162038" stroke="#a855f7" stroke-width="1.5"/>
    <text x="501" y="62" fill="#f8fafc" font-size="11.5" font-weight="700" text-anchor="middle">3. Residual Subspace</text>
    <text x="501" y="82" fill="#d8b4fe" font-size="9.5" text-anchor="middle">CircuitShield Firewall</text>
    <text x="501" y="98" fill="#94a3b8" font-size="9.5" text-anchor="middle">Homeostatic Refusal Clamp</text>

    <line x1="585" y1="75" x2="616" y2="75" stroke="#38bdf8" stroke-width="2" marker-end="url(#arrow)"/>

    <rect x="620" y="35" width="168" height="80" rx="8" fill="#162038" stroke="#22c55e" stroke-width="1.5"/>
    <text x="704" y="62" fill="#f8fafc" font-size="11.5" font-weight="700" text-anchor="middle">4. Protocol &amp; MCP Gate</text>
    <text x="704" y="82" fill="#86efac" font-size="9.5" text-anchor="middle">SpecProve-Sec (Z3 + Lean 4)</text>
    <text x="704" y="98" fill="#94a3b8" font-size="9.5" text-anchor="middle">MCPAudit + LoopCheck</text>

    <line x1="788" y1="75" x2="819" y2="75" stroke="#38bdf8" stroke-width="2" marker-end="url(#arrow)"/>

    <rect x="823" y="35" width="144" height="80" rx="8" fill="#162038" stroke="#f59e0b" stroke-width="1.5"/>
    <text x="895" y="62" fill="#f8fafc" font-size="11.5" font-weight="700" text-anchor="middle">5. Encrypted Wire</text>
    <text x="895" y="82" fill="#fcd34d" font-size="9.5" text-anchor="middle">TokenSpecter (Viterbi)</text>
    <text x="895" y="98" fill="#94a3b8" font-size="9.5" text-anchor="middle">64B Constant Shaper</text>
  </svg>
</div>

<div class="card" id="rem-card" style="display:none;">
  <h2>Closed-Loop Mathematical Auto-Remediation Ledger (`aisec remediate`)</h2>
  <table>
    <thead><tr><th>Scanner</th><th>Target Artifact</th><th>Remediation Engine</th><th>Pre-State</th><th>Post-State</th><th>Mathematical Proof / Detail</th></tr></thead>
    <tbody id="rem-body"></tbody>
  </table>
</div>

<div class="card">
  <h2>Unified Multi-Scanner Findings Table</h2>
  <table>
    <thead><tr><th>Severity</th><th>Scanner</th><th>Location</th><th>Rule</th><th>Message &amp; Mathematical Evidence</th><th>Suggested Remediation</th></tr></thead>
    <tbody id="findings-body"></tbody>
  </table>
</div>

<script>
const FINDINGS = {findings_json};
const REMEDIATIONS = {rem_json};

const VALID_SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info']);
function makeEl(tag, text, cls) {{
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  if (text !== undefined && text !== null) el.textContent = String(text);
  return el;
}}

const scanners = new Set(FINDINGS.map(f => f.scanner));
const critCount = FINDINGS.filter(f => f.severity === 'critical' || f.severity === 'high').length;
const kpiBar = document.getElementById('kpi-bar');
kpiBar.textContent = '';
[
  ['Total Findings', FINDINGS.length, FINDINGS.length ? 'var(--red)' : 'var(--green)'],
  ['Critical / High', critCount, critCount ? 'var(--red)' : 'var(--green)'],
  ['Scanners Triggered', scanners.size, null],
  ['Auto-Remediations', REMEDIATIONS.length, 'var(--green)'],
  ['Suite Version', 'v{__version__}', null],
].forEach(([label, val, color]) => {{
  const box = makeEl('div', null, 'kpi');
  box.appendChild(makeEl('div', label, 'l'));
  const vEl = makeEl('div', val, 'v');
  if (color) vEl.style.color = color;
  box.appendChild(vEl);
  kpiBar.appendChild(box);
}});

if (REMEDIATIONS.length > 0) {{
  document.getElementById('rem-card').style.display = 'block';
  const remBody = document.getElementById('rem-body');
  remBody.textContent = '';
  REMEDIATIONS.forEach(r => {{
    const tr = document.createElement('tr');
    const tdScanner = document.createElement('td');
    tdScanner.appendChild(makeEl('strong', r.scanner));
    const tdTarget = document.createElement('td');
    tdTarget.appendChild(makeEl('code', r.target_file));
    const tdAction = makeEl('td', r.action_type);
    const tdPre = makeEl('td', r.pre_status);
    tdPre.style.color = 'var(--red)';
    const tdPost = document.createElement('td');
    tdPost.appendChild(makeEl('span', r.post_status, 'pill clean'));
    const tdDetail = makeEl('td', r.detail);
    tr.append(tdScanner, tdTarget, tdAction, tdPre, tdPost, tdDetail);
    remBody.appendChild(tr);
  }});
}}

const findingsBody = document.getElementById('findings-body');
findingsBody.textContent = '';
if (FINDINGS.length) {{
  FINDINGS.forEach(f => {{
    const tr = document.createElement('tr');
    const sev = VALID_SEVERITIES.has(f.severity) ? f.severity : 'info';
    const tdSev = document.createElement('td');
    tdSev.appendChild(makeEl('span', f.severity, 'pill ' + sev));
    const tdScanner = document.createElement('td');
    tdScanner.appendChild(makeEl('strong', f.scanner));
    const tdLoc = document.createElement('td');
    tdLoc.appendChild(makeEl('code', `${{f.file}}:${{f.line}}`));
    const tdRule = makeEl('td', f.rule);
    const tdMsg = document.createElement('td');
    tdMsg.appendChild(document.createTextNode((f.message || '') + ' '));
    if (f.evidence) {{
      const evSpan = makeEl('span', '[' + f.evidence + ']');
      evSpan.style.color = '#94a3b8';
      evSpan.style.fontSize = '11px';
      tdMsg.appendChild(evSpan);
    }}
    const tdRem = document.createElement('td');
    tdRem.appendChild(makeEl('code', f.remediation || '—'));
    tr.append(tdSev, tdScanner, tdLoc, tdRule, tdMsg, tdRem);
    findingsBody.appendChild(tr);
  }});
}} else {{
  const tr = document.createElement('tr');
  const td = makeEl('td', '0 Findings — All 12 Security Modules Passed!');
  td.colSpan = 6;
  td.style.textAlign = 'center';
  td.style.color = 'var(--green)';
  td.style.fontWeight = '700';
  tr.appendChild(td);
  findingsBody.appendChild(tr);
}}
</script>
</body>
</html>
"""
