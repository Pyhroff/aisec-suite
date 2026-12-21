from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


_CONTENT_FINGERPRINT_PREFIXES = (
    "structural_poisoning:",
    "description_scan:",
    "instruction_injection:",
    "hidden_payload:",
    "fake_remediation:",
    "retrieval_manipulation:",
)


def _evidence_fingerprint_key(rule: str, evidence: str) -> str:
    """Return stable trigger text for content-based rules (excludes dynamic scores and reachability notes)."""
    if not evidence or not rule.startswith(_CONTENT_FINGERPRINT_PREFIXES):
        return ""
    head = evidence.split(" | weights:", 1)[0]
    return " ".join(head.split()).lower()


@dataclass
class Finding:
    scanner: str  # mcpaudit | memsentry | ragsentry
    rule: str  # e.g. "permission_scope: Unscoped filesystem access"
    severity: str  # low | medium | high | critical
    message: str
    file: str  # path relative to the scan root
    line: int = 1
    evidence: str = ""  # trigger quote or reachability note
    confidence: float = 1.0
    target: str = ""
    remediation: str = ""

    @property
    def fingerprint(self) -> str:
        """Stable across line shifts, while binding content findings to their triggering quote."""
        parts = [
            self.scanner,
            self.rule,
            self.file.replace("\\", "/"),
            self.message,
        ]
        ev_key = _evidence_fingerprint_key(self.rule, self.evidence)
        if ev_key:
            parts.append(ev_key)
        raw = "\x1f".join(parts)
        return hashlib.sha256(raw.encode()).hexdigest()[:32]

    def to_dict(self) -> dict:
        data = {**asdict(self), "fingerprint": self.fingerprint}
        data["confidence"] = max(0.0, min(1.0, float(self.confidence)))
        return data


def at_least(severity: str, threshold: str) -> bool:
    return SEVERITY_ORDER[severity] >= SEVERITY_ORDER[threshold]
