from aisec.model import Finding
from aisec.summary import to_markdown


def test_markdown_report_contains_triage_and_remediation():
    finding = Finding(
        scanner="mcpaudit",
        rule="permission_scope",
        severity="high",
        message="tool has excessive access",
        file="server.py",
        line=12,
        remediation="Restrict the tool to its required path.",
    )
    report = to_markdown([finding], 2, [], 1)
    assert "Triage queue" in report
    assert "P1" in report
    assert "Restrict the tool" in report
    assert "2" in report


def test_markdown_report_is_safe_for_table_cells():
    finding = Finding(
        scanner="test|scanner",
        rule="bad|rule",
        severity="medium",
        message="line\nvalue",
        file="demo.py",
    )
    report = to_markdown([finding], 0, ["warning|value"])
    assert "test\\|scanner" in report
    assert "bad\\|rule" in report
    assert "warning\\|value" in report


def test_headline_counts_every_severity():
    findings = [Finding("mcpaudit", "x", "critical", "m", "a.py", 1), Finding("mcpaudit", "y", "high", "m", "b.py", 2)]
    headline = to_markdown(findings, 3, []).split("### Triage")[0]
    assert "1 critical" in headline and "1 high" in headline


def test_markdown_report_shows_critical_high_and_category_breakdown():
    findings = [
        Finding("aisec", "structural_poisoning: model-directed content", "high", "m", "a.py", 4, evidence="trigger='x'", confidence=0.82),
        Finding("mcpaudit", "maintainability: Unusually long tool description", "low", "m2", "a.py", 9, evidence="tool=foo", confidence=0.45),
    ]
    report = to_markdown(findings, 2, [])
    assert "0 critical" in report and "1 high" in report
    assert "review-aid heuristic" in report and "maintainability warning" in report
    assert "0.82" in report and "trigger='x'" in report
