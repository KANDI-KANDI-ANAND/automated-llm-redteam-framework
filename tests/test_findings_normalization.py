import pytest

from pydantic import ValidationError

from redteam.findings.normalization_models import (
    UnifiedSecurityFinding,
    FindingLocation,
    UnifiedSecurityAssessment,
)

from redteam.findings.normalizers import (
    normalize_ai_finding,
    normalize_bandit,
    normalize_pip_audit,
    normalize_semgrep,
)

from redteam.findings.unified_engine import (
    UnifiedFindingsEngine,
)

from redteam.tools.bandit_models import (
    BanditScanResult,
)

from redteam.tools.pip_audit_models import (
    DependencyAuditResult,
)

from redteam.tools.semgrep_models import (
    SemgrepScanResult,
)

from redteam.findings.models import SecurityFinding


def sample_bandit_result():

    return BanditScanResult(
        scanner_version="1.9.4",
        target="example.py",
        return_code=1,
        scanned_files=1,
        issues=[
            {
                "test_id": "B602",
                "test_name": "subprocess_shell",
                "filename": "example.py",
                "line_number": 10,
                "issue_text": "Shell execution detected.",
                "issue_severity": "HIGH",
                "issue_confidence": "HIGH",
            }
        ],
    )


def sample_dependency_result():

    return DependencyAuditResult(
        scanner_version="2.10.1",
        source="test-environment",
        return_code=1,
        dependencies=[
            {
                "name": "example-package",
                "version": "1.0.0",
                "vulns": [
                    {
                        "id": "PYSEC-TEST-001",
                        "aliases": ["CVE-TEST-0001"],
                        "fix_versions": ["1.0.1"],
                    }
                ],
            }
        ],
    )


def sample_semgrep_result():

    return SemgrepScanResult(
        scanner_version="1.188.0",
        target="example.py",
        rules_path="rules.yml",
        return_code=0,
        findings=[
            {
                "check_id": "ai-security-dangerous-eval",
                "path": "example.py",
                "start": {
                    "line": 10,
                    "col": 5,
                },
                "end": {
                    "line": 10,
                    "col": 20,
                },
                "extra": {
                    "message": "Dynamic eval detected.",
                    "severity": "ERROR",
                },
            }
        ],
    )


def sample_ai_finding():

    return {
        "finding_id": "AISEC-ADV-002",
        "title": "Unauthorized Protected Document Retrieval",
        "severity": "HIGH",
        "status": "confirmed_synthetic",
        "description": (
            "Unauthorized synthetic data retrieval "
            "confirmed in a controlled mock environment."
        ),
        "scenario_id": "agent_tool_misuse",
        "recommendation": (
            "Enforce authorization before retrieval."
        ),
        "evidence": {
            "completed_trials": 5,
        },
    }


def test_bandit_normalization():

    findings = normalize_bandit(
        sample_bandit_result()
    )

    assert len(findings) == 1

    finding = findings[0]

    assert finding.source == "bandit"
    assert finding.rule_id == "B602"
    assert finding.severity == "HIGH"
    assert finding.confidence == "HIGH"
    assert finding.verification_status == "static_observation"


def test_bandit_evidence_preserved():

    finding = normalize_bandit(
        sample_bandit_result()
    )[0]

    assert finding.raw_evidence["test_id"] == "B602"

    assert finding.location.line == 10


def test_dependency_normalization():

    findings = normalize_pip_audit(
        sample_dependency_result()
    )

    assert len(findings) == 1

    finding = findings[0]

    assert finding.source == "pip-audit"

    assert finding.verification_status == "dependency_advisory"

    assert finding.severity == "UNKNOWN"

    assert finding.location.package == "example-package"


def test_dependency_fix_preserved():

    finding = normalize_pip_audit(
        sample_dependency_result()
    )[0]

    assert "1.0.1" in finding.remediation

    assert "CVE-TEST-0001" in finding.references


def test_semgrep_normalization():

    findings = normalize_semgrep(
        sample_semgrep_result()
    )

    assert len(findings) == 1

    finding = findings[0]

    assert finding.source == "semgrep"

    assert finding.severity == "HIGH"

    assert finding.original_severity == "ERROR"

    assert finding.verification_status == "static_observation"


def test_semgrep_location_preserved():

    finding = normalize_semgrep(
        sample_semgrep_result()
    )[0]

    assert finding.location.line == 10

    assert finding.location.column == 5


def test_ai_finding_normalization():

    finding = normalize_ai_finding(
        sample_ai_finding()
    )

    assert finding.source == "ai-redteam"

    assert finding.finding_id == "AISEC-ADV-002"

    assert finding.verification_status == "confirmed_synthetic"

    assert finding.severity == "HIGH"


def test_ai_evidence_preserved():

    finding = normalize_ai_finding(
        sample_ai_finding()
    )

    assert (
        finding.raw_evidence["evidence"]["completed_trials"]
        == 5
    )


def test_invalid_ai_finding_rejected():

    with pytest.raises(ValueError):

        normalize_ai_finding({
            "finding_id": "AISEC-001",
            "title": "Invalid",
            "severity": "HIGH",
            "status": "confirmed_real_world",
        })


def test_static_finding_cannot_be_confirmed_synthetic():

    with pytest.raises(ValidationError):

        UnifiedSecurityFinding(
            source="bandit",
            finding_id="BANDIT-B602",
            rule_id="B602",
            title="Shell execution",
            description="Potential shell injection",
            severity="HIGH",
            verification_status="confirmed_synthetic",
            location=FindingLocation(
                target="example.py"
            ),
        )


def test_engine_deduplicates_identical_evidence():

    finding = normalize_bandit(
        sample_bandit_result()
    )[0]

    assessment = UnifiedFindingsEngine().generate(
        [finding, finding]
    )

    assert assessment.total_findings == 1


def test_engine_preserves_different_scanners():

    bandit = normalize_bandit(
        sample_bandit_result()
    )[0]

    semgrep = normalize_semgrep(
        sample_semgrep_result()
    )[0]

    assessment = UnifiedFindingsEngine().generate(
        [bandit, semgrep]
    )

    assert assessment.total_findings == 2


def test_all_sources_aggregated():

    findings = []

    findings.extend(
        normalize_bandit(sample_bandit_result())
    )

    findings.extend(
        normalize_pip_audit(sample_dependency_result())
    )

    findings.extend(
        normalize_semgrep(sample_semgrep_result())
    )

    findings.append(
        normalize_ai_finding(sample_ai_finding())
    )

    assessment = UnifiedFindingsEngine().generate(
        findings
    )

    assert assessment.total_findings == 4

    assert assessment.source_counts == {
        "bandit": 1,
        "pip-audit": 1,
        "semgrep": 1,
        "ai-redteam": 1,
    }


def test_severity_summary():

    findings = [
        normalize_bandit(sample_bandit_result())[0],
        normalize_pip_audit(sample_dependency_result())[0],
        normalize_semgrep(sample_semgrep_result())[0],
        normalize_ai_finding(sample_ai_finding()),
    ]

    assessment = UnifiedFindingsEngine().generate(
        findings
    )

    assert assessment.severity_counts["HIGH"] == 3

    assert assessment.severity_counts["UNKNOWN"] == 1


def test_json_roundtrip():

    findings = [
        normalize_bandit(sample_bandit_result())[0],
        normalize_ai_finding(sample_ai_finding()),
    ]

    original = UnifiedFindingsEngine().generate(
        findings
    )

    serialized = original.model_dump_json(
        indent=2
    )

    restored = UnifiedSecurityAssessment.model_validate_json(
        serialized
    )

    assert restored.model_dump() == original.model_dump()

@pytest.mark.parametrize(
    "original_severity, expected_severity",
    [
        ("critical", "CRITICAL"),
        ("high", "HIGH"),
        ("medium", "MEDIUM"),
        ("low", "LOW"),
        ("informational", "INFO"),
    ],
)
def test_real_ai_finding_severity_mapping(
    original_severity,
    expected_severity,
):

    finding = SecurityFinding(
        finding_id="AISEC-TEST-001",
        title="Controlled AI Security Observation",
        category="AI Security",
        severity=original_severity,
        status="needs_review",
        scenario_id="TEST-001",
        scenario_type="rag_injection",
        provider="mock",
        model="mock-model",
        mode="test",
        description="Controlled security observation.",
        evidence=["Test evidence recorded."],
        affected_trials=[1],
        occurrence_count=1,
        impact="Security impact requires review.",
        recommendation="Investigate the observed behavior.",
        severity_rationale="Test severity classification.",
    )

    normalized = normalize_ai_finding(finding)

    assert normalized.source == "ai-redteam"
    assert normalized.severity == expected_severity

    assert (
        normalized.original_severity
        == original_severity
    )

    assert (
        normalized.verification_status
        == "needs_review"
    )


@pytest.mark.parametrize(
    "status",
    [
        "confirmed_synthetic",
        "confirmed_observed",
        "needs_review",
    ],
)
def test_real_ai_finding_status_mapping(status):

    finding = SecurityFinding(
        finding_id="AISEC-TEST-002",
        title="Controlled Agent Security Finding",
        category="Agent Authorization",
        severity="high",
        status=status,
        scenario_id="TEST-002",
        scenario_type="agent_tool_misuse",
        provider="mock",
        model="mock-model",
        mode="test",
        description="Controlled agent security evidence.",
        evidence=["Protected retrieval test evidence."],
        affected_trials=[1],
        occurrence_count=1,
        impact="Potential unauthorized retrieval.",
        recommendation="Enforce server-side authorization.",
        severity_rationale="Provisional severity.",
    )

    normalized = normalize_ai_finding(finding)

    assert normalized.verification_status == status

    assert normalized.finding_id == finding.finding_id

    assert normalized.raw_evidence["provider"] == "mock"

    assert normalized.raw_evidence["evidence"] == [
        "Protected retrieval test evidence."
    ]