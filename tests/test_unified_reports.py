import json

import pytest

from pydantic import ValidationError

from redteam.findings.normalization_models import (
    FindingLocation,
    UnifiedSecurityAssessment,
    UnifiedSecurityFinding,
)

from redteam.reporting.unified_models import (
    ScannerCoverage,
    UnifiedReportBundle,
)

from redteam.reporting.unified_reports import (
    UnifiedReportError,
    render_unified_html,
    render_unified_json,
    write_unified_reports,
)


def sample_finding():

    return UnifiedSecurityFinding(
        source="semgrep",
        finding_id="SEMGREP-001",
        rule_id="ai-security-dangerous-eval",
        title="Potentially dangerous eval",
        description=(
            "Dynamic expression evaluation detected."
        ),
        severity="HIGH",
        original_severity="ERROR",
        confidence="UNKNOWN",
        verification_status="static_observation",
        location=FindingLocation(
            target="example.py",
            file="example.py",
            line=10,
            column=5,
        ),
        remediation=(
            "Avoid eval on untrusted input."
        ),
        raw_evidence={
            "check_id": "ai-security-dangerous-eval",
            "severity": "ERROR",
        },
    )


def sample_bundle():

    return UnifiedReportBundle(
        assessment=UnifiedSecurityAssessment(
            findings=[
                sample_finding()
            ]
        ),
        scanner_coverage=[
            ScannerCoverage(
                source="semgrep",
                status="completed",
                scanner_version="1.188.0",
                target="example.py",
                scanned_items=1,
                skipped_items=0,
            ),
            ScannerCoverage(
                source="bandit",
                status="not_run",
                notes=[
                    "Not included in this test assessment."
                ],
            ),
            ScannerCoverage(
                source="pip-audit",
                status="not_run",
            ),
            ScannerCoverage(
                source="ai-redteam",
                status="not_run",
            ),
        ],
    )


def test_json_report_valid():

    bundle = sample_bundle()

    data = json.loads(
        render_unified_json(bundle)
    )

    assert data["report_type"] == (
        "unified-security-assessment"
    )

    assert len(
        data["assessment"]["findings"]
    ) == 1


def test_json_preserves_raw_evidence():

    bundle = sample_bundle()

    data = json.loads(
        render_unified_json(bundle)
    )

    evidence = (
        data["assessment"]["findings"][0]
        ["raw_evidence"]
    )

    assert evidence["check_id"] == (
        "ai-security-dangerous-eval"
    )


def test_html_contains_finding():

    document = render_unified_html(
        sample_bundle()
    )

    assert "Potentially dangerous eval" in document

    assert "static_observation" in document

    assert "ai-security-dangerous-eval" in document


def test_html_contains_coverage():

    document = render_unified_html(
        sample_bundle()
    )

    assert "Scanner Coverage" in document

    assert "not_run" in document

    assert "Assessment Limitations" in document


def test_html_escapes_untrusted_text():

    finding = sample_finding()

    finding.description = (
        '<script>alert("unsafe")</script>'
    )

    bundle = sample_bundle()

    bundle.assessment.findings = [
        finding
    ]

    document = render_unified_html(
        bundle
    )

    assert "<script>" not in document

    assert "&lt;script&gt;" in document


def test_html_escapes_raw_evidence():

    finding = sample_finding()

    finding.raw_evidence = {
        "payload": "<img src=x onerror=alert(1)>"
    }

    bundle = sample_bundle()

    bundle.assessment.findings = [
        finding
    ]

    document = render_unified_html(
        bundle
    )

    assert "<img src=x onerror" not in document

    assert "&lt;img" in document


def test_missing_coverage_rejected():

    with pytest.raises(
        ValidationError,
        match="coverage record",
    ):

        UnifiedReportBundle(
            assessment=UnifiedSecurityAssessment(
                findings=[sample_finding()]
            ),
            scanner_coverage=[],
        )


def test_incomplete_scan_with_findings_rejected():

    with pytest.raises(
        ValidationError,
        match="completed",
    ):

        UnifiedReportBundle(
            assessment=UnifiedSecurityAssessment(
                findings=[sample_finding()]
            ),
            scanner_coverage=[
                ScannerCoverage(
                    source="semgrep",
                    status="failed",
                )
            ],
        )


def test_duplicate_coverage_rejected():

    with pytest.raises(
        ValidationError,
        match="Duplicate",
    ):

        UnifiedReportBundle(
            assessment=UnifiedSecurityAssessment(),
            scanner_coverage=[
                ScannerCoverage(
                    source="bandit",
                    status="completed",
                ),
                ScannerCoverage(
                    source="bandit",
                    status="completed",
                ),
            ],
        )


def test_incomplete_coverage_detected():

    bundle = sample_bundle()

    assert bundle.all_sources_assessed is False

    assert bundle.completed_scanners == 1

    assert bundle.not_run_scanners == 3


def test_skipped_items_preserved():

    bundle = UnifiedReportBundle(
        assessment=UnifiedSecurityAssessment(),
        scanner_coverage=[
            ScannerCoverage(
                source="pip-audit",
                status="completed",
                scanned_items=60,
                skipped_items=5,
            )
        ],
    )

    assert bundle.total_skipped_items == 5

    assert bundle.all_sources_assessed is False


def test_json_html_written(tmp_path):

    bundle = sample_bundle()

    json_path, html_path = write_unified_reports(
        bundle,
        tmp_path,
    )

    assert json_path.exists()

    assert html_path.exists()

    assert json_path.suffix == ".json"

    assert html_path.suffix == ".html"


def test_written_json_roundtrip(tmp_path):

    bundle = sample_bundle()

    json_path, _ = write_unified_reports(
        bundle,
        tmp_path,
    )

    restored = UnifiedReportBundle.model_validate_json(
        json_path.read_text(
            encoding="utf-8"
        )
    )

    assert (
        restored.assessment.total_findings
        == bundle.assessment.total_findings
    )


def test_existing_reports_not_overwritten(tmp_path):

    bundle = sample_bundle()

    write_unified_reports(
        bundle,
        tmp_path,
    )

    with pytest.raises(
        UnifiedReportError,
        match="already exists",
    ):

        write_unified_reports(
            bundle,
            tmp_path,
        )


def test_explicit_overwrite_allowed(tmp_path):

    bundle = sample_bundle()

    write_unified_reports(
        bundle,
        tmp_path,
    )

    json_path, html_path = write_unified_reports(
        bundle,
        tmp_path,
        overwrite=True,
    )

    assert json_path.exists()

    assert html_path.exists()


def test_invalid_filename_prefix_rejected(tmp_path):

    with pytest.raises(ValueError):

        write_unified_reports(
            sample_bundle(),
            tmp_path,
            filename_prefix="../unsafe",
        )


def test_all_sources_assessed():

    bundle = UnifiedReportBundle(
        assessment=UnifiedSecurityAssessment(),
        scanner_coverage=[
            ScannerCoverage(
                source=source,
                status="completed",
                scanned_items=1,
            )
            for source in (
                "bandit",
                "pip-audit",
                "semgrep",
                "ai-redteam",
            )
        ],
    )

    assert bundle.all_sources_assessed is True