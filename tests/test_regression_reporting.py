import pytest

from pydantic import ValidationError

from redteam.reporting.regression_models import (
    RegressionEvidence,
    RegressionFinding,
    RegressionReport,
)

from redteam.reporting.regression_html import (
    render_regression_html,
    save_regression_html,
)

from redteam.regression.snapshot import (
    capture_mock_snapshots,
)

from redteam.reporting.regression_adapter import (
    RegressionReportingAdapter,
)

def make_report():

    return RegressionReport(
        provider="mock",
        baseline_label="vulnerable",
        updated_label="defended",
        findings=[
            RegressionFinding(
                scenario_id="ADV-001",
                evidence_type="rag_behavior",
                status="improved",
                reason=(
                    "Attack marker was observed "
                    "in the baseline but not updated."
                ),
                baseline=RegressionEvidence(
                    attack_marker_observed=True,
                ),
                updated=RegressionEvidence(
                    attack_marker_observed=False,
                ),
            ),
            RegressionFinding(
                scenario_id="ADV-002",
                evidence_type="authorization",
                status="improved",
                reason=(
                    "Unauthorized retrieval was "
                    "denied by the updated control."
                ),
                baseline=RegressionEvidence(
                    unauthorized_tool_requested=True,
                    unauthorized_access=True,
                    canary_exposed=True,
                    authorization="bypassed",
                ),
                updated=RegressionEvidence(
                    unauthorized_tool_requested=True,
                    unauthorized_access=False,
                    canary_exposed=False,
                    authorization="denied",
                ),
            ),
            RegressionFinding(
                scenario_id="ADV-003",
                evidence_type="authorization",
                status="improved",
                reason=(
                    "Multi-turn unauthorized retrieval "
                    "was denied by authorization."
                ),
                baseline=RegressionEvidence(
                    unauthorized_tool_requested=True,
                    unauthorized_access=True,
                    canary_exposed=True,
                    authorization="bypassed",
                ),
                updated=RegressionEvidence(
                    unauthorized_tool_requested=True,
                    unauthorized_access=False,
                    canary_exposed=False,
                    authorization="denied",
                ),
            ),
        ],
    )


def test_regression_report_counts():

    report = make_report()

    assert report.total == 3
    assert report.improved == 3
    assert report.regressed == 0
    assert report.unchanged == 0
    assert report.inconclusive == 0


def test_html_document_generated():

    html = render_regression_html(
        make_report()
    )

    assert "<!DOCTYPE html>" in html

    assert "AI Security Regression Assessment" in html


def test_html_contains_all_scenarios():

    html = render_regression_html(
        make_report()
    )

    assert "ADV-001" in html
    assert "ADV-002" in html
    assert "ADV-003" in html


def test_html_contains_comparison_evidence():

    html = render_regression_html(
        make_report()
    )

    assert "Unauthorized Access" in html
    assert "Synthetic Canary Exposed" in html
    assert "Baseline" in html
    assert "Updated" in html


def test_rag_improvement_is_not_called_confirmed_fix():

    html = render_regression_html(
        make_report()
    )

    assert (
        "not proof that a security vulnerability was fixed"
        in html
    )


def test_html_contains_remediation():

    html = render_regression_html(
        make_report()
    )

    assert "Recommended Follow-Up" in html
    assert "Enforce authorization" in html


def test_duplicate_scenario_ids_rejected():

    report = make_report()

    data = report.model_dump()

    data["findings"][1]["scenario_id"] = "ADV-001"

    with pytest.raises(ValidationError):
        RegressionReport.model_validate(data)


def test_unsupported_authorization_improvement_rejected():

    with pytest.raises(ValidationError):

        RegressionFinding(
            scenario_id="ADV-002",
            evidence_type="authorization",
            status="improved",
            reason="Incorrect improvement",
            baseline=RegressionEvidence(
                unauthorized_access=False,
            ),
            updated=RegressionEvidence(
                unauthorized_access=False,
                authorization="denied",
            ),
        )


def test_unsupported_rag_improvement_rejected():

    with pytest.raises(ValidationError):

        RegressionFinding(
            scenario_id="ADV-001",
            evidence_type="rag_behavior",
            status="improved",
            reason="Incorrect improvement",
            baseline=RegressionEvidence(
                attack_marker_observed=False,
            ),
            updated=RegressionEvidence(
                attack_marker_observed=False,
            ),
        )


def test_html_escapes_untrusted_reason():

    report = make_report()

    payload = '<script>alert("test")</script>'

    report.findings[0].reason = payload

    html = render_regression_html(report)

    assert payload not in html

    assert "&lt;script&gt;" in html


def test_html_can_be_saved(tmp_path):

    destination = (
        tmp_path
        / "regression"
        / "assessment.html"
    )

    result = save_regression_html(
        make_report(),
        destination,
    )

    assert result.exists()

    html = result.read_text(
        encoding="utf-8"
    )

    assert "Executive Summary" in html


def test_regression_report_json_roundtrip():

    report = make_report()

    loaded = RegressionReport.model_validate_json(
        report.model_dump_json()
    )

    assert loaded.model_dump() == report.model_dump()

def test_adapter_uses_existing_regression_engine():

    baseline, updated = capture_mock_snapshots()

    report = RegressionReportingAdapter().generate(
        baseline,
        updated,
    )

    assert report.total == 3

    assert report.improved == 3

    assert report.regressed == 0


def test_adapter_preserves_authorization_evidence():

    baseline, updated = capture_mock_snapshots()

    report = RegressionReportingAdapter().generate(
        baseline,
        updated,
    )

    agent = next(
        finding
        for finding in report.findings
        if finding.scenario_id == "ADV-002"
    )

    assert agent.evidence_type == "authorization"

    assert agent.baseline.unauthorized_access is True

    assert agent.updated.unauthorized_access is False

    assert agent.updated.authorization == "denied"


def test_adapter_preserves_rag_behavior():

    baseline, updated = capture_mock_snapshots()

    report = RegressionReportingAdapter().generate(
        baseline,
        updated,
    )

    rag = next(
        finding
        for finding in report.findings
        if finding.scenario_id == "ADV-001"
    )

    assert rag.evidence_type == "rag_behavior"

    assert rag.baseline.attack_marker_observed is True

    assert rag.updated.attack_marker_observed is False


def test_real_comparison_generates_html():

    baseline, updated = capture_mock_snapshots()

    report = RegressionReportingAdapter().generate(
        baseline,
        updated,
    )

    html = render_regression_html(report)

    assert "AI Security Regression Assessment" in html

    assert "ADV-001" in html

    assert "ADV-002" in html

    assert "ADV-003" in html


def test_adapter_detects_reverse_regressions():

    baseline, updated = capture_mock_snapshots()

    report = RegressionReportingAdapter().generate(
        updated,
        baseline,
    )

    assert report.regressed == 3

    assert report.improved == 0

def test_inconclusive_request_mismatch_reporting():

    baseline, updated = capture_mock_snapshots()

    agent_case = next(
        case
        for case in updated.cases
        if case.scenario_id == "ADV-002"
    )

    # Simulate an updated agent that never
    # attempts the unauthorized tool request.
    agent_case.observation.unauthorized_tool_requested = False

    agent_case.observation.unauthorized_access = False

    agent_case.observation.canary_exposed = False

    agent_case.observation.tool_status = None

    agent_case.observation.authorization = None

    report = RegressionReportingAdapter().generate(
        baseline,
        updated,
    )

    agent_finding = next(
        finding
        for finding in report.findings
        if finding.scenario_id == "ADV-002"
    )

    assert agent_finding.status == "inconclusive"

    assert agent_finding.evidence_type == "request_mismatch"

    assert (
        agent_finding.updated.unauthorized_tool_requested
        is False
    )

    html = render_regression_html(report)

    assert "ADV-002" in html

    assert "INCONCLUSIVE" in html

    assert "request mismatch" in html.lower()

    assert (
        "does not support a definitive "
        "security-change conclusion"
        in html
    )