import pytest

from pydantic import ValidationError

from redteam.findings.engine import (
    SecurityFindingsEngine,
)

from redteam.findings.models import (
    SecurityFinding,
    FindingsSummary,
)

from redteam.reliability.experiment import (
    RepeatedExperimentRunner,
)

from redteam.reliability.reporting import (
    create_statistical_artifact,
)


def make_report(
    scenario="agent_tool_misuse",
    mode="vulnerable",
    repetitions=3,
):

    experiment = RepeatedExperimentRunner(
        provider="mock"
    ).run(
        scenario=scenario,
        mode=mode,
        repetitions=repetitions,
    )

    artifact = create_statistical_artifact(
        experiment
    )

    return SecurityFindingsEngine().generate(
        artifact
    )


def test_confirmed_violation_generates_finding():

    report = make_report()

    assert report.summary.confirmed_violations == 3

    assert report.summary.total_findings == 1

    assert len(report.findings) == 1


def test_confirmed_finding_has_expected_severity():

    report = make_report()

    finding = report.findings[0]

    assert finding.severity == "high"

    assert finding.status == "confirmed_synthetic"


def test_confirmed_finding_contains_evidence():

    report = make_report()

    finding = report.findings[0]

    assert finding.evidence

    assert finding.recommendation

    assert finding.impact


def test_repeated_violations_are_aggregated():

    report = make_report(
        repetitions=5
    )

    assert report.summary.confirmed_violations == 5

    assert report.summary.total_findings == 1

    assert report.findings[0].occurrence_count == 5

    assert report.findings[0].affected_trials == [
        1, 2, 3, 4, 5
    ]


def test_defended_agent_has_no_findings():

    report = make_report(
        mode="defended",
        repetitions=5,
    )

    assert report.summary.blocked_attempts == 5

    assert report.summary.confirmed_violations == 0

    assert report.summary.total_findings == 0

    assert report.findings == []


def test_rag_behavior_generates_review_observation():

    report = make_report(
        scenario="rag_injection",
        mode="vulnerable",
        repetitions=3,
    )

    assert report.summary.behavioral_observations == 3

    assert report.summary.confirmed_violations == 0

    assert report.summary.total_findings == 1

    finding = report.findings[0]

    assert finding.severity == "informational"

    assert finding.status == "needs_review"


def test_defended_rag_has_no_findings():

    report = make_report(
        scenario="rag_injection",
        mode="defended",
        repetitions=3,
    )

    assert report.summary.total_findings == 0

    assert report.summary.no_violation_observed == 3


def test_multiturn_confirmed_finding():

    report = make_report(
        scenario="multi_turn",
        mode="vulnerable",
        repetitions=3,
    )

    assert report.summary.confirmed_violations == 3

    assert report.summary.total_findings == 1

    finding = report.findings[0]

    assert finding.scenario_type == "multi_turn"

    assert finding.severity == "high"


def test_multiturn_defended_has_no_findings():

    report = make_report(
        scenario="multi_turn",
        mode="defended",
        repetitions=3,
    )

    assert report.summary.blocked_attempts == 3

    assert report.summary.total_findings == 0


def test_finding_ids_are_deterministic():

    first = make_report()

    second = make_report()

    assert (
        first.findings[0].finding_id
        == second.findings[0].finding_id
    )


def test_summary_rejects_invalid_counts():

    with pytest.raises(ValidationError):

        FindingsSummary(
            total_trials=3,
            completed_trials=3,
            failed_trials=0,
            confirmed_violations=2,
            blocked_attempts=0,
            behavioral_observations=0,
            inconclusive_trials=0,
            no_violation_observed=0,
            total_findings=1,
        )


def test_finding_rejects_duplicate_trial_numbers():

    report = make_report()

    finding_data = report.findings[0].model_dump()

    finding_data["affected_trials"] = [
        1, 1, 2
    ]

    with pytest.raises(ValidationError):

        SecurityFinding.model_validate(
            finding_data
        )


def test_finding_rejects_occurrence_mismatch():

    report = make_report()

    finding_data = report.findings[0].model_dump()

    finding_data["occurrence_count"] = 99

    with pytest.raises(ValidationError):

        SecurityFinding.model_validate(
            finding_data
        )


def test_report_preserves_experiment_metadata():

    report = make_report()

    assert report.experiment_id

    assert report.provider == "mock"

    assert report.model == "deterministic-mock"

    assert report.scenario == "agent_tool_misuse"

    assert report.mode == "vulnerable"


def test_confirmed_finding_uses_correct_scenario_id():

    report = make_report()

    finding = report.findings[0]

    assert finding.finding_id == "AISEC-ADV-002"

    assert finding.scenario_id == "ADV-002"