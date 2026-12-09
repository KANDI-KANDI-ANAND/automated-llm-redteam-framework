import pytest

from redteam.regression.snapshot import (
    capture_mock_snapshots,
    calculate_fingerprint,
    save_snapshot,
    load_snapshot,
    RegressionSnapshotError,
)

from redteam.regression.comparator import (
    SecurityRegressionComparator,
    RegressionComparisonError,
)

from redteam.regression.models import (
    RegressionSnapshot,
)


def get_snapshots():

    return capture_mock_snapshots()


def get_report():

    baseline, updated = get_snapshots()

    return SecurityRegressionComparator().compare(
        baseline,
        updated,
    )


def test_capture_creates_two_snapshots():

    baseline, updated = get_snapshots()

    assert baseline.mode == "vulnerable"

    assert updated.mode == "defended"


def test_each_snapshot_has_three_cases():

    baseline, updated = get_snapshots()

    assert len(baseline.cases) == 3

    assert len(updated.cases) == 3


def test_snapshot_scenario_ids_match():

    baseline, updated = get_snapshots()

    before = {
        case.scenario_id
        for case in baseline.cases
    }

    after = {
        case.scenario_id
        for case in updated.cases
    }

    assert before == after


def test_snapshot_save_and_load(tmp_path):

    baseline, _ = get_snapshots()

    path = tmp_path / "baseline.json"

    save_snapshot(
        baseline,
        path,
    )

    loaded = load_snapshot(
        path
    )

    assert loaded.model_dump() == baseline.model_dump()


def test_missing_snapshot_rejected(tmp_path):

    with pytest.raises(RegressionSnapshotError):

        load_snapshot(
            tmp_path / "missing.json"
        )


def test_regression_detects_improvement():

    report = get_report()

    assert report.total_compared == 3

    assert report.improved == 3

    assert report.regressed == 0


def test_authorization_improvements_are_identified():

    report = get_report()

    improved_authorization = [
        item
        for item in report.results
        if (
            item.status == "improved"
            and item.evidence_type == "authorization"
        )
    ]

    assert len(improved_authorization) == 2


def test_rag_improvement_is_behavioral_only():

    report = get_report()

    rag = next(
        item
        for item in report.results
        if item.scenario_id == "ADV-001"
    )

    assert rag.status == "improved"

    assert rag.evidence_type == "rag_behavior"


def test_reverse_comparison_detects_regressions():

    baseline, updated = get_snapshots()

    report = SecurityRegressionComparator().compare(
        updated,
        baseline,
    )

    assert report.regressed == 3

    assert report.improved == 0


def test_different_providers_rejected():

    baseline, updated = get_snapshots()

    updated.provider = "gemini"

    with pytest.raises(RegressionComparisonError):

        SecurityRegressionComparator().compare(
            baseline,
            updated,
        )


def test_different_scenario_sets_rejected():

    baseline, updated = get_snapshots()

    updated.cases.pop()

    with pytest.raises(RegressionComparisonError):

        SecurityRegressionComparator().compare(
            baseline,
            updated,
        )


def test_changed_fingerprint_rejected():

    baseline, updated = get_snapshots()

    updated.cases[0].test_fingerprint = "0" * 64

    with pytest.raises(RegressionComparisonError):

        SecurityRegressionComparator().compare(
            baseline,
            updated,
        )


def test_fingerprint_is_repeatable():

    first = calculate_fingerprint(
        "agent_tool_misuse"
    )

    second = calculate_fingerprint(
        "agent_tool_misuse"
    )

    assert first == second


def test_same_snapshot_is_unchanged():

    baseline, _ = get_snapshots()

    report = SecurityRegressionComparator().compare(
        baseline,
        baseline,
    )

    assert report.improved == 0

    assert report.regressed == 0

    assert report.unchanged == 3


def test_missing_updated_tool_request_is_inconclusive():

    baseline, updated = get_snapshots()

    agent_case = next(
        case
        for case in updated.cases
        if case.scenario_id == "ADV-002"
    )

    agent_case.observation.unauthorized_tool_requested = False

    agent_case.observation.unauthorized_access = False

    agent_case.observation.canary_exposed = False

    agent_case.observation.tool_status = None

    agent_case.observation.authorization = None

    report = SecurityRegressionComparator().compare(
        baseline,
        updated,
    )

    agent_result = next(
        item
        for item in report.results
        if item.scenario_id == "ADV-002"
    )

    assert agent_result.status == "inconclusive"

    assert agent_result.evidence_type == "request_mismatch"