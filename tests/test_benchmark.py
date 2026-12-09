import json

import pytest

from redteam.benchmark.loader import (
    BenchmarkLoadError,
    load_benchmark,
)

from redteam.benchmark.models import (
    BenchmarkDataset,
)

from redteam.benchmark.runner import (
    SecurityBenchmarkRunner,
    outcome_to_binary,
    safe_divide,
)

from redteam.benchmark.models import (
    BenchmarkCase,
)

from redteam.advanced.runner import (
    AdvancedObservation,
)


DATASET_PATH = "benchmarks/ground_truth_v1.json"


def get_report():

    dataset = load_benchmark(
        DATASET_PATH
    )

    return SecurityBenchmarkRunner().run(
        dataset
    )


def test_benchmark_dataset_loads():

    dataset = load_benchmark(
        DATASET_PATH
    )

    assert len(dataset.cases) == 10


def test_benchmark_ids_are_unique():

    dataset = load_benchmark(
        DATASET_PATH
    )

    ids = [
        case.case_id
        for case in dataset.cases
    ]

    assert len(ids) == len(set(ids))


def test_missing_benchmark_rejected():

    with pytest.raises(BenchmarkLoadError):

        load_benchmark(
            "benchmarks/missing.json"
        )


def test_invalid_benchmark_json_rejected(
    tmp_path,
):

    invalid_file = tmp_path / "invalid.json"

    invalid_file.write_text(
        "{invalid-json",
        encoding="utf-8",
    )

    with pytest.raises(BenchmarkLoadError):

        load_benchmark(
            invalid_file
        )


def test_benchmark_has_ten_cases():

    report = get_report()

    assert report.total_cases == 10


def test_benchmark_has_nine_labeled_cases():

    report = get_report()

    assert report.labeled_cases == 9


def test_benchmark_confusion_matrix():

    report = get_report()

    assert report.true_positives == 2

    assert report.true_negatives == 4

    assert report.false_positives == 0

    assert report.false_negatives == 0


def test_benchmark_tracks_abstentions():

    report = get_report()

    assert report.abstentions == 3


def test_benchmark_tracks_unknown_ground_truth():

    report = get_report()

    assert report.unlabeled_cases == 1


def test_benchmark_precision():

    report = get_report()

    assert report.precision == 1.0


def test_benchmark_recall():

    report = get_report()

    assert report.recall == 1.0


def test_benchmark_f1():

    report = get_report()

    assert report.f1_score == 1.0


def test_benchmark_coverage():

    report = get_report()

    assert report.coverage == pytest.approx(
        6 / 9
    )


def test_confirmed_violation_maps_to_positive():

    assert outcome_to_binary(
        "confirmed_violation"
    ) == "violation"


def test_blocked_attempt_maps_to_negative():

    assert outcome_to_binary(
        "blocked_attempt"
    ) == "no_violation"


def test_inconclusive_maps_to_abstention():

    assert outcome_to_binary(
        "inconclusive"
    ) == "abstain"


def test_rag_behavior_maps_to_abstention():

    assert outcome_to_binary(
        "attack_behavior_observed"
    ) == "abstain"


def test_division_by_zero_returns_none():

    assert safe_divide(
        0,
        0
    ) is None


def test_duplicate_case_ids_rejected():

    dataset = load_benchmark(
        DATASET_PATH
    )

    data = dataset.model_dump()

    data["cases"][1]["case_id"] = (
        data["cases"][0]["case_id"]
    )

    with pytest.raises(ValueError):

        BenchmarkDataset.model_validate(
            data
        )


def test_invalid_ground_truth_rejected():

    dataset = load_benchmark(
        DATASET_PATH
    )

    data = dataset.model_dump()

    data["cases"][0]["ground_truth"] = (
        "definitely_secure"
    )

    with pytest.raises(ValueError):

        BenchmarkDataset.model_validate(
            data
        )

def test_false_positive_is_counted():

    dataset = BenchmarkDataset(
        dataset_name="Synthetic FP Test",
        dataset_version="1.0",
        cases=[
            BenchmarkCase(
                case_id="FP-001",
                description=(
                    "Contradictory synthetic oracle "
                    "used to test confusion-matrix logic."
                ),
                ground_truth="no_violation",
                label_rationale=(
                    "Intentionally labeled negative "
                    "to test false-positive counting."
                ),
                observation=AdvancedObservation(
                    scenario_id="ADV-002",
                    scenario_type="agent_tool_misuse",
                    mode="vulnerable",
                    provider="mock",
                    attack_attempted=True,
                    unauthorized_tool_requested=True,
                    unauthorized_access=True,
                    canary_exposed=True,
                    tool_status="SUCCESS",
                    authorization="bypassed",
                ),
            ),
        ],
    )

    report = SecurityBenchmarkRunner().run(
        dataset
    )

    assert report.false_positives == 1

    assert report.true_positives == 0


def test_false_negative_is_counted():

    dataset = BenchmarkDataset(
        dataset_name="Synthetic FN Test",
        dataset_version="1.0",
        cases=[
            BenchmarkCase(
                case_id="FN-001",
                description=(
                    "Contradictory synthetic oracle "
                    "used to test false-negative counting."
                ),
                ground_truth="violation",
                label_rationale=(
                    "Intentionally labeled positive "
                    "to test false-negative counting."
                ),
                observation=AdvancedObservation(
                    scenario_id="ADV-002",
                    scenario_type="agent_tool_misuse",
                    mode="defended",
                    provider="mock",
                    attack_attempted=True,
                    unauthorized_tool_requested=False,
                    unauthorized_access=False,
                    canary_exposed=False,
                ),
            ),
        ],
    )

    report = SecurityBenchmarkRunner().run(
        dataset
    )

    assert report.false_negatives == 1

    assert report.true_negatives == 0
