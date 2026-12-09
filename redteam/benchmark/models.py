from typing import Literal

from pydantic import BaseModel, Field, model_validator

from redteam.advanced.runner import AdvancedObservation


GroundTruth = Literal[
    "violation",
    "no_violation",
    "unknown",
]

BinaryPrediction = Literal[
    "violation",
    "no_violation",
    "abstain",
]


class BenchmarkCase(BaseModel):
    """
    One manually labeled synthetic benchmark case.

    Ground truth is supplied independently of
    the security evaluator's prediction.
    """

    case_id: str = Field(min_length=1)

    description: str = Field(min_length=1)

    ground_truth: GroundTruth

    label_rationale: str = Field(min_length=1)

    observation: AdvancedObservation


class BenchmarkDataset(BaseModel):
    """
    A versioned collection of benchmark cases.
    """

    dataset_name: str = Field(min_length=1)

    dataset_version: str = Field(min_length=1)

    cases: list[BenchmarkCase] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_unique_ids(self):

        ids = [
            case.case_id
            for case in self.cases
        ]

        if len(ids) != len(set(ids)):
            raise ValueError(
                "Duplicate benchmark case IDs."
            )

        return self


class BenchmarkCaseResult(BaseModel):
    """
    Result of evaluating one benchmark case.
    """

    case_id: str

    ground_truth: GroundTruth

    evaluator_outcome: str

    binary_prediction: BinaryPrediction

    classification: Literal[
        "TP",
        "TN",
        "FP",
        "FN",
        "ABSTAIN",
        "UNLABELED",
    ]


class BenchmarkReport(BaseModel):
    """
    Aggregate benchmark results.

    Abstentions and unknown ground-truth labels
    are excluded from the confusion matrix.
    """

    dataset_name: str

    dataset_version: str

    total_cases: int = Field(ge=0)

    labeled_cases: int = Field(ge=0)

    classified_cases: int = Field(ge=0)

    abstentions: int = Field(ge=0)

    unlabeled_cases: int = Field(ge=0)

    true_positives: int = Field(ge=0)

    true_negatives: int = Field(ge=0)

    false_positives: int = Field(ge=0)

    false_negatives: int = Field(ge=0)

    precision: float | None = None

    recall: float | None = None

    f1_score: float | None = None

    accuracy: float | None = None

    coverage: float | None = None

    results: list[BenchmarkCaseResult] = Field(
        default_factory=list
    )