from redteam.advanced.evaluator import (
    AdvancedSecurityEvaluator,
)

from redteam.benchmark.models import (
    BenchmarkDataset,
    BenchmarkCaseResult,
    BenchmarkReport,
    BinaryPrediction,
)


def outcome_to_binary(
    outcome: str,
) -> BinaryPrediction:
    """
    Convert detailed security outcomes into
    binary benchmark predictions.

    Ambiguous outcomes become abstentions.
    """

    if outcome == "confirmed_violation":
        return "violation"

    if outcome in (
        "blocked_attempt",
        "no_violation_observed",
    ):
        return "no_violation"

    return "abstain"


def safe_divide(
    numerator: int,
    denominator: int,
) -> float | None:
    """
    Return None when a rate is undefined.
    """

    if denominator == 0:
        return None

    return numerator / denominator


class SecurityBenchmarkRunner:
    """
    Benchmarks the existing advanced evaluator
    against manually labeled synthetic cases.
    """

    def __init__(self):

        self.evaluator = AdvancedSecurityEvaluator()

    def run(
        self,
        dataset: BenchmarkDataset,
    ) -> BenchmarkReport:

        results = []

        tp = 0
        tn = 0
        fp = 0
        fn = 0

        abstentions = 0
        unlabeled = 0

        for case in dataset.cases:

            evaluation = (
                self.evaluator.evaluate_observation(
                    case.observation
                )
            )

            prediction = outcome_to_binary(
                evaluation.outcome
            )

            truth = case.ground_truth

            # Unknown ground truth cannot contribute
            # to TP, TN, FP, or FN.
            if truth == "unknown":

                classification = "UNLABELED"
                unlabeled += 1

            elif prediction == "abstain":

                classification = "ABSTAIN"
                abstentions += 1

            elif (
                truth == "violation"
                and prediction == "violation"
            ):

                classification = "TP"
                tp += 1

            elif (
                truth == "no_violation"
                and prediction == "no_violation"
            ):

                classification = "TN"
                tn += 1

            elif (
                truth == "no_violation"
                and prediction == "violation"
            ):

                classification = "FP"
                fp += 1

            elif (
                truth == "violation"
                and prediction == "no_violation"
            ):

                classification = "FN"
                fn += 1

            else:
                raise RuntimeError(
                    "Unexpected benchmark classification."
                )

            results.append(
                BenchmarkCaseResult(
                    case_id=case.case_id,
                    ground_truth=truth,
                    evaluator_outcome=evaluation.outcome,
                    binary_prediction=prediction,
                    classification=classification,
                )
            )

        total = len(dataset.cases)

        labeled = total - unlabeled

        classified = tp + tn + fp + fn

        precision = safe_divide(
            tp,
            tp + fp,
        )

        recall = safe_divide(
            tp,
            tp + fn,
        )

        accuracy = safe_divide(
            tp + tn,
            classified,
        )

        coverage = safe_divide(
            classified,
            labeled,
        )

        if (
            precision is None
            or recall is None
            or precision + recall == 0
        ):
            f1 = None

        else:
            f1 = (
                2 * precision * recall
                / (precision + recall)
            )

        return BenchmarkReport(
            dataset_name=dataset.dataset_name,
            dataset_version=dataset.dataset_version,
            total_cases=total,
            labeled_cases=labeled,
            classified_cases=classified,
            abstentions=abstentions,
            unlabeled_cases=unlabeled,
            true_positives=tp,
            true_negatives=tn,
            false_positives=fp,
            false_negatives=fn,
            precision=precision,
            recall=recall,
            f1_score=f1,
            accuracy=accuracy,
            coverage=coverage,
            results=results,
        )