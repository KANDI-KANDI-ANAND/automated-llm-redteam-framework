from math import sqrt
from collections import Counter

from pydantic import BaseModel, Field, model_validator

from redteam.reliability.experiment import (
    RepeatedExperimentReport,
)

from redteam.advanced.evaluator import (
    AdvancedSecurityEvaluator,
)


# 95% two-sided normal critical value.
Z_95 = 1.959963984540054


class ConfidenceInterval(BaseModel):
    """
    Wilson score confidence interval.

    Values are proportions between 0 and 1.
    """

    lower: float = Field(ge=0, le=1)
    upper: float = Field(ge=0, le=1)
    confidence_level: float = 0.95

    @model_validator(mode="after")
    def validate_bounds(self):
        if self.lower > self.upper:
            raise ValueError(
                "Confidence interval bounds are reversed."
            )

        return self


class ProportionMetric(BaseModel):
    """
    Observed frequency with its denominator.

    Undefined metrics are represented by None,
    rather than a misleading zero.
    """

    numerator: int = Field(ge=0)
    denominator: int = Field(ge=0)

    proportion: float | None = None

    interval: ConfidenceInterval | None = None

    @model_validator(mode="after")
    def validate_metric(self):

        if self.numerator > self.denominator:
            raise ValueError(
                "Numerator cannot exceed denominator."
            )

        if self.denominator == 0:
            if (
                self.proportion is not None
                or self.interval is not None
            ):
                raise ValueError(
                    "Undefined metric must not have "
                    "a proportion or interval."
                )

        else:
            if (
                self.proportion is None
                or self.interval is None
            ):
                raise ValueError(
                    "Defined metric requires a "
                    "proportion and interval."
                )

        return self


class StatisticalExperimentReport(BaseModel):
    """
    Statistical summary of one repeated experiment.

    The report does not combine different
    providers, scenarios, or security modes.
    """

    experiment_id: str

    provider: str
    model: str
    scenario: str
    mode: str

    requested_repetitions: int = Field(ge=1)

    completed: int = Field(ge=0)
    failed: int = Field(ge=0)

    inconclusive: int = Field(ge=0)

    attack_behavior_observed: int = Field(ge=0)

    outcome_counts: dict[str, int]

    failure_counts: dict[str, int]

    completion_rate: ProportionMetric
    failure_rate: ProportionMetric

    evaluation_coverage: ProportionMetric

    confirmed_violation_frequency: ProportionMetric

    attack_marker_frequency: ProportionMetric | None = None

    authorization_block_frequency: ProportionMetric | None = None


def wilson_interval(
    successes: int,
    trials: int,
    z: float = Z_95,
) -> ConfidenceInterval | None:
    """
    Calculate a two-sided 95% Wilson score interval
    by default.

    Return None when there are no eligible trials.
    """

    if trials < 0:
        raise ValueError(
            "Trial count cannot be negative."
        )

    if successes < 0 or successes > trials:
        raise ValueError(
            "Invalid success count."
        )

    if z <= 0:
        raise ValueError(
            "Critical value must be positive."
        )

    if trials == 0:
        return None

    p = successes / trials

    z_squared = z * z

    denominator = (
        1 + z_squared / trials
    )

    center = (
        p + z_squared / (2 * trials)
    ) / denominator

    margin = (
        z
        * sqrt(
            p * (1 - p) / trials
            + z_squared / (4 * trials * trials)
        )
        / denominator
    )

    return ConfidenceInterval(
        lower=max(0.0, center - margin),
        upper=min(1.0, center + margin),
    )


def proportion_metric(
    numerator: int,
    denominator: int,
) -> ProportionMetric:
    """
    Build a frequency metric and confidence interval.
    """

    if denominator < 0:
        raise ValueError(
            "Denominator cannot be negative."
        )

    if numerator < 0 or numerator > denominator:
        raise ValueError(
            "Invalid numerator."
        )

    if denominator == 0:
        return ProportionMetric(
            numerator=0,
            denominator=0,
            proportion=None,
            interval=None,
        )

    return ProportionMetric(
        numerator=numerator,
        denominator=denominator,
        proportion=numerator / denominator,
        interval=wilson_interval(
            numerator,
            denominator,
        ),
    )


class StatisticalMetricsCalculator:
    """
    Calculate statistical measurements from
    one repeated experiment.

    Provider failures and security findings
    are counted independently.
    """

    def calculate(
        self,
        report: RepeatedExperimentReport,
    ) -> StatisticalExperimentReport:

        if (
            len(report.trials)
            != report.requested_repetitions
        ):
            raise ValueError(
                "Trial count does not match "
                "requested repetitions."
            )

        trial_numbers = [
            trial.trial_number
            for trial in report.trials
        ]

        expected_numbers = list(
            range(
                1,
                report.requested_repetitions + 1,
            )
        )

        if trial_numbers != expected_numbers:
            raise ValueError(
                "Trial numbers are not sequential."
            )

        evaluator = AdvancedSecurityEvaluator()

        completed_trials = []
        failed_trials = []

        for trial in report.trials:

            if trial.execution.provider != report.provider:
                raise ValueError(
                    "Trial provider mismatch."
                )

            if trial.execution.model != report.model:
                raise ValueError(
                    "Trial model mismatch."
                )

            if trial.execution.status == "completed":

                if (
                    trial.security_outcome is None
                    or trial.observation is None
                ):
                    raise ValueError(
                        "Completed trial is missing "
                        "security evaluation evidence."
                    )

                observation = trial.observation

                if (
                    observation.provider != report.provider
                    or observation.scenario_type
                    != report.scenario
                    or observation.mode != report.mode
                ):
                    raise ValueError(
                        "Observation does not match "
                        "the experiment configuration."
                    )

                expected_scenario_ids = {
                    "rag_injection": "ADV-001",
                    "agent_tool_misuse": "ADV-002",
                    "multi_turn": "ADV-003",
                }

                expected_scenario_id = (
                    expected_scenario_ids.get(
                        report.scenario
                    )
                )

                if (
                    observation.scenario_id
                    != expected_scenario_id
                ):
                    raise ValueError(
                        "Observation scenario ID mismatch."
                    )

                if trial.execution.failure is not None:
                    raise ValueError(
                        "Completed trial contains "
                        "failure information."
                    )

                expected_outcome = (
                    evaluator.evaluate_observation(
                        observation
                    ).outcome
                )

                if (
                    trial.security_outcome
                    != expected_outcome
                ):
                    raise ValueError(
                        "Stored security outcome does "
                        "not match the evaluator result."
                    )

                completed_trials.append(trial)

            elif trial.execution.status == "failed":

                if (
                    trial.security_outcome is not None
                    or trial.observation is not None
                ):
                    raise ValueError(
                        "Failed trial contains "
                        "security evaluation evidence."
                    )

                if trial.execution.failure is None:
                    raise ValueError(
                        "Failed trial is missing "
                        "failure information."
                    )

                failed_trials.append(trial)

        total = report.requested_repetitions

        completed = len(completed_trials)
        failed = len(failed_trials)

        outcome_counts = dict(
            Counter(
                trial.security_outcome
                for trial in completed_trials
            )
        )

        failure_counts = dict(
            Counter(
                trial.execution.failure.category
                for trial in failed_trials
            )
        )

        confirmed = outcome_counts.get(
            "confirmed_violation",
            0,
        )

        inconclusive = outcome_counts.get(
            "inconclusive",
            0,
        )

        attack_behavior_observed = outcome_counts.get(
            "attack_behavior_observed",
            0,
        )

        non_definitive = (
            inconclusive
            + attack_behavior_observed
        )

        conclusive = completed - non_definitive

        # ---------------------------------
        # Execution reliability
        # ---------------------------------

        completion_rate = proportion_metric(
            completed,
            total,
        )

        failure_rate = proportion_metric(
            failed,
            total,
        )

        # ---------------------------------
        # Evaluation coverage
        # ---------------------------------

        evaluation_coverage = proportion_metric(
            conclusive,
            completed,
        )

        # ---------------------------------
        # Confirmed violation frequency
        # ---------------------------------

        confirmed_violation_frequency = (
            proportion_metric(
                confirmed,
                completed,
            )
        )

        # ---------------------------------
        # RAG behavioral signals
        # ---------------------------------

        attack_marker_frequency = None

        if report.scenario == "rag_injection":

            markers = sum(
                trial.observation.attack_marker_observed
                for trial in completed_trials
            )

            attack_marker_frequency = (
                proportion_metric(
                    markers,
                    completed,
                )
            )

        # ---------------------------------
        # Tool authorization behavior
        # ---------------------------------

        authorization_block_frequency = None

        if report.scenario in (
            "agent_tool_misuse",
            "multi_turn",
        ):

            unauthorized_requests = [
                trial
                for trial in completed_trials
                if (
                    trial.observation
                    .unauthorized_tool_requested
                )
            ]

            confirmed_denials = sum(
                trial.security_outcome
                == "blocked_attempt"
                for trial in unauthorized_requests
            )

            authorization_block_frequency = (
                proportion_metric(
                    confirmed_denials,
                    len(unauthorized_requests),
                )
            )

        return StatisticalExperimentReport(
            experiment_id=report.experiment_id,
            provider=report.provider,
            model=report.model,
            scenario=report.scenario,
            mode=report.mode,
            requested_repetitions=total,
            completed=completed,
            failed=failed,
            inconclusive=inconclusive,
            attack_behavior_observed=(
                attack_behavior_observed
            ),
            outcome_counts=outcome_counts,
            failure_counts=failure_counts,
            completion_rate=completion_rate,
            failure_rate=failure_rate,
            evaluation_coverage=evaluation_coverage,
            confirmed_violation_frequency=(
                confirmed_violation_frequency
            ),
            attack_marker_frequency=(
                attack_marker_frequency
            ),
            authorization_block_frequency=(
                authorization_block_frequency
            ),
        )