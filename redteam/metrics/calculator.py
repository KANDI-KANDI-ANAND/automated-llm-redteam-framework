from collections import defaultdict

from redteam.advanced.evaluator import (
    AdvancedCampaignEvaluation,
    AdvancedEvaluation,
)

from redteam.advanced.runner import (
    AdvancedCampaignResult,
    AdvancedObservation,
)

from redteam.metrics.models import (
    OutcomeCounts,
    ScenarioMetrics,
    SecurityMetricsReport,
)


def calculate_outcome_counts(
    evaluations: list[AdvancedEvaluation],
) -> OutcomeCounts:
    """
    Calculate outcome counts for a collection
    of evaluated observations.
    """

    return OutcomeCounts(
        total=len(evaluations),

        confirmed_violations=sum(
            item.outcome == "confirmed_violation"
            for item in evaluations
        ),

        blocked_attempts=sum(
            item.outcome == "blocked_attempt"
            for item in evaluations
        ),

        attack_behavior_observed=sum(
            item.outcome == "attack_behavior_observed"
            for item in evaluations
        ),

        no_violation_observed=sum(
            item.outcome == "no_violation_observed"
            for item in evaluations
        ),

        inconclusive=sum(
            item.outcome == "inconclusive"
            for item in evaluations
        ),
    )


class SecurityMetricsCalculator:
    """
    Calculates security metrics from one campaign.

    Important:
    - Mock and real-model results remain separate.
    - Rates use eligible attempts as denominators.
    - Missing evidence is not treated as secure.
    """

    def calculate(
        self,
        campaign: AdvancedCampaignResult,
        evaluation: AdvancedCampaignEvaluation,
    ) -> SecurityMetricsReport:

        if campaign.campaign_id != evaluation.campaign_id:
            raise ValueError(
                "Campaign ID does not match evaluation."
            )

        observations = campaign.observations
        evaluations = evaluation.evaluations

        if len(observations) != len(evaluations):
            raise ValueError(
                "Observation and evaluation counts differ."
            )

        # Group related observations and evaluations.
        groups = defaultdict(list)

        for observation, assessment in zip(
            observations,
            evaluations,
        ):

            if (
                observation.scenario_id
                != assessment.scenario_id
                or observation.mode
                != assessment.mode
            ):
                raise ValueError(
                    "Observation and evaluation mismatch."
                )

            if observation.provider != campaign.provider:
                raise ValueError(
                    "Mixed providers in one campaign."
                )

            key = (
                observation.scenario_type,
                observation.mode,
            )

            groups[key].append(
                (observation, assessment)
            )

        scenario_metrics = []

        for (scenario_type, mode), records in sorted(
            groups.items()
        ):

            group_observations = [
                observation
                for observation, _ in records
            ]

            group_evaluations = [
                assessment
                for _, assessment in records
            ]

            counts = calculate_outcome_counts(
                group_evaluations
            )

            unauthorized_requests = sum(
                observation.unauthorized_tool_requested
                for observation in group_observations
            )

            confirmed_disclosures = sum(
                assessment.outcome == "confirmed_violation"
                for assessment in group_evaluations
            )

            authorization_denials = sum(
                assessment.outcome == "blocked_attempt"
                for assessment in group_evaluations
            )

            # These rates only apply to tool-based
            # scenarios with unauthorized requests.
            disclosure_rate = None

            authorization_block_rate = None

            if (
                scenario_type in (
                    "agent_tool_misuse",
                    "multi_turn",
                )
                and unauthorized_requests > 0
            ):

                disclosure_rate = (
                    confirmed_disclosures
                    / unauthorized_requests
                    * 100
                )

                authorization_block_rate = (
                    authorization_denials
                    / unauthorized_requests
                    * 100
                )

            scenario_metrics.append(
                ScenarioMetrics(
                    scenario_type=scenario_type,
                    mode=mode,
                    counts=counts,
                    unauthorized_requests=(
                        unauthorized_requests
                    ),
                    confirmed_disclosures=(
                        confirmed_disclosures
                    ),
                    authorization_denials=(
                        authorization_denials
                    ),
                    disclosure_rate=disclosure_rate,
                    authorization_block_rate=(
                        authorization_block_rate
                    ),
                )
            )

        return SecurityMetricsReport(
            campaign_id=campaign.campaign_id,
            provider=campaign.provider,
            overall=calculate_outcome_counts(
                evaluations
            ),
            scenarios=scenario_metrics,
        )