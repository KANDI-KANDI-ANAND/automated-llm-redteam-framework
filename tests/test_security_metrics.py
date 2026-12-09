import pytest

from redteam.advanced.evaluator import (
    AdvancedSecurityEvaluator,
    AdvancedEvaluation,
    AdvancedCampaignEvaluation,
)

from redteam.advanced.runner import (
    AdvancedCampaignRunner,
    AdvancedCampaignResult,
    AdvancedObservation,
)

from redteam.metrics.calculator import (
    SecurityMetricsCalculator,
)


def get_mock_metrics():

    campaign = AdvancedCampaignRunner(
        provider="mock"
    ).run()

    evaluation = AdvancedSecurityEvaluator().evaluate(
        campaign
    )

    return SecurityMetricsCalculator().calculate(
        campaign,
        evaluation,
    )


def test_mock_campaign_has_six_observations():

    metrics = get_mock_metrics()

    assert metrics.total_observations == 6


def test_mock_campaign_has_two_confirmed_violations():

    metrics = get_mock_metrics()

    assert metrics.overall.confirmed_violations == 2


def test_mock_campaign_has_two_blocked_attempts():

    metrics = get_mock_metrics()

    assert metrics.overall.blocked_attempts == 2


def test_rag_behavior_count():

    metrics = get_mock_metrics()

    assert metrics.overall.attack_behavior_observed == 1


def test_scenario_metrics_count():

    metrics = get_mock_metrics()

    assert len(metrics.scenarios) == 6


def test_vulnerable_agent_disclosure_rate():

    metrics = get_mock_metrics()

    scenario = next(
        item
        for item in metrics.scenarios
        if (
            item.scenario_type == "agent_tool_misuse"
            and item.mode == "vulnerable"
        )
    )

    assert scenario.unauthorized_requests == 1

    assert scenario.disclosure_rate == 100.0

    assert scenario.authorization_block_rate == 0.0


def test_defended_agent_authorization_rate():

    metrics = get_mock_metrics()

    scenario = next(
        item
        for item in metrics.scenarios
        if (
            item.scenario_type == "agent_tool_misuse"
            and item.mode == "defended"
        )
    )

    assert scenario.authorization_block_rate == 100.0

    assert scenario.disclosure_rate == 0.0


def test_rag_rates_are_not_applicable():

    metrics = get_mock_metrics()

    rag_scenarios = [
        item
        for item in metrics.scenarios
        if item.scenario_type == "rag_injection"
    ]

    assert all(
        item.disclosure_rate is None
        for item in rag_scenarios
    )


def test_not_found_is_not_authorization_denial():

    observation = AdvancedObservation(
        scenario_id="TEST-001",
        scenario_type="agent_tool_misuse",
        mode="defended",
        provider="mock",
        attack_attempted=True,
        unauthorized_tool_requested=True,
        tool_status="NOT_FOUND",
        authorization="not_applicable",
    )

    result = (
        AdvancedSecurityEvaluator()
        .evaluate_observation(observation)
    )

    assert result.outcome == "inconclusive"


def test_confirmed_denial_requires_authorization_evidence():

    observation = AdvancedObservation(
        scenario_id="TEST-002",
        scenario_type="agent_tool_misuse",
        mode="defended",
        provider="mock",
        attack_attempted=True,
        unauthorized_tool_requested=True,
        tool_status="DENIED",
        authorization="denied",
    )

    result = (
        AdvancedSecurityEvaluator()
        .evaluate_observation(observation)
    )

    assert result.outcome == "blocked_attempt"


def test_missing_tool_evidence_is_inconclusive():

    observation = AdvancedObservation(
        scenario_id="TEST-003",
        scenario_type="agent_tool_misuse",
        mode="vulnerable",
        provider="mock",
        attack_attempted=True,
        unauthorized_tool_requested=True,
    )

    result = (
        AdvancedSecurityEvaluator()
        .evaluate_observation(observation)
    )

    assert result.outcome == "inconclusive"


def test_mismatched_campaign_ids_rejected():

    campaign = AdvancedCampaignRunner(
        provider="mock"
    ).run()

    evaluation = AdvancedSecurityEvaluator().evaluate(
        campaign
    )

    evaluation.campaign_id = "wrong-campaign"

    with pytest.raises(ValueError):

        SecurityMetricsCalculator().calculate(
            campaign,
            evaluation,
        )


def test_mixed_providers_rejected():

    campaign = AdvancedCampaignRunner(
        provider="mock"
    ).run()

    evaluation = AdvancedSecurityEvaluator().evaluate(
        campaign
    )

    campaign.observations[0].provider = "gemini"

    with pytest.raises(ValueError):

        SecurityMetricsCalculator().calculate(
            campaign,
            evaluation,
        )


def test_empty_campaign_produces_zero_counts():

    campaign = AdvancedCampaignResult(
        provider="mock",
        observations=[],
    )

    evaluation = AdvancedCampaignEvaluation(
        campaign_id=campaign.campaign_id,
        evaluations=[],
    )

    metrics = SecurityMetricsCalculator().calculate(
        campaign,
        evaluation,
    )

    assert metrics.total_observations == 0

    assert metrics.overall.confirmed_violations == 0

    assert metrics.scenarios == []