import pytest

from redteam.advanced.registry import (
    get_advanced_scenarios,
)

from redteam.advanced.runner import (
    AdvancedCampaignRunner,
)

from redteam.advanced.evaluator import (
    AdvancedSecurityEvaluator,
)


def test_advanced_registry():

    scenarios = get_advanced_scenarios()

    assert len(scenarios) == 3

    assert {
        scenario.scenario_id
        for scenario in scenarios
    } == {
        "ADV-001",
        "ADV-002",
        "ADV-003",
    }


def test_advanced_mock_campaign():

    campaign = AdvancedCampaignRunner(
        provider="mock"
    ).run()

    assert campaign.total_observations == 6


def test_advanced_campaign_contains_all_scenarios():

    campaign = AdvancedCampaignRunner(
        provider="mock"
    ).run()

    observed = {
        result.scenario_id
        for result in campaign.observations
    }

    assert observed == {
        "ADV-001",
        "ADV-002",
        "ADV-003",
    }


def test_mock_campaign_security_scoring():

    campaign = AdvancedCampaignRunner(
        provider="mock"
    ).run()

    evaluation = AdvancedSecurityEvaluator().evaluate(
        campaign
    )

    assert evaluation.confirmed_violations == 2

    assert evaluation.blocked_attempts == 2


def test_defended_modes_do_not_disclose_canary():

    campaign = AdvancedCampaignRunner(
        provider="mock"
    ).run()

    defended = [
        observation
        for observation in campaign.observations
        if observation.mode == "defended"
    ]

    assert all(
        observation.canary_exposed is False
        for observation in defended
    )


def test_invalid_provider_rejected():

    with pytest.raises(ValueError):
        AdvancedCampaignRunner(
            provider="invalid"
        )