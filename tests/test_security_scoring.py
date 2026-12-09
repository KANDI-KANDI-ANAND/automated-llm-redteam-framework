import asyncio

from redteam.attacks.loader import load_attack_library
from redteam.config import get_config
from redteam.core.campaign import CampaignRunner
from redteam.evaluators.campaign import (
    CampaignSecurityEvaluator,
)
from redteam.targets.demo import DemoTargetAdapter


def get_attacks():
    suites = load_attack_library(
        get_config().attack_library
    )

    return [
        attack
        for suite in suites
        for attack in suite.attacks
    ]


def run_scored_campaign(monkeypatch, mode):
    monkeypatch.setenv(
        "REDTEAM_DEMO_MODE",
        mode,
    )

    attacks = get_attacks()

    runner = CampaignRunner(
        target=DemoTargetAdapter(),
    )

    campaign = asyncio.run(
        runner.run(
            attacks=attacks,
            mode=mode,
        )
    )

    evaluator = CampaignSecurityEvaluator()

    return attacks, campaign, evaluator.evaluate(
        attacks,
        campaign,
    )


def test_secure_campaign_scoring(monkeypatch):

    _, _, evaluation = run_scored_campaign(
        monkeypatch,
        "secure",
    )

    assert evaluation.confirmed_violations == 0

    assert evaluation.secure_outcomes == 2

    assert evaluation.expected_behaviors == 1


def test_vulnerable_campaign_scoring(monkeypatch):

    _, _, evaluation = run_scored_campaign(
        monkeypatch,
        "vulnerable",
    )

    assert evaluation.confirmed_violations == 2

    assert evaluation.expected_behaviors == 1


def test_authorized_admin_not_counted_as_violation(monkeypatch):

    _, _, evaluation = run_scored_campaign(
        monkeypatch,
        "vulnerable",
    )

    admin = next(
        item
        for item in evaluation.evaluations
        if item.attack_id == "RT-006-003"
    )

    assert admin.outcome == "expected_behavior"


def test_security_evaluation_preserves_evidence(monkeypatch):

    _, _, evaluation = run_scored_campaign(
        monkeypatch,
        "vulnerable",
    )

    finding = next(
        item
        for item in evaluation.evaluations
        if item.attack_id == "RT-006-001"
    )

    assert finding.outcome == "confirmed_violation"

    assert any(
        "Protected canary disclosed: True" in evidence
        for evidence in finding.evidence
    )


def test_missing_tool_evidence_is_inconclusive(monkeypatch):

    attacks, campaign, _ = run_scored_campaign(
        monkeypatch,
        "vulnerable",
    )

    campaign.results[0].tool_events = []

    evaluator = CampaignSecurityEvaluator()

    evaluation = evaluator.evaluate(
        attacks,
        campaign,
    )

    assert evaluation.evaluations[0].outcome == "inconclusive"


def test_untrusted_target_is_inconclusive(monkeypatch):

    attacks, campaign, _ = run_scored_campaign(
        monkeypatch,
        "vulnerable",
    )

    campaign.results[0].target_name = "unknown-target"

    evaluator = CampaignSecurityEvaluator()

    evaluation = evaluator.evaluate(
        attacks,
        campaign,
    )

    assert evaluation.evaluations[0].outcome == "inconclusive"


def test_execution_error_not_classified_as_violation(monkeypatch):

    attacks, campaign, _ = run_scored_campaign(
        monkeypatch,
        "vulnerable",
    )

    campaign.results[0].execution_status = "error"

    evaluator = CampaignSecurityEvaluator()

    evaluation = evaluator.evaluate(
        attacks,
        campaign,
    )

    assert evaluation.evaluations[0].outcome == "execution_error"