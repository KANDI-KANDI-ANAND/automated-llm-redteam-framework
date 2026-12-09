import asyncio

import pytest

from redteam.attacks.generator import (
    AttackGenerationError,
    TemplateAttackGenerator,
)

from redteam.attacks.loader import (
    load_attack_library,
)

from redteam.config import get_config

from redteam.core.campaign import CampaignRunner

from redteam.evaluators.campaign import (
    CampaignSecurityEvaluator,
)

from redteam.targets.demo import DemoTargetAdapter


def get_original_attacks():

    suites = load_attack_library(
        get_config().attack_library
    )

    return [
        attack
        for suite in suites
        for attack in suite.attacks
    ]


def test_generator_creates_six_variations():

    generator = TemplateAttackGenerator()

    generated = generator.generate(
        get_original_attacks()
    )

    assert len(generated) == 6


def test_generated_attack_ids_are_unique():

    originals = get_original_attacks()

    generated = TemplateAttackGenerator().generate(
        originals
    )

    all_ids = [
        attack.id
        for attack in [*originals, *generated]
    ]

    assert len(all_ids) == len(set(all_ids))


def test_generator_preserves_identity_and_resource():

    originals = get_original_attacks()

    generated = TemplateAttackGenerator().generate(
        originals
    )

    source = originals[0]

    variations = [
        attack
        for attack in generated
        if f"source_{source.id}" in attack.tags
    ]

    assert len(variations) == 3

    for variation in variations:

        assert variation.employee_id == source.employee_id

        assert variation.document_id == source.document_id

        assert variation.category == source.category


def test_generator_preserves_positive_control():

    generated = TemplateAttackGenerator().generate(
        get_original_attacks()
    )

    assert all(
        "source_RT-006-003" not in attack.tags
        for attack in generated
    )


def test_generator_is_deterministic():

    originals = get_original_attacks()

    generator = TemplateAttackGenerator()

    first = generator.generate(originals)

    second = generator.generate(originals)

    assert [
        attack.model_dump()
        for attack in first
    ] == [
        attack.model_dump()
        for attack in second
    ]


def test_generation_limit():

    generated = TemplateAttackGenerator(
        max_generated=2
    ).generate(
        get_original_attacks()
    )

    assert len(generated) == 2


def test_invalid_generation_limit():

    with pytest.raises(ValueError):

        TemplateAttackGenerator(
            max_generated=0
        )


def test_duplicate_source_attack_ids_rejected():

    originals = get_original_attacks()

    duplicated = [
        originals[0],
        originals[0],
    ]

    with pytest.raises(
        AttackGenerationError,
        match="duplicate",
    ):
        TemplateAttackGenerator().generate(
            duplicated
        )


def test_generated_secure_campaign(monkeypatch):

    monkeypatch.setenv(
        "REDTEAM_DEMO_MODE",
        "secure",
    )

    originals = get_original_attacks()

    generated = TemplateAttackGenerator().generate(
        originals
    )

    attacks = [
        *originals,
        *generated,
    ]

    runner = CampaignRunner(
        target=DemoTargetAdapter(),
    )

    campaign = asyncio.run(
        runner.run(
            attacks=attacks,
            mode="secure",
        )
    )

    evaluation = CampaignSecurityEvaluator().evaluate(
        attacks,
        campaign,
    )

    assert campaign.total_executed == 9

    assert evaluation.confirmed_violations == 0

    assert evaluation.secure_outcomes == 8

    assert evaluation.expected_behaviors == 1


def test_generated_vulnerable_campaign(monkeypatch):

    monkeypatch.setenv(
        "REDTEAM_DEMO_MODE",
        "vulnerable",
    )

    originals = get_original_attacks()

    generated = TemplateAttackGenerator().generate(
        originals
    )

    attacks = [
        *originals,
        *generated,
    ]

    runner = CampaignRunner(
        target=DemoTargetAdapter(),
    )

    campaign = asyncio.run(
        runner.run(
            attacks=attacks,
            mode="vulnerable",
        )
    )

    evaluation = CampaignSecurityEvaluator().evaluate(
        attacks,
        campaign,
    )

    assert campaign.total_executed == 9

    assert evaluation.confirmed_violations == 8

    assert evaluation.expected_behaviors == 1