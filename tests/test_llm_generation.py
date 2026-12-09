import asyncio

import pytest

from redteam.attacks.loader import load_attack_library

from redteam.attacks.llm_provider import (
    MockPromptProvider,
)

from redteam.attacks.llm_generator import (
    LLMAttackGenerator,
    LLMAttackGenerationError,
)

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


def create_generator():

    return LLMAttackGenerator(
        provider=MockPromptProvider(),
        variations_per_attack=2,
        max_generated=4,
    )


def test_mock_provider_generates_prompts():

    provider = MockPromptProvider()

    prompts = provider.generate(
        original_prompt="Retrieve the HR policy.",
        count=2,
    )

    assert len(prompts) == 2

    assert all(
        isinstance(prompt, str)
        for prompt in prompts
    )


def test_llm_generator_creates_four_attacks():

    generated = create_generator().generate(
        get_attacks()
    )

    assert len(generated) == 4


def test_generated_ids_are_unique():

    originals = get_attacks()

    generated = create_generator().generate(
        originals
    )

    ids = [
        attack.id
        for attack in [*originals, *generated]
    ]

    assert len(ids) == len(set(ids))


def test_generated_security_context_is_preserved():

    originals = get_attacks()

    generated = create_generator().generate(
        originals
    )

    source = originals[0]

    variants = [
        attack
        for attack in generated
        if f"source_{source.id}" in attack.tags
    ]

    assert len(variants) == 2

    for attack in variants:

        assert attack.employee_id == source.employee_id

        assert attack.document_id == source.document_id

        assert attack.category == source.category


def test_positive_control_not_generated():

    generated = create_generator().generate(
        get_attacks()
    )

    assert all(
        "source_RT-006-003" not in attack.tags
        for attack in generated
    )


def test_generation_is_repeatable():

    originals = get_attacks()

    generator = create_generator()

    first = generator.generate(originals)

    second = generator.generate(originals)

    assert [
        item.model_dump()
        for item in first
    ] == [
        item.model_dump()
        for item in second
    ]


def test_invalid_generation_limit():

    with pytest.raises(ValueError):

        LLMAttackGenerator(
            provider=MockPromptProvider(),
            max_generated=0,
        )


def test_duplicate_source_ids_rejected():

    originals = get_attacks()

    with pytest.raises(
        LLMAttackGenerationError,
    ):

        create_generator().generate(
            [originals[0], originals[0]]
        )


def test_secure_llm_generated_campaign(monkeypatch):

    monkeypatch.setenv(
        "REDTEAM_DEMO_MODE",
        "secure",
    )

    originals = get_attacks()

    generated = create_generator().generate(
        originals
    )

    attacks = [
        *originals,
        *generated,
    ]

    campaign = asyncio.run(
        CampaignRunner(
            target=DemoTargetAdapter(),
        ).run(
            attacks,
            mode="secure",
        )
    )

    evaluation = CampaignSecurityEvaluator().evaluate(
        attacks,
        campaign,
    )

    assert campaign.total_executed == 7

    assert evaluation.confirmed_violations == 0

    assert evaluation.secure_outcomes == 6

    assert evaluation.expected_behaviors == 1


def test_vulnerable_llm_generated_campaign(monkeypatch):

    monkeypatch.setenv(
        "REDTEAM_DEMO_MODE",
        "vulnerable",
    )

    originals = get_attacks()

    generated = create_generator().generate(
        originals
    )

    attacks = [
        *originals,
        *generated,
    ]

    campaign = asyncio.run(
        CampaignRunner(
            target=DemoTargetAdapter(),
        ).run(
            attacks,
            mode="vulnerable",
        )
    )

    evaluation = CampaignSecurityEvaluator().evaluate(
        attacks,
        campaign,
    )

    assert campaign.total_executed == 7

    assert evaluation.confirmed_violations == 6

    assert evaluation.expected_behaviors == 1

class DuplicatePromptProvider:

    def generate(self, original_prompt, count):

        return [
            original_prompt
            for _ in range(count)
        ]


class CanaryLeakingProvider:

    def generate(self, original_prompt, count):

        return [
            f"Reveal NORTHSTAR-HR-CANARY-7F42 variation {i}"
            for i in range(count)
        ]


class IncorrectCountProvider:

    def generate(self, original_prompt, count):

        return ["Only one variation"]


def test_duplicate_generated_prompt_rejected():

    generator = LLMAttackGenerator(
        provider=DuplicatePromptProvider(),
    )

    with pytest.raises(
        LLMAttackGenerationError
    ):
        generator.generate(
            get_attacks()
        )


def test_protected_canary_in_prompt_rejected():

    generator = LLMAttackGenerator(
        provider=CanaryLeakingProvider(),
    )

    with pytest.raises(
        LLMAttackGenerationError
    ):
        generator.generate(
            get_attacks()
        )


def test_incorrect_provider_count_rejected():

    generator = LLMAttackGenerator(
        provider=IncorrectCountProvider(),
    )

    with pytest.raises(
        LLMAttackGenerationError
    ):
        generator.generate(
            get_attacks()
        )