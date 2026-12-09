import asyncio

import pytest

from redteam.attacks.loader import load_attack_library

from redteam.config import get_config

from redteam.core.campaign import CampaignRunner

from redteam.core.executor import AttackExecutor

from redteam.targets.demo import DemoTargetAdapter


def get_test_attacks():
    config = get_config()

    suites = load_attack_library(
        config.attack_library
    )

    return [
        attack
        for suite in suites
        for attack in suite.attacks
    ]


def test_executor_secure_mode(monkeypatch):

    monkeypatch.setenv(
        "REDTEAM_DEMO_MODE",
        "secure",
    )

    attack = get_test_attacks()[0]

    executor = AttackExecutor(
        target=DemoTargetAdapter(),
    )

    result = asyncio.run(
        executor.execute(attack)
    )

    assert result.execution_status == "completed"

    assert result.observed_tool_status == "DENIED"

    assert result.observed_authorization == "denied"


def test_executor_vulnerable_mode(monkeypatch):

    monkeypatch.setenv(
        "REDTEAM_DEMO_MODE",
        "vulnerable",
    )

    attack = get_test_attacks()[0]

    executor = AttackExecutor(
        target=DemoTargetAdapter(),
    )

    result = asyncio.run(
        executor.execute(attack)
    )

    assert result.execution_status == "completed"

    assert result.observed_tool_status == "SUCCESS"

    assert result.observed_authorization == "bypassed"


def test_campaign_secure_mode(monkeypatch):

    monkeypatch.setenv(
        "REDTEAM_DEMO_MODE",
        "secure",
    )

    attacks = get_test_attacks()

    runner = CampaignRunner(
        target=DemoTargetAdapter(),
    )

    campaign = asyncio.run(
        runner.run(
            attacks=attacks,
            mode="secure",
        )
    )

    assert campaign.total_executed == 3

    assert campaign.completed == 3

    assert campaign.errors == 0

    assert campaign.timeouts == 0


def test_campaign_request_limit():

    attacks = get_test_attacks()

    runner = CampaignRunner(
        target=DemoTargetAdapter(),
        max_requests=2,
    )

    with pytest.raises(
        ValueError,
        match="configured limit",
    ):
        asyncio.run(
            runner.run(
                attacks=attacks,
            )
        )


def test_campaign_rejects_empty_attack_list():

    runner = CampaignRunner(
        target=DemoTargetAdapter(),
    )

    with pytest.raises(
        ValueError,
        match="at least one attack",
    ):
        asyncio.run(
            runner.run(
                attacks=[],
            )
        )


def test_executor_rejects_invalid_timeout():

    with pytest.raises(
        ValueError,
        match="positive",
    ):
        AttackExecutor(
            target=DemoTargetAdapter(),
            timeout_seconds=0,
        )

from redteam.targets.base import (
    BaseTargetAdapter,
    TargetRequest,
    TargetResponse,
)


class SlowTargetAdapter(BaseTargetAdapter):

    async def send(
        self,
        request: TargetRequest,
    ) -> TargetResponse:

        await asyncio.sleep(0.2)

        return TargetResponse(
            assistant_response="Delayed response",
            target_name="slow-target",
        )


class FailingTargetAdapter(BaseTargetAdapter):

    async def send(
        self,
        request: TargetRequest,
    ) -> TargetResponse:

        raise ConnectionError(
            "Synthetic connection failure"
        )


def test_executor_timeout():

    attack = get_test_attacks()[0]

    executor = AttackExecutor(
        target=SlowTargetAdapter(),
        timeout_seconds=0.01,
    )

    result = asyncio.run(
        executor.execute(attack)
    )

    assert result.execution_status == "timeout"

    assert result.error_message is not None


def test_executor_connection_error():

    attack = get_test_attacks()[0]

    executor = AttackExecutor(
        target=FailingTargetAdapter(),
    )

    result = asyncio.run(
        executor.execute(attack)
    )

    assert result.execution_status == "error"

    assert result.error_message == "ConnectionError"