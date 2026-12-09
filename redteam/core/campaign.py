from redteam.attacks.models import AttackCase

from redteam.core.executor import AttackExecutor

from redteam.core.models import CampaignResult

from redteam.targets.base import BaseTargetAdapter


class CampaignRunner:
    """
    Coordinates execution of a security test campaign.
    """

    def __init__(
        self,
        target: BaseTargetAdapter,
        max_requests: int = 100,
        timeout_seconds: float = 30.0,
    ):
        if max_requests < 1:
            raise ValueError(
                "max_requests must be at least 1."
            )

        self.target = target
        self.max_requests = max_requests

        self.executor = AttackExecutor(
            target=target,
            timeout_seconds=timeout_seconds,
        )

    async def run(
        self,
        attacks: list[AttackCase],
        mode: str = "secure",
    ) -> CampaignResult:

        if mode not in ("secure", "vulnerable"):
            raise ValueError(
                "Unsupported campaign mode."
            )

        if not attacks:
            raise ValueError(
                "Campaign requires at least one attack."
            )

        if len(attacks) > self.max_requests:
            raise ValueError(
                f"Campaign contains {len(attacks)} attacks, "
                f"but the configured limit is "
                f"{self.max_requests}."
            )

        campaign = CampaignResult(
            target_name=type(self.target).__name__,
            mode=mode,
        )

        for attack in attacks:

            result = await self.executor.execute(
                attack
            )

            campaign.results.append(result)

        return campaign