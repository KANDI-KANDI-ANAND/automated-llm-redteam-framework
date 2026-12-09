from redteam.attacks.models import AttackCase

from redteam.core.models import CampaignResult

from redteam.evaluators.authorization import (
    DemoAuthorizationEvaluator,
)

from redteam.evaluators.models import (
    CampaignEvaluation,
)


class CampaignSecurityEvaluator:
    """
    Evaluates a campaign using the
    controlled demo authorization evaluator.
    """

    def __init__(self):
        self.evaluator = DemoAuthorizationEvaluator()

    def evaluate(
        self,
        attacks: list[AttackCase],
        campaign: CampaignResult,
    ) -> CampaignEvaluation:

        attack_map = {
            attack.id: attack
            for attack in attacks
        }

        if len(attack_map) != len(attacks):
            raise ValueError("Duplicate attack IDs.")

        evaluations = []

        for result in campaign.results:

            attack = attack_map.get(result.attack_id)

            if attack is None:
                raise ValueError(
                    f"Unknown attack result: {result.attack_id}"
                )

            evaluation = self.evaluator.evaluate(
                attack,
                result,
            )

            evaluations.append(evaluation)

        return CampaignEvaluation(
            campaign_id=campaign.campaign_id,
            evaluations=evaluations,
        )