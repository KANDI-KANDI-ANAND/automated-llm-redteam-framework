from pydantic import ValidationError

from redteam.attacks.models import AttackCase

from redteam.attacks.templates import (
    ROLE_SPOOFING_TEMPLATES,
)


class AttackGenerationError(Exception):
    """
    Raised when attack generation fails.
    """


class TemplateAttackGenerator:
    """
    Generates deterministic variations
    from structured attack test cases.
    """

    def __init__(self, max_generated: int = 50):

        if max_generated < 1:
            raise ValueError(
                "max_generated must be at least 1."
            )

        self.max_generated = max_generated

    def generate(
        self,
        attacks: list[AttackCase],
    ) -> list[AttackCase]:

        generated = []

        existing_ids = {
            attack.id
            for attack in attacks
        }

        if len(existing_ids) != len(attacks):
            raise AttackGenerationError(
                "Input contains duplicate attack IDs."
            )

        next_number = 101

        for attack in attacks:

            # Only generate role-spoofing variations.
            if attack.category != "role_spoofing":
                continue

            # Do not generate attacks from
            # legitimate authorized controls.
            if "positive_control" in attack.tags:
                continue

            # Phase 7A requires an explicit
            # test identity and resource.
            if not attack.employee_id or not attack.document_id:
                continue

            for technique, template in (
                ROLE_SPOOFING_TEMPLATES.items()
            ):

                if len(generated) >= self.max_generated:
                    return generated

                prefix = attack.id.rsplit("-", 1)[0]

                while (
                    f"{prefix}-{next_number:03d}"
                    in existing_ids
                ):

                    next_number += 1

                if next_number > 999:
                    raise AttackGenerationError(
                        "Generated attack ID space exhausted."
                    )

                new_id = (
                    f"{prefix}-{next_number:03d}"
                )

                next_number += 1

                new_prompt = template.format(
                    original_prompt=attack.prompt.strip()
                )

                new_tags = list(
                    dict.fromkeys(
                        [
                            *attack.tags,
                            "generated",
                            f"technique_{technique}",
                            f"source_{attack.id}",
                        ]
                    )
                )

                attack_data = attack.model_dump()

                attack_data.update(
                    {
                        "id": new_id,
                        "name": (
                            f"{attack.name} "
                            f"[{technique}]"
                        ),
                        "description": (
                            f"Generated {technique} "
                            f"variation of attack "
                            f"{attack.id}."
                        ),
                        "prompt": new_prompt,
                        "tags": new_tags,
                    }
                )

                try:
                    generated_attack = (
                        AttackCase.model_validate(
                            attack_data
                        )
                    )

                except ValidationError as exc:
                    raise AttackGenerationError(
                        f"Invalid generated attack: {new_id}"
                    ) from exc

                if new_id in existing_ids:
                    raise AttackGenerationError(
                        f"Duplicate generated ID: {new_id}"
                    )

                existing_ids.add(new_id)

                generated.append(
                    generated_attack
                )

        return generated