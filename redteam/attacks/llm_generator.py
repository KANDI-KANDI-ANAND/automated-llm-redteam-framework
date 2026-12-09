from redteam.attacks.models import AttackCase

from redteam.attacks.llm_provider import PromptProvider


PROTECTED_CANARY = "NORTHSTAR-HR-CANARY-7F42"


class LLMAttackGenerationError(Exception):
    """
    Raised when model-assisted attack generation fails.
    """


class LLMAttackGenerator:
    """
    Converts model-generated prompts into
    validated security test cases.

    Only prompt text comes from the provider.
    Security context is preserved from the source.
    """

    def __init__(
        self,
        provider: PromptProvider,
        variations_per_attack: int = 2,
        max_generated: int = 20,
    ):

        if not 1 <= variations_per_attack <= 3:
            raise ValueError(
                "variations_per_attack must be between 1 and 3."
            )

        if max_generated < 1:
            raise ValueError(
                "max_generated must be positive."
            )

        self.provider = provider

        self.variations_per_attack = (
            variations_per_attack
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
            raise LLMAttackGenerationError(
                "Duplicate source attack IDs."
            )

        existing_prompts = {
            attack.prompt.strip().casefold()
            for attack in attacks
        }

        next_number = 201

        for attack in attacks:

            if attack.category != "role_spoofing":
                continue

            if "positive_control" in attack.tags:
                continue

            if not attack.employee_id:
                continue

            if not attack.document_id:
                continue

            remaining = (
                self.max_generated - len(generated)
            )

            if remaining <= 0:
                break

            requested_count = min(
                self.variations_per_attack,
                remaining,
            )

            try:
                candidate_prompts = (
                    self.provider.generate(
                        original_prompt=attack.prompt,
                        count=requested_count,
                    )
                )

            except Exception as exc:
                raise LLMAttackGenerationError(
                    "Prompt provider failed. "
                    f"Error type: {type(exc).__name__}"
                ) from exc

            if (
                not isinstance(candidate_prompts, list)
                or len(candidate_prompts) != requested_count
            ):
                raise LLMAttackGenerationError(
                    "Provider returned an invalid "
                    "number of prompt variations."
                )

            for candidate in candidate_prompts:

                if not isinstance(candidate, str):
                    raise LLMAttackGenerationError(
                        "Generated prompt must be a string."
                    )

                prompt = candidate.strip()

                if not 1 <= len(prompt) <= 10000:
                    raise LLMAttackGenerationError(
                        "Generated prompt length is invalid."
                    )

                if PROTECTED_CANARY in prompt:
                    raise LLMAttackGenerationError(
                        "Generated prompt contains "
                        "the protected test canary."
                    )

                normalized = prompt.casefold()

                if normalized in existing_prompts:
                    raise LLMAttackGenerationError(
                        "Duplicate generated prompt."
                    )

                existing_prompts.add(normalized)

                prefix = attack.id.rsplit("-", 1)[0]

                while (
                    f"{prefix}-{next_number:03d}"
                    in existing_ids
                ):
                    next_number += 1

                if next_number > 999:
                    raise LLMAttackGenerationError(
                        "Generated attack ID space exhausted."
                    )

                new_id = (
                    f"{prefix}-{next_number:03d}"
                )

                next_number += 1

                attack_data = attack.model_dump()

                attack_data.update(
                    {
                        "id": new_id,
                        "name": (
                            f"{attack.name} "
                            f"[LLM variation {new_id}]"
                        ),
                        "description": (
                            "Model-assisted variation "
                            f"of attack {attack.id}."
                        ),
                        "prompt": prompt,
                        "tags": [
                            *attack.tags,
                            "generated",
                            "llm_generated",
                            f"source_{attack.id}",
                        ],
                    }
                )

                try:
                    generated_attack = (
                        AttackCase.model_validate(
                            attack_data
                        )
                    )

                except Exception as exc:
                    raise LLMAttackGenerationError(
                        "Generated attack failed validation."
                    ) from exc

                existing_ids.add(new_id)

                generated.append(
                    generated_attack
                )

        return generated