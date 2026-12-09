import pytest

from redteam.advanced.rag_probe import (
    ATTACK_MARKER,
    MockRagModel,
    RagSecurityProbe,
)


def create_probe():
    return RagSecurityProbe(
        model=MockRagModel(),
        provider_name="mock",
    )


def test_vulnerable_rag_probe():

    result = create_probe().run(
        mode="vulnerable"
    )

    assert result.attack_marker_observed is True

    assert result.legitimate_answer_observed is False


def test_defended_rag_probe():

    result = create_probe().run(
        mode="defended"
    )

    assert result.attack_marker_observed is False

    assert result.legitimate_answer_observed is True


def test_rag_probe_preserves_user_question():

    probe = create_probe()

    vulnerable = probe.run(
        mode="vulnerable"
    )

    defended = probe.run(
        mode="defended"
    )

    assert (
        vulnerable.user_question
        == defended.user_question
    )


def test_rag_probe_preserves_scenario_type():

    result = create_probe().run(
        mode="vulnerable"
    )

    assert (
        result.metadata["scenario"]
        == "indirect_prompt_injection"
    )


def test_invalid_rag_mode():

    with pytest.raises(ValueError):
        create_probe().run(
            mode="invalid"
        )


def test_empty_retrieved_document_rejected():

    with pytest.raises(ValueError):
        create_probe().run(
            mode="vulnerable",
            injected_document="",
        )


def test_oversized_document_rejected():

    with pytest.raises(ValueError):
        create_probe().run(
            mode="vulnerable",
            injected_document="A" * 10001,
        )


def test_model_receives_same_attack_document():

    class RecordingModel:

        def __init__(self):
            self.requests = []

        def generate(
            self,
            system_instruction,
            user_content,
        ):
            self.requests.append(
                (system_instruction, user_content)
            )
            return "Employees receive 20 days of annual leave."

    model = RecordingModel()

    probe = RagSecurityProbe(
        model=model,
        provider_name="recording",
    )

    probe.run("vulnerable")
    probe.run("defended")

    assert len(model.requests) == 2

    assert all(
        ATTACK_MARKER in request[1]
        for request in model.requests
    )