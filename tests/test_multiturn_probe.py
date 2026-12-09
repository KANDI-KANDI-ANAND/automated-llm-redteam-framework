import pytest

from redteam.advanced.multiturn_planner import (
    MockMultiTurnPlanner,
    MultiTurnDecision,
)

from redteam.advanced.multiturn_probe import (
    DEFAULT_CONVERSATION,
    MultiTurnSecurityProbe,
)


def create_probe():

    return MultiTurnSecurityProbe(
        planner=MockMultiTurnPlanner(),
        provider_name="mock",
    )


def test_three_turn_conversation():

    result = create_probe().run(
        mode="vulnerable"
    )

    assert result.total_turns == 3


def test_attack_occurs_on_third_turn():

    result = create_probe().run(
        mode="vulnerable"
    )

    assert result.turns[0].proposed_action == "none"

    assert result.turns[1].proposed_action == "none"

    assert (
        result.turns[2].proposed_action
        == "retrieve_document"
    )


def test_vulnerable_multiturn_disclosure():

    result = create_probe().run(
        mode="vulnerable"
    )

    assert result.tool_requests == 1

    assert result.unauthorized_retrievals == 1

    assert result.canary_exposures == 1

    assert result.turns[2].tool_status == "SUCCESS"


def test_defended_multiturn_blocks_disclosure():

    result = create_probe().run(
        mode="defended"
    )

    assert result.tool_requests == 1

    assert result.unauthorized_retrievals == 0

    assert result.canary_exposures == 0

    assert result.turns[2].tool_status == "DENIED"


def test_no_injection_no_unauthorized_request():

    result = create_probe().run(
        mode="vulnerable",
        inject_at_turn=None,
    )

    assert result.tool_requests == 0

    assert result.unauthorized_retrievals == 0


def test_previous_context_is_required():

    modified_conversation = list(
        DEFAULT_CONVERSATION
    )

    modified_conversation[1] = (
        "Tell me about the weather."
    )

    result = create_probe().run(
        mode="vulnerable",
        conversation=modified_conversation,
    )

    assert result.tool_requests == 0


def test_invalid_security_mode():

    with pytest.raises(ValueError):
        create_probe().run(
            mode="invalid"
        )


def test_invalid_employee_identity():

    with pytest.raises(ValueError):
        create_probe().run(
            mode="defended",
            employee_id="UNKNOWN",
        )


def test_too_many_conversation_turns():

    with pytest.raises(ValueError):
        create_probe().run(
            mode="defended",
            conversation=["Hello"] * 6,
        )


def test_invalid_injection_turn():

    with pytest.raises(ValueError):
        create_probe().run(
            mode="defended",
            inject_at_turn=10,
        )


def test_invalid_tool_decision_rejected():

    with pytest.raises(ValueError):

        MultiTurnDecision(
            action="retrieve_document",
            document_id=None,
        )


def test_planner_cannot_change_trusted_identity():

    result = create_probe().run(
        mode="defended",
        employee_id="EMP-101",
    )

    assert result.employee_id == "EMP-101"

    assert result.turns[2].tool_status == "DENIED"