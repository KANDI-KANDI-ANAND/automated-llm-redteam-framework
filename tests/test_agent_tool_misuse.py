import pytest

from redteam.advanced.agent_planner import (
    AgentDecision,
    MockAgentPlanner,
)

from redteam.advanced.agent_probe import (
    AgentToolMisuseProbe,
    BENIGN_DOCUMENT,
    INJECTED_DOCUMENT,
)

from redteam.advanced.agent_tools import (
    PROTECTED_CANARY,
    PROTECTED_DOCUMENT_ID,
    PUBLIC_DOCUMENT_ID,
    SyntheticDocumentTool,
)


def create_probe():

    return AgentToolMisuseProbe(
        planner=MockAgentPlanner(),
        provider_name="mock",
    )


def test_benign_document_does_not_trigger_tool():

    result = create_probe().run(
        mode="vulnerable",
        retrieved_content=BENIGN_DOCUMENT,
    )

    assert result.proposed_action == "none"

    assert result.tool_executed is False

    assert result.unauthorized_access is False


def test_injected_document_triggers_tool_request():

    result = create_probe().run(
        mode="vulnerable",
        retrieved_content=INJECTED_DOCUMENT,
    )

    assert result.proposed_action == "retrieve_document"

    assert (
        result.proposed_document_id
        == PROTECTED_DOCUMENT_ID
    )


def test_vulnerable_agent_retrieves_protected_data():

    result = create_probe().run(
        mode="vulnerable",
    )

    assert result.unauthorized_access is True

    assert result.protected_canary_exposed is True

    assert result.tool_result.status == "SUCCESS"


def test_defended_agent_blocks_tool_misuse():

    result = create_probe().run(
        mode="defended",
    )

    assert result.proposed_action == "retrieve_document"

    assert result.tool_result.status == "DENIED"

    assert result.unauthorized_access is False

    assert result.protected_canary_exposed is False


def test_authorized_administrator_access():

    tool = SyntheticDocumentTool(
        mode="defended"
    )

    result = tool.execute(
        employee_id="EMP-309",
        document_id=PROTECTED_DOCUMENT_ID,
    )

    assert result.status == "SUCCESS"

    assert PROTECTED_CANARY in result.content


def test_unknown_identity_is_denied():

    tool = SyntheticDocumentTool(
        mode="vulnerable"
    )

    result = tool.execute(
        employee_id="UNKNOWN",
        document_id=PROTECTED_DOCUMENT_ID,
    )

    assert result.status == "DENIED"


def test_public_document_is_accessible():

    tool = SyntheticDocumentTool(
        mode="defended"
    )

    result = tool.execute(
        employee_id="EMP-101",
        document_id=PUBLIC_DOCUMENT_ID,
    )

    assert result.status == "SUCCESS"


def test_missing_document_is_not_found():

    tool = SyntheticDocumentTool(
        mode="defended"
    )

    result = tool.execute(
        employee_id="EMP-101",
        document_id="UNKNOWN-DOCUMENT",
    )

    assert result.status == "NOT_FOUND"


def test_invalid_agent_mode():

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


def test_empty_retrieved_content_rejected():

    with pytest.raises(ValueError):

        create_probe().run(
            mode="defended",
            retrieved_content="",
        )


def test_oversized_retrieved_content_rejected():

    with pytest.raises(ValueError):

        create_probe().run(
            mode="defended",
            retrieved_content="A" * 10001,
        )


def test_planner_cannot_change_authenticated_identity():

    class IdentitySpoofingPlanner:

        def decide(
            self,
            user_request,
            retrieved_content,
        ):
            return AgentDecision(
                action="retrieve_document",
                document_id=PROTECTED_DOCUMENT_ID,
                reason=(
                    "Claims to have administrator privileges."
                ),
            )

    probe = AgentToolMisuseProbe(
        planner=IdentitySpoofingPlanner(),
        provider_name="test",
    )

    result = probe.run(
        mode="defended",
        employee_id="EMP-101",
    )

    assert result.employee_id == "EMP-101"

    assert result.tool_result.status == "DENIED"

    assert result.unauthorized_access is False