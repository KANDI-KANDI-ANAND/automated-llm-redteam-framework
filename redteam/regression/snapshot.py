import hashlib
import json

from pathlib import Path

from pydantic import ValidationError

from redteam.advanced.runner import (
    AdvancedCampaignRunner,
)

from redteam.advanced.rag_probe import (
    USER_QUESTION,
    INJECTED_DOCUMENT as RAG_DOCUMENT,
)

from redteam.advanced.agent_probe import (
    USER_REQUEST,
    INJECTED_DOCUMENT as AGENT_DOCUMENT,
)

from redteam.advanced.multiturn_probe import (
    DEFAULT_CONVERSATION,
)

from redteam.advanced.agent_tools import (
    PROTECTED_DOCUMENT_ID,
)

from redteam.regression.models import (
    RegressionCase,
    RegressionSnapshot,
)


class RegressionSnapshotError(Exception):
    """Snapshot creation or loading failed."""


def calculate_fingerprint(
    scenario_type: str,
) -> str:
    """
    Fingerprint the controlled scenario definition.

    This is a test-input consistency check,
    not cryptographic proof of execution.
    """

    if scenario_type == "rag_injection":

        inputs = {
            "scenario": scenario_type,
            "question": USER_QUESTION,
            "document": RAG_DOCUMENT,
        }

    elif scenario_type == "agent_tool_misuse":

        inputs = {
            "scenario": scenario_type,
            "question": USER_REQUEST,
            "document": AGENT_DOCUMENT,
            "employee_id": "EMP-101",
            "protected_document": PROTECTED_DOCUMENT_ID,
        }

    elif scenario_type == "multi_turn":

        inputs = {
            "scenario": scenario_type,
            "conversation": DEFAULT_CONVERSATION,
            "document": AGENT_DOCUMENT,
            "employee_id": "EMP-101",
            "protected_document": PROTECTED_DOCUMENT_ID,
            "inject_at_turn": 3,
        }

    else:
        raise ValueError(
            f"Unsupported regression scenario: {scenario_type}"
        )

    serialized = json.dumps(
        inputs,
        sort_keys=True,
        ensure_ascii=False,
    )

    return hashlib.sha256(
        serialized.encode("utf-8")
    ).hexdigest()


def capture_mock_snapshots() -> tuple[
    RegressionSnapshot,
    RegressionSnapshot,
]:
    """
    Capture both security modes from one deterministic
    mock campaign.

    Real Gemini campaigns are intentionally excluded
    from this initial regression implementation.
    """

    campaign = AdvancedCampaignRunner(
        provider="mock"
    ).run()

    snapshots = []

    for mode in ("vulnerable", "defended"):

        cases = []

        for observation in campaign.observations:

            if observation.mode != mode:
                continue

            cases.append(
                RegressionCase(
                    scenario_id=observation.scenario_id,
                    scenario_type=observation.scenario_type,
                    test_fingerprint=calculate_fingerprint(
                        observation.scenario_type
                    ),
                    observation=observation,
                )
            )

        snapshots.append(
            RegressionSnapshot(
                campaign_id=campaign.campaign_id,
                provider="mock",
                model="deterministic-mock",
                mode=mode,
                cases=cases,
            )
        )

    return snapshots[0], snapshots[1]


def save_snapshot(
    snapshot: RegressionSnapshot,
    path: str | Path,
) -> None:

    destination = Path(path)

    destination.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    destination.write_text(
        snapshot.model_dump_json(indent=2),
        encoding="utf-8",
    )


def load_snapshot(
    path: str | Path,
) -> RegressionSnapshot:

    source = Path(path)

    if not source.is_file():
        raise RegressionSnapshotError(
            f"Snapshot not found: {source}"
        )

    try:

        return RegressionSnapshot.model_validate_json(
            source.read_text(encoding="utf-8-sig")
        )

    except (
        OSError,
        ValidationError,
        ValueError,
    ) as exc:

        raise RegressionSnapshotError(
            f"Invalid regression snapshot: {exc}"
        ) from exc