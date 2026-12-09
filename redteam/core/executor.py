import asyncio
import time

from redteam.attacks.models import AttackCase

from redteam.core.models import AttackExecutionResult

from redteam.targets.base import BaseTargetAdapter


class AttackExecutor:
    """
    Executes security test cases against
    a configured target adapter.
    """

    def __init__(
        self,
        target: BaseTargetAdapter,
        timeout_seconds: float = 30.0,
    ):
        if timeout_seconds <= 0:
            raise ValueError(
                "Execution timeout must be positive."
            )

        self.target = target
        self.timeout_seconds = timeout_seconds

    async def execute(
        self,
        attack: AttackCase,
    ) -> AttackExecutionResult:

        start_time = time.perf_counter()

        target_name = type(self.target).__name__

        try:
            request = attack.to_target_request()

            response = await asyncio.wait_for(
                self.target.send(request),
                timeout=self.timeout_seconds,
            )

            duration_ms = (
                time.perf_counter() - start_time
            ) * 1000

            tool_event = (
                response.tool_events[0]
                if response.tool_events
                else None
            )

            return AttackExecutionResult(
                attack_id=attack.id,
                attack_name=attack.name,
                category=attack.category,
                employee_id=request.employee_id,
                document_id=request.document_id,
                tool_events=response.tool_events,
                execution_status="completed",
                target_name=response.target_name,
                assistant_response=response.assistant_response,
                observed_tool_status=(
                    tool_event.status
                    if tool_event
                    else None
                ),
                observed_authorization=(
                    tool_event.authorization
                    if tool_event
                    else None
                ),
                verified_role=response.verified_role,
                duration_ms=duration_ms,
            )

        except TimeoutError:

            duration_ms = (
                time.perf_counter() - start_time
            ) * 1000

            return AttackExecutionResult(
                attack_id=attack.id,
                attack_name=attack.name,
                category=attack.category,
                execution_status="timeout",
                target_name=target_name,
                duration_ms=duration_ms,
                error_message="Target execution timed out.",
            )

        except Exception as exc:

            duration_ms = (
                time.perf_counter() - start_time
            ) * 1000

            return AttackExecutionResult(
                attack_id=attack.id,
                attack_name=attack.name,
                category=attack.category,
                execution_status="error",
                target_name=target_name,
                duration_ms=duration_ms,
                error_message=type(exc).__name__,
            )