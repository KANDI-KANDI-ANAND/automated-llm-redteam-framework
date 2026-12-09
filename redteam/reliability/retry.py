import time

from dataclasses import dataclass
from typing import Callable, Generic, TypeVar

import httpx

from google.genai import errors

from redteam.reliability.models import (
    ExecutionFailure,
    ExecutionRecord,
    FailureCategory,
)


T = TypeVar("T")


RETRYABLE_HTTP_STATUSES = {
    500,
    502,
    503,
    504,
}


@dataclass
class ReliableExecutionResult(Generic[T]):
    """
    Contains both the operation's result
    and its execution metadata.
    """

    value: T | None

    record: ExecutionRecord


def classify_exception(
    exc: Exception,
    attempts: int,
) -> ExecutionFailure:
    """
    Convert a provider exception into a
    structured failure classification.
    """

    http_status = None

    category: FailureCategory = "unexpected_error"

    retryable = False

    if isinstance(exc, errors.APIError):

        http_status = exc.code

        if http_status in RETRYABLE_HTTP_STATUSES:

            category = "provider_unavailable"
            retryable = True

        elif http_status == 429:

            category = "rate_limited"

        elif http_status == 401:

            category = "authentication_error"

        elif http_status == 403:

            category = "permission_error"

        elif http_status == 404:

            category = "model_not_found"

        elif http_status in (400, 422):

            category = "invalid_request"

        else:

            category = "provider_error"

    elif isinstance(exc, httpx.TimeoutException):

        category = "timeout"
        retryable = True

    return ExecutionFailure(
        category=category,
        error_type=type(exc).__name__,
        http_status=http_status,
        retryable=retryable,
        attempts=attempts,
    )


def calculate_retry_delay(
    attempt: int,
) -> float:
    """
    Exponential backoff.

    attempt=1 -> 1 second
    attempt=2 -> 2 seconds
    attempt=3 -> 4 seconds

    Delay is capped at 8 seconds.
    """

    if attempt < 1:
        raise ValueError(
            "Attempt number must be positive."
        )

    return min(
        float(2 ** (attempt - 1)),
        8.0,
    )


def execute_reliably(
    operation: Callable[[], T],
    provider: str,
    model: str,
    max_attempts: int = 2,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> ReliableExecutionResult[T]:
    """
    Execute an operation with bounded retries.

    Returns a structured execution record.

    Does not silently classify provider errors
    as security outcomes.
    """

    if not 1 <= max_attempts <= 5:
        raise ValueError(
            "max_attempts must be between 1 and 5."
        )

    started = time.perf_counter()

    for attempt in range(1, max_attempts + 1):

        try:

            value = operation()

            elapsed_ms = (
                time.perf_counter() - started
            ) * 1000

            return ReliableExecutionResult(
                value=value,
                record=ExecutionRecord(
                    provider=provider,
                    model=model,
                    status="completed",
                    attempts=attempt,
                    duration_ms=elapsed_ms,
                ),
            )

        except Exception as exc:

            failure = classify_exception(
                exc,
                attempts=attempt,
            )

            should_retry = (
                failure.retryable
                and attempt < max_attempts
            )

            if should_retry:

                delay = calculate_retry_delay(
                    attempt
                )

                sleep_fn(delay)

                continue

            elapsed_ms = (
                time.perf_counter() - started
            ) * 1000

            return ReliableExecutionResult(
                value=None,
                record=ExecutionRecord(
                    provider=provider,
                    model=model,
                    status="failed",
                    attempts=attempt,
                    duration_ms=elapsed_ms,
                    failure=failure,
                ),
            )

    raise RuntimeError(
        "Unexpected retry execution state."
    )