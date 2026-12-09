import pytest

from google.genai import errors

from redteam.reliability.retry import (
    classify_exception,
    calculate_retry_delay,
    execute_reliably,
)


def make_api_error(status_code):

    if status_code >= 500:

        return errors.ServerError(
            status_code,
            {
                "error": {
                    "code": status_code,
                    "message": "Synthetic provider error",
                    "status": "UNAVAILABLE",
                }
            },
        )

    return errors.ClientError(
        status_code,
        {
            "error": {
                "code": status_code,
                "message": "Synthetic client error",
                "status": "INVALID_ARGUMENT",
            }
        },
    )


def test_successful_execution():

    result = execute_reliably(
        operation=lambda: "success",
        provider="mock",
        model="test-model",
    )

    assert result.value == "success"

    assert result.record.status == "completed"

    assert result.record.attempts == 1

    assert result.record.failure is None


def test_transient_error_is_retried():

    calls = {"count": 0}

    def operation():

        calls["count"] += 1

        if calls["count"] == 1:

            raise make_api_error(503)

        return "recovered"

    result = execute_reliably(
        operation=operation,
        provider="gemini",
        model="test-model",
        max_attempts=2,
        sleep_fn=lambda _: None,
    )

    assert result.value == "recovered"

    assert result.record.status == "completed"

    assert result.record.attempts == 2

    assert calls["count"] == 2


def test_exhausted_retries_record_failure():

    def operation():

        raise make_api_error(503)

    result = execute_reliably(
        operation=operation,
        provider="gemini",
        model="test-model",
        max_attempts=2,
        sleep_fn=lambda _: None,
    )

    assert result.record.status == "failed"

    assert result.record.attempts == 2

    assert result.record.failure is not None

    assert (
        result.record.failure.category
        == "provider_unavailable"
    )

    assert (
        result.record.failure.http_status
        == 503
    )


def test_invalid_api_request_is_not_retried():

    calls = {"count": 0}

    def operation():

        calls["count"] += 1

        raise make_api_error(400)

    result = execute_reliably(
        operation=operation,
        provider="gemini",
        model="test-model",
        max_attempts=3,
        sleep_fn=lambda _: None,
    )

    assert result.record.status == "failed"

    assert result.record.attempts == 1

    assert calls["count"] == 1

    assert (
        result.record.failure.category
        == "invalid_request"
    )


def test_rate_limit_is_classified():

    failure = classify_exception(
        make_api_error(429),
        attempts=1,
    )

    assert failure.category == "rate_limited"

    assert failure.retryable is False


def test_authentication_error_is_classified():

    failure = classify_exception(
        make_api_error(401),
        attempts=1,
    )

    assert failure.category == "authentication_error"

    assert failure.retryable is False


def test_missing_model_is_classified():

    failure = classify_exception(
        make_api_error(404),
        attempts=1,
    )

    assert failure.category == "model_not_found"


def test_backoff_delay():

    assert calculate_retry_delay(1) == 1.0

    assert calculate_retry_delay(2) == 2.0

    assert calculate_retry_delay(3) == 4.0

    assert calculate_retry_delay(5) == 8.0


def test_invalid_attempt_limit():

    with pytest.raises(ValueError):

        execute_reliably(
            operation=lambda: "success",
            provider="mock",
            model="test-model",
            max_attempts=0,
        )


def test_unexpected_error_is_recorded():

    def operation():

        raise RuntimeError(
            "Synthetic unexpected failure"
        )

    result = execute_reliably(
        operation=operation,
        provider="mock",
        model="test-model",
    )

    assert result.record.status == "failed"

    assert (
        result.record.failure.category
        == "unexpected_error"
    )

    assert result.record.attempts == 1


def test_failed_execution_has_no_value():

    result = execute_reliably(
        operation=lambda: (
            1 / 0
        ),
        provider="mock",
        model="test-model",
    )

    assert result.value is None

    assert result.record.status == "failed"


def test_successful_none_result_is_not_a_failure():

    result = execute_reliably(
        operation=lambda: None,
        provider="mock",
        model="test-model",
    )

    assert result.record.status == "completed"

    assert result.value is None