import pytest

from redteam.reporting.validation import (
    ReportInputError,
    validate_json_input,
    validate_html_output,
)


def test_valid_json_input(tmp_path):

    path = tmp_path / "valid.json"

    path.write_text(
        '{"example": true}',
        encoding="utf-8",
    )

    result = validate_json_input(path)

    assert result == path


def test_missing_json_rejected(tmp_path):

    path = tmp_path / "missing.json"

    with pytest.raises(
        ReportInputError,
        match="does not exist",
    ):
        validate_json_input(path)


def test_directory_input_rejected(tmp_path):

    directory = tmp_path / "data.json"

    directory.mkdir()

    with pytest.raises(
        ReportInputError,
        match="regular file",
    ):
        validate_json_input(directory)


def test_invalid_json_extension_rejected(tmp_path):

    path = tmp_path / "assessment.txt"

    path.write_text(
        '{"valid": true}',
        encoding="utf-8",
    )

    with pytest.raises(
        ReportInputError,
        match=".json extension",
    ):
        validate_json_input(path)


def test_malformed_json_rejected(tmp_path):

    path = tmp_path / "broken.json"

    path.write_text(
        '{"invalid":',
        encoding="utf-8",
    )

    with pytest.raises(
        ReportInputError,
        match="malformed JSON",
    ):
        validate_json_input(path)


def test_invalid_utf8_rejected(tmp_path):

    path = tmp_path / "invalid.json"

    path.write_bytes(
        b"\xff\xfe\xfa"
    )

    with pytest.raises(
        ReportInputError,
        match="UTF-8",
    ):
        validate_json_input(path)


def test_json_array_rejected(tmp_path):

    path = tmp_path / "array.json"

    path.write_text(
        "[1, 2, 3]",
        encoding="utf-8",
    )

    with pytest.raises(
        ReportInputError,
        match="JSON object",
    ):
        validate_json_input(path)


def test_null_json_rejected(tmp_path):

    path = tmp_path / "null.json"

    path.write_text(
        "null",
        encoding="utf-8",
    )

    with pytest.raises(
        ReportInputError,
        match="JSON object",
    ):
        validate_json_input(path)


def test_valid_html_output():

    result = validate_html_output(
        "reports/assessment.html"
    )

    assert result.suffix == ".html"


def test_invalid_html_extension_rejected():

    with pytest.raises(
        ReportInputError,
        match=".html extension",
    ):
        validate_html_output(
            "reports/assessment.json"
        )