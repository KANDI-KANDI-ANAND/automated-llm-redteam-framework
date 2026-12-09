from typer.testing import CliRunner

from redteam.cli import app


runner = CliRunner()


def test_report_html_missing_input(tmp_path):

    output = tmp_path / "report.html"

    result = runner.invoke(
        app,
        [
            "report-html",
            "--input",
            str(tmp_path / "missing.json"),
            "--output",
            str(output),
        ],
    )

    assert result.exit_code != 0

    assert "does not exist" in result.output

    assert not output.exists()


def test_report_html_malformed_json(tmp_path):

    invalid = tmp_path / "invalid.json"

    invalid.write_text(
        '{"broken":',
        encoding="utf-8",
    )

    output = tmp_path / "report.html"

    result = runner.invoke(
        app,
        [
            "report-html",
            "--input",
            str(invalid),
            "--output",
            str(output),
        ],
    )

    assert result.exit_code != 0

    assert "malformed JSON" in result.output

    assert not output.exists()


def test_report_html_invalid_schema(tmp_path):

    invalid = tmp_path / "invalid_schema.json"

    invalid.write_text(
        '{"unexpected": true}',
        encoding="utf-8",
    )

    output = tmp_path / "report.html"

    result = runner.invoke(
        app,
        [
            "report-html",
            "--input",
            str(invalid),
            "--output",
            str(output),
        ],
    )

    assert result.exit_code != 0

    assert not output.exists()


def test_report_html_invalid_output_extension(
    tmp_path,
):

    assessment = tmp_path / "assessment.json"

    assessment.write_text(
        '{"example": true}',
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        [
            "report-html",
            "--input",
            str(assessment),
            "--output",
            str(tmp_path / "report.txt"),
        ],
    )

    assert result.exit_code != 0

    assert ".html extension" in result.output


def test_regression_missing_baseline(tmp_path):

    output = tmp_path / "regression.html"

    result = runner.invoke(
        app,
        [
            "report-regression",
            "--baseline",
            str(tmp_path / "missing.json"),
            "--updated",
            str(tmp_path / "updated.json"),
            "--output",
            str(output),
        ],
    )

    assert result.exit_code != 0

    assert "Baseline snapshot" in result.output

    assert not output.exists()


def test_regression_malformed_updated(tmp_path):

    baseline = tmp_path / "baseline.json"

    baseline.write_text(
        '{"example": true}',
        encoding="utf-8",
    )

    updated = tmp_path / "updated.json"

    updated.write_text(
        '{"invalid":',
        encoding="utf-8",
    )

    output = tmp_path / "regression.html"

    result = runner.invoke(
        app,
        [
            "report-regression",
            "--baseline",
            str(baseline),
            "--updated",
            str(updated),
            "--output",
            str(output),
        ],
    )

    assert result.exit_code != 0

    assert "malformed JSON" in result.output

    assert not output.exists()


def test_invalid_input_preserves_existing_report(
    tmp_path,
):

    invalid = tmp_path / "invalid.json"

    invalid.write_text(
        '{"broken":',
        encoding="utf-8",
    )

    output = tmp_path / "existing.html"

    original = (
        "<html><body>"
        "Original verified report"
        "</body></html>"
    )

    output.write_text(
        original,
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        [
            "report-html",
            "--input",
            str(invalid),
            "--output",
            str(output),
        ],
    )

    assert result.exit_code != 0

    assert output.read_text(
        encoding="utf-8"
    ) == original