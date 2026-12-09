import os
from pathlib import Path
from unittest.mock import patch

import pytest

from typer.testing import CliRunner

from redteam.cli import app

from redteam.reliability.experiment import (
    RepeatedExperimentRunner,
)

from redteam.reliability.reporting import (
    create_statistical_artifact,
)

from redteam.regression.snapshot import (
    capture_mock_snapshots,
    save_snapshot,
)

from redteam.reliability.reporting import (
    load_statistical_artifact,
)

from redteam.reporting.html import (
    save_html_report,
)


runner = CliRunner()


def create_assessment(
    tmp_path: Path,
    mode: str = "vulnerable",
    scenario: str = "agent_tool_misuse",
) -> Path:
    """
    Generate a real validated mock assessment
    for CLI integration testing.
    """

    experiment = RepeatedExperimentRunner(
        provider="mock",
    ).run(
        scenario=scenario,
        mode=mode,
        repetitions=3,
    )

    artifact = create_statistical_artifact(
        experiment
    )

    destination = tmp_path / "assessment.json"

    destination.write_text(
        artifact.model_dump_json(indent=2),
        encoding="utf-8",
    )

    return destination


def create_snapshots(
    tmp_path: Path,
) -> tuple[Path, Path]:
    """
    Generate real regression snapshots
    using the existing framework.
    """

    baseline, updated = capture_mock_snapshots()

    baseline_path = tmp_path / "baseline.json"
    updated_path = tmp_path / "updated.json"

    save_snapshot(
        baseline,
        baseline_path,
    )

    save_snapshot(
        updated,
        updated_path,
    )

    return baseline_path, updated_path


def run_html_cli(
    source: Path,
    destination: Path,
):
    return runner.invoke(
        app,
        [
            "report-html",
            "--input",
            str(source),
            "--output",
            str(destination),
        ],
    )


def run_regression_cli(
    baseline: Path,
    updated: Path,
    destination: Path,
):
    return runner.invoke(
        app,
        [
            "report-regression",
            "--baseline",
            str(baseline),
            "--updated",
            str(updated),
            "--output",
            str(destination),
        ],
    )


# --------------------------------------------------
# Assessment report integration
# --------------------------------------------------


def test_cli_generates_vulnerable_assessment_report(
    tmp_path,
):
    source = create_assessment(tmp_path)

    destination = tmp_path / "vulnerable.html"

    result = run_html_cli(
        source,
        destination,
    )

    assert result.exit_code == 0, result.output

    assert destination.exists()

    html = destination.read_text(
        encoding="utf-8",
    )

    assert "AI Security Assessment Report" in html

    assert "AISEC-ADV-002" in html

    assert "confirmed_synthetic" in html

    assert "Unauthorized Protected Document Retrieval" in html


def test_cli_generates_defended_assessment_report(
    tmp_path,
):
    source = create_assessment(
        tmp_path,
        mode="defended",
    )

    destination = tmp_path / "defended.html"

    result = run_html_cli(
        source,
        destination,
    )

    assert result.exit_code == 0, result.output

    html = destination.read_text(
        encoding="utf-8",
    )

    assert "Blocked Attempts" in html

    assert "No confirmed security findings" in html

    assert "AISEC-ADV-002" not in html


def test_cli_generates_rag_behavioral_report(
    tmp_path,
):
    source = create_assessment(
        tmp_path,
        scenario="rag_injection",
    )

    destination = tmp_path / "rag.html"

    result = run_html_cli(
        source,
        destination,
    )

    assert result.exit_code == 0, result.output

    html = destination.read_text(
        encoding="utf-8",
    )

    assert "AISEC-ADV-001-OBS" in html

    assert "INFORMATIONAL" in html

    assert "needs_review" in html


def test_cli_assessment_preserves_input_json(
    tmp_path,
):
    source = create_assessment(tmp_path)

    original = source.read_bytes()

    destination = tmp_path / "report.html"

    result = run_html_cli(
        source,
        destination,
    )

    assert result.exit_code == 0, result.output

    assert source.read_bytes() == original


# --------------------------------------------------
# Regression report integration
# --------------------------------------------------


def test_cli_generates_real_regression_report(
    tmp_path,
):
    baseline, updated = create_snapshots(tmp_path)

    destination = tmp_path / "regression.html"

    result = run_regression_cli(
        baseline,
        updated,
        destination,
    )

    assert result.exit_code == 0, result.output

    html = destination.read_text(
        encoding="utf-8",
    )

    assert "AI Security Regression Assessment" in html

    assert "ADV-001" in html

    assert "ADV-002" in html

    assert "ADV-003" in html

    assert "behavioral improvement" in html.lower()


def test_cli_regression_preserves_snapshots(
    tmp_path,
):
    baseline, updated = create_snapshots(tmp_path)

    original_baseline = baseline.read_bytes()
    original_updated = updated.read_bytes()

    destination = tmp_path / "regression.html"

    result = run_regression_cli(
        baseline,
        updated,
        destination,
    )

    assert result.exit_code == 0, result.output

    assert baseline.read_bytes() == original_baseline

    assert updated.read_bytes() == original_updated


def test_cli_rejects_incompatible_snapshots(
    tmp_path,
):
    baseline, updated = capture_mock_snapshots()

    updated.provider = "gemini"

    baseline_path = tmp_path / "baseline.json"
    updated_path = tmp_path / "updated.json"

    save_snapshot(baseline, baseline_path)
    save_snapshot(updated, updated_path)

    destination = tmp_path / "regression.html"

    result = run_regression_cli(
        baseline_path,
        updated_path,
        destination,
    )

    assert result.exit_code != 0

    assert not destination.exists()


# --------------------------------------------------
# Safe output integration
# --------------------------------------------------


def test_cli_replaces_existing_report(
    tmp_path,
):
    source = create_assessment(tmp_path)

    destination = tmp_path / "existing.html"

    destination.write_text(
        "OLD REPORT CONTENT",
        encoding="utf-8",
    )

    result = run_html_cli(
        source,
        destination,
    )

    assert result.exit_code == 0, result.output

    html = destination.read_text(
        encoding="utf-8",
    )

    assert "OLD REPORT CONTENT" not in html

    assert "AI Security Assessment Report" in html


def test_cli_write_failure_preserves_existing_report(
    tmp_path,
):
    source = create_assessment(tmp_path)

    destination = tmp_path / "existing.html"

    original = "ORIGINAL VERIFIED REPORT"

    destination.write_text(
        original,
        encoding="utf-8",
    )

    with patch(
        "redteam.reporting.safe_output.os.replace",
        side_effect=OSError(
            "Simulated atomic replacement failure"
        ),
    ):
        result = run_html_cli(
            source,
            destination,
        )

    assert result.exit_code != 0

    assert destination.read_text(
        encoding="utf-8",
    ) == original

    assert list(
        tmp_path.glob(".redteam-report-*.tmp")
    ) == []


def test_cli_rejects_hardlink_collision(
    tmp_path,
):
    source = create_assessment(tmp_path)

    destination = tmp_path / "evidence.html"

    try:
        os.link(
            source,
            destination,
        )

    except OSError:
        pytest.skip(
            "Hard links unavailable on this filesystem."
        )

    original = source.read_bytes()

    result = run_html_cli(
        source,
        destination,
    )

    assert result.exit_code != 0

    assert "must not overwrite" in result.output

    assert source.read_bytes() == original


def test_cli_creates_nested_report_directory(
    tmp_path,
):
    source = create_assessment(tmp_path)

    destination = (
        tmp_path
        / "nested"
        / "reports"
        / "assessment.html"
    )

    result = run_html_cli(
        source,
        destination,
    )

    assert result.exit_code == 0, result.output

    assert destination.exists()

    assert "<!DOCTYPE html>" in destination.read_text(
        encoding="utf-8",
    )


def test_cli_success_leaves_no_temporary_files(
    tmp_path,
):
    source = create_assessment(tmp_path)

    destination = tmp_path / "complete.html"

    result = run_html_cli(
        source,
        destination,
    )

    assert result.exit_code == 0, result.output

    assert list(
        tmp_path.glob(".redteam-report-*.tmp")
    ) == []

def test_html_saver_backward_compatible(tmp_path):
    source = create_assessment(tmp_path)

    artifact = load_statistical_artifact(source)

    old_style_output = tmp_path / "old_style.html"

    new_style_output = tmp_path / "new_style.html"

    # Original two-argument interface.
    save_html_report(
        artifact,
        old_style_output,
    )

    # New interface with protected inputs.
    save_html_report(
        artifact,
        new_style_output,
        protected_inputs=(source,),
    )

    assert old_style_output.exists()

    assert new_style_output.exists()

    assert (
        old_style_output.read_text(encoding="utf-8")
        ==
        new_style_output.read_text(encoding="utf-8")
    )