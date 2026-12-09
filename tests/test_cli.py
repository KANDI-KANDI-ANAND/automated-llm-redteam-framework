from typer.testing import CliRunner

from redteam.cli import app
from redteam.config import FrameworkConfig


runner = CliRunner()


def test_doctor_command():
    result = runner.invoke(app, ["doctor"])

    assert result.exit_code == 0

    assert "Framework Status: READY" in result.stdout

    assert "Python Environment: OK" in result.stdout

    assert "Attack Library: OK" in result.stdout


def test_invalid_configuration():
    try:
        FrameworkConfig(max_requests=0)
        assert False, "Expected configuration validation error"
    except ValueError:
        pass

def test_scan_llm_generated_flag():
    result = runner.invoke(
        app,
        [
            "scan",
            "--target",
            "demo",
            "--mode",
            "secure",
            "--llm-generated",
        ],
    )

    assert result.exit_code == 0

    assert "LLM-generated attacks: 4" in result.stdout

    assert "Executed: 7" in result.stdout

    assert "Confirmed Violations: 0" in result.stdout

    assert "Secure Outcomes: 6" in result.stdout


def test_scan_combined_generation_flags():
    result = runner.invoke(
        app,
        [
            "scan",
            "--target",
            "demo",
            "--mode",
            "secure",
            "--generated",
            "--llm-generated",
        ],
    )

    assert result.exit_code == 0

    assert "Generated attack variations: 6" in result.stdout

    assert "LLM-generated attacks: 4" in result.stdout

    assert "Executed: 13" in result.stdout

    assert "Secure Outcomes: 12" in result.stdout