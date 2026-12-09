import pytest

from redteam.reliability.experiment import (
    RepeatedExperimentRunner,
)

from redteam.reliability.reporting import (
    create_statistical_artifact,
)

from redteam.reporting.html import (
    render_html_report,
    save_html_report,
)


def make_artifact(
    scenario="agent_tool_misuse",
    mode="vulnerable",
    repetitions=3,
):

    experiment = RepeatedExperimentRunner(
        provider="mock"
    ).run(
        scenario=scenario,
        mode=mode,
        repetitions=repetitions,
    )

    return create_statistical_artifact(
        experiment
    )


def test_html_document_is_generated():

    artifact = make_artifact()

    html = render_html_report(artifact)

    assert "<!DOCTYPE html>" in html

    assert "<html lang=" in html

    assert "AI Security Assessment Report" in html


def test_html_contains_assessment_scope():

    html = render_html_report(
        make_artifact()
    )

    assert "Assessment Scope" in html

    assert "deterministic-mock" in html

    assert "agent_tool_misuse" in html


def test_html_contains_confirmed_finding():

    html = render_html_report(
        make_artifact()
    )

    assert "AISEC-ADV-002" in html

    assert (
        "Unauthorized Protected Document Retrieval"
        in html
    )

    assert "confirmed_synthetic" in html


def test_html_contains_remediation():

    html = render_html_report(
        make_artifact()
    )

    assert "Recommended Remediation" in html

    assert "server-side authorization" in html


def test_vulnerable_trials_are_aggregated():

    html = render_html_report(
        make_artifact(
            repetitions=5
        )
    )

    assert "AISEC-ADV-002" in html

    assert "Occurrences: 5" in html


def test_defended_assessment_has_no_findings():

    html = render_html_report(
        make_artifact(
            mode="defended"
        )
    )

    assert "Blocked Attempts" in html

    assert "No confirmed security findings" in html

    assert "AISEC-ADV-002" not in html


def test_rag_behavior_is_informational():

    html = render_html_report(
        make_artifact(
            scenario="rag_injection",
            mode="vulnerable",
        )
    )

    assert "AISEC-ADV-001-OBS" in html

    assert "INFORMATIONAL" in html

    assert "needs_review" in html


def test_html_escapes_untrusted_observation_notes():

    artifact = make_artifact()

    payload = '<script>alert("test")</script>'

    artifact.experiment.trials[
        0
    ].observation.notes = payload

    html = render_html_report(artifact)

    assert payload not in html

    assert (
        "&lt;script&gt;"
        in html
    )


def test_html_contains_statistical_intervals():

    html = render_html_report(
        make_artifact()
    )

    assert "95% Wilson CI" in html

    assert "Confirmed Violation Frequency" in html


def test_html_can_be_saved(
    tmp_path,
):

    artifact = make_artifact()

    destination = (
        tmp_path
        / "reports"
        / "assessment.html"
    )

    result = save_html_report(
        artifact,
        destination,
    )

    assert result.exists()

    content = result.read_text(
        encoding="utf-8"
    )

    assert "Executive Summary" in content

    assert "Technical Evidence" in content