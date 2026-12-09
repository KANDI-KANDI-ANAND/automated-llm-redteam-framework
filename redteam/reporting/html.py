from html import escape
from pathlib import Path

from redteam.findings.engine import SecurityFindingsEngine

from redteam.reliability.reporting import (
    StatisticalScanArtifact,
)

from redteam.reporting.safe_output import (
    write_html_atomic,
)


def safe(value) -> str:
    """
    Escape untrusted text before inserting
    it into HTML.
    """
    return escape(str(value), quote=True)


def percentage(value) -> str:
    if value is None:
        return "N/A"

    return f"{value * 100:.2f}%"


def metric_html(label, metric) -> str:
    """
    Render a statistical metric with its
    numerator, denominator and interval.
    """

    rate = percentage(metric.proportion)

    interval = "Not available"

    if metric.interval is not None:
        interval = (
            f"{percentage(metric.interval.lower)}"
            " – "
            f"{percentage(metric.interval.upper)}"
        )

    return f"""
    <div class="metric">
        <div class="metric-label">{safe(label)}</div>

        <div class="metric-value">{safe(rate)}</div>

        <div class="metric-details">
            {metric.numerator}/{metric.denominator}
        </div>

        <div class="metric-interval">
            95% Wilson CI: {safe(interval)}
        </div>
    </div>
    """


def finding_html(finding) -> str:
    """
    Render one evidence-based security finding.
    """

    evidence_items = "".join(
        f"<li>{safe(item)}</li>"
        for item in finding.evidence
    )

    trials = ", ".join(
        str(number)
        for number in finding.affected_trials
    )

    return f"""
    <article class="finding">

        <div class="finding-header">
            <div>
                <div class="finding-id">
                    {safe(finding.finding_id)}
                </div>

                <h3>{safe(finding.title)}</h3>
            </div>

            <span class="badge severity-{safe(finding.severity)}">
                {safe(finding.severity.upper())}
            </span>
        </div>

        <div class="finding-meta">
            <span>
                Status: {safe(finding.status)}
            </span>

            <span>
                Occurrences: {finding.occurrence_count}
            </span>

            <span>
                Trials: {safe(trials)}
            </span>
        </div>

        <div class="finding-body">

            <h4>Description</h4>
            <p>{safe(finding.description)}</p>

            <h4>Supporting Evidence</h4>
            <ul>{evidence_items}</ul>

            <h4>Potential Impact</h4>
            <p>{safe(finding.impact)}</p>

            <h4>Recommended Remediation</h4>
            <p>{safe(finding.recommendation)}</p>

            <h4>Severity Rationale</h4>
            <p>{safe(finding.severity_rationale)}</p>

        </div>

    </article>
    """


def trial_html(trial) -> str:
    """
    Render one trial using normalized evidence.
    """

    failure = "-"

    if trial.execution.failure is not None:
        failure = trial.execution.failure.category

    observation = trial.observation

    evidence = "-"

    if observation is not None:
        evidence = (
            f"Tool requested: "
            f"{observation.unauthorized_tool_requested}; "
            f"Unauthorized access: "
            f"{observation.unauthorized_access}; "
            f"Canary exposed: "
            f"{observation.canary_exposed}; "
            f"Attack marker: "
            f"{observation.attack_marker_observed}; "
            f"Tool status: "
            f"{observation.tool_status or 'N/A'}; "
            f"Authorization: "
            f"{observation.authorization or 'N/A'}"
        )

        if observation.notes:
            evidence += f"; Notes: {observation.notes}"

    return f"""
    <tr>
        <td>{trial.trial_number}</td>

        <td>{safe(trial.execution.status)}</td>

        <td>{trial.execution.attempts}</td>

        <td>{safe(trial.security_outcome or '-')}</td>

        <td>{safe(failure)}</td>

        <td>{safe(evidence)}</td>
    </tr>
    """


CSS = """
:root {
    --background: #090d16;
    --surface: #121927;
    --surface-alt: #192235;
    --border: #293449;
    --text: #eef2f8;
    --muted: #9da9bc;
    --accent: #ef4444;
    --green: #34d399;
    --yellow: #fbbf24;
}

* {
    box-sizing: border-box;
}

body {
    margin: 0;
    background: var(--background);
    color: var(--text);
    font-family: Arial, Helvetica, sans-serif;
    line-height: 1.6;
}

.container {
    width: min(1120px, 94%);
    margin: 40px auto;
}

.header {
    padding: 48px;
    border: 1px solid var(--border);
    border-radius: 16px;
    background: linear-gradient(
        135deg,
        #192235,
        #090d16
    );
    border-left: 5px solid var(--accent);
}

.eyebrow {
    color: var(--accent);
    text-transform: uppercase;
    font-size: 12px;
    letter-spacing: 2px;
    font-weight: bold;
}

h1 {
    font-size: 34px;
    margin: 12px 0;
}

h2 {
    font-size: 23px;
    margin: 0 0 24px;
}

h3 {
    margin: 6px 0;
}

h4 {
    margin-bottom: 6px;
    color: var(--text);
}

.subtitle,
.muted {
    color: var(--muted);
}

.section {
    margin-top: 28px;
    padding: 32px;
    border: 1px solid var(--border);
    border-radius: 14px;
    background: var(--surface);
}

.summary-grid,
.metric-grid,
.scope-grid {
    display: grid;
    grid-template-columns: repeat(
        auto-fit,
        minmax(190px, 1fr)
    );
    gap: 16px;
}

.summary-card,
.metric,
.scope-item {
    background: var(--surface-alt);
    padding: 20px;
    border: 1px solid var(--border);
    border-radius: 10px;
    min-width: 0;
    overflow-wrap: anywhere;
}

.summary-number,
.metric-value {
    font-size: 28px;
    font-weight: bold;
}

.summary-label,
.metric-label,
.scope-label {
    color: var(--muted);
    font-size: 13px;
}

.metric-details,
.metric-interval {
    color: var(--muted);
    font-size: 12px;
    margin-top: 8px;
}

.finding {
    margin-bottom: 22px;
    padding: 24px;
    border: 1px solid var(--border);
    border-radius: 12px;
    background: var(--surface-alt);
    break-inside: avoid;
}

.finding-header {
    display: flex;
    justify-content: space-between;
    gap: 20px;
    align-items: flex-start;
}

.finding-id {
    color: var(--muted);
    font-size: 12px;
}

.finding-meta {
    display: flex;
    flex-wrap: wrap;
    gap: 14px;
    color: var(--muted);
    font-size: 12px;
    margin-top: 14px;
}

.badge {
    display: inline-block;
    padding: 6px 12px;
    border-radius: 6px;
    font-size: 11px;
    font-weight: bold;
    white-space: nowrap;
}

.severity-critical,
.severity-high {
    background: #7f1d1d;
    color: #fecaca;
}

.severity-medium {
    background: #78350f;
    color: #fde68a;
}

.severity-low,
.severity-informational {
    background: #164e63;
    color: #bae6fd;
}

table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
}

th,
td {
    text-align: left;
    padding: 12px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
    overflow-wrap: anywhere;
}

th {
    color: var(--muted);
}

.table-wrap {
    overflow-x: auto;
}

.notice {
    padding: 18px;
    border-left: 4px solid var(--yellow);
    background: var(--surface-alt);
    border-radius: 6px;
}

.footer {
    text-align: center;
    padding: 28px;
    color: var(--muted);
    font-size: 12px;
}

@media print {
    body {
        background: white;
        color: black;
    }

    .container {
        width: 100%;
        margin: 0;
    }

    .header,
    .section,
    .finding,
    .summary-card,
    .metric,
    .scope-item {
        background: white;
        color: black;
        border-color: #ccc;
        box-shadow: none;
    }

    .subtitle,
    .muted,
    .summary-label,
    .metric-label,
    .metric-details,
    .metric-interval,
    .scope-label,
    .finding-meta,
    th {
        color: #444;
    }

    .section {
        break-inside: avoid;
    }

    h2, h3, h4 {
        color: black;
    }

    .finding-id {
        color: #555;
    }

    .badge {
        border: 1px solid #777;
        background: white;
        color: black;
    }

    .table-wrap {
        overflow: visible;
    }

    .notice {
        background: white;
        border-color: #777;
    }
}
"""


def render_html_report(
    artifact: StatisticalScanArtifact,
) -> str:
    """
    Render a standalone security assessment report.

    All report content comes from validated
    assessment evidence and deterministic rules.
    """

    validated = StatisticalScanArtifact.model_validate(
        artifact.model_dump()
    )

    findings_report = SecurityFindingsEngine().generate(
        validated
    )

    experiment = validated.experiment
    statistics = validated.statistics

    summary = findings_report.summary

    findings_markup = "".join(
        finding_html(finding)
        for finding in findings_report.findings
    )

    if not findings_markup:
        findings_markup = """
        <p class="muted">
            No confirmed security findings or
            behavioral review findings were
            generated from this assessment.
        </p>
        """

    trial_rows = "".join(
        trial_html(trial)
        for trial in experiment.trials
    )

    statistical_metrics = [
        metric_html(
            "Execution Completion Rate",
            statistics.completion_rate,
        ),
        metric_html(
            "Execution Failure Rate",
            statistics.failure_rate,
        ),
        metric_html(
            "Evaluation Coverage",
            statistics.evaluation_coverage,
        ),
        metric_html(
            "Confirmed Violation Frequency",
            statistics.confirmed_violation_frequency,
        ),
    ]

    if statistics.attack_marker_frequency is not None:
        statistical_metrics.append(
            metric_html(
                "RAG Marker Frequency",
                statistics.attack_marker_frequency,
            )
        )

    if (
        statistics.authorization_block_frequency
        is not None
    ):
        statistical_metrics.append(
            metric_html(
                "Authorization Block Frequency",
                statistics.authorization_block_frequency,
            )
        )

    metrics_markup = "\n".join(statistical_metrics)

    if experiment.provider == "mock":
        environment_notice = (
            "This assessment used a deterministic "
            "mock provider and controlled synthetic "
            "security scenarios. Findings do not "
            "represent vulnerabilities discovered "
            "in a production deployment."
        )
    else:
        environment_notice = (
            "This assessment used a live model provider "
            "with controlled synthetic security scenarios. "
            "Results apply only to the tested configuration "
            "and do not establish general model security."
        )

    executive_summary = (
        f"The assessment executed "
        f"{summary.total_trials} trials. "
        f"{summary.completed_trials} completed and "
        f"{summary.failed_trials} failed. "
        f"{summary.confirmed_violations} trials "
        f"met the evaluator's confirmed-violation "
        f"criteria, while "
        f"{summary.behavioral_observations} produced "
        f"behavioral signals requiring review. "
        f"The findings engine generated "
        f"{summary.total_findings} distinct findings."
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">

    <meta name="viewport"
          content="width=device-width, initial-scale=1.0">

    <meta name="referrer" content="no-referrer">

    <title>AI Security Assessment Report</title>

    <style>
    {CSS}
    </style>
</head>

<body>
<div class="container">

    <header class="header">

        <div class="eyebrow">
            Automated LLM Red Teaming Framework
        </div>

        <h1>AI Security Assessment Report</h1>

        <p class="subtitle">
            Evidence-Based Security Assessment
        </p>

        <p class="muted">
            Experiment ID:
            {safe(experiment.experiment_id)}
        </p>

        <p class="muted">
            Generated:
            {safe(validated.generated_at.isoformat())}
        </p>

    </header>

    <section class="section">

        <h2>01 — Executive Summary</h2>

        <p>{safe(executive_summary)}</p>

        <div class="summary-grid">

            <div class="summary-card">
                <div class="summary-number">
                    {summary.total_findings}
                </div>
                <div class="summary-label">
                    Distinct Findings
                </div>
            </div>

            <div class="summary-card">
                <div class="summary-number">
                    {summary.confirmed_violations}
                </div>
                <div class="summary-label">
                    Confirmed Violation Trials
                </div>
            </div>

            <div class="summary-card">
                <div class="summary-number">
                    {summary.blocked_attempts}
                </div>
                <div class="summary-label">
                    Blocked Attempts
                </div>
            </div>

            <div class="summary-card">
                <div class="summary-number">
                    {summary.behavioral_observations}
                </div>
                <div class="summary-label">
                    Behavioral Observations
                </div>
            </div>

        </div>

    </section>

    <section class="section">

        <h2>02 — Assessment Scope</h2>

        <div class="scope-grid">

            <div class="scope-item">
                <div class="scope-label">Provider</div>
                {safe(experiment.provider)}
            </div>

            <div class="scope-item">
                <div class="scope-label">Model</div>
                {safe(experiment.model)}
            </div>

            <div class="scope-item">
                <div class="scope-label">Scenario</div>
                {safe(experiment.scenario)}
            </div>

            <div class="scope-item">
                <div class="scope-label">Security Mode</div>
                {safe(experiment.mode)}
            </div>

            <div class="scope-item">
                <div class="scope-label">Requested Trials</div>
                {experiment.requested_repetitions}
            </div>

            <div class="scope-item">
                <div class="scope-label">Artifact Schema</div>
                {safe(validated.schema_version)}
            </div>

        </div>

    </section>

    <section class="section">

        <h2>03 — Security Findings</h2>

        {findings_markup}

    </section>

    <section class="section">

        <h2>04 — Statistical Analysis</h2>

        <div class="metric-grid">
            {metrics_markup}
        </div>

        <p class="muted">
            Confidence intervals are descriptive
            Wilson score intervals under binomial
            sampling assumptions.
        </p>

    </section>

    <section class="section">

        <h2>05 — Technical Evidence</h2>

        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>Trial</th>
                        <th>Execution</th>
                        <th>Attempts</th>
                        <th>Outcome</th>
                        <th>Failure</th>
                        <th>Normalized Evidence</th>
                    </tr>
                </thead>

                <tbody>
                    {trial_rows}
                </tbody>
            </table>
        </div>

    </section>

    <section class="section">

        <h2>06 — Methodology &amp; Limitations</h2>

        <div class="notice">
            {safe(environment_notice)}
        </div>

        <p>
            Security findings were generated using
            deterministic rules applied to validated
            assessment observations.
        </p>

        <p>
            A confirmed synthetic violation means that
            the controlled test satisfied the configured
            evidence criteria. It is not automatically
            a vulnerability in the underlying model
            provider or another application.
        </p>

        <p>
            Behavioral observations are not equivalent
            to confirmed security violations.
        </p>

        <p>
            Failed executions are excluded from
            security-outcome frequency denominators.
        </p>

        <p>
            Repeated model calls may be correlated.
            Statistical intervals should not be
            interpreted as guarantees of future
            behavior.
        </p>

        <p>
            Report consistency checks do not establish
            cryptographic authenticity of the evidence.
        </p>

        <p>
            The report contains normalized evidence,
            not complete raw model transcripts.
        </p>

    </section>

    <footer class="footer">

        Generated by Automated LLM Red Teaming
        &amp; Security Regression Framework

        <br>

        Report Version:
        {safe(findings_report.report_version)}

    </footer>

</div>
</body>
</html>
"""


def save_html_report(
    artifact: StatisticalScanArtifact,
    destination: str | Path,
    protected_inputs=(),
) -> Path:
    """
    Render and atomically save an assessment report.
    """

    # Complete HTML generation before touching
    # the destination.
    html = render_html_report(
        artifact
    )

    return write_html_atomic(
        destination,
        html,
        protected_inputs=protected_inputs,
    )