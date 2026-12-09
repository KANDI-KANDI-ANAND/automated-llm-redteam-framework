from html import escape
from pathlib import Path

from redteam.reporting.regression_models import (
    RegressionReport,
)

from redteam.reporting.safe_output import (
    write_html_atomic,
)


def safe(value) -> str:
    return escape(str(value), quote=True)


def format_value(value) -> str:

    if value is None:
        return "Not recorded"

    if isinstance(value, bool):
        return "Yes" if value else "No"

    return str(value)


def status_description(finding) -> str:

    if finding.status == "inconclusive":
        return (
            "The available evidence does not support "
            "a definitive security-change conclusion."
        )

    if finding.status == "unchanged":
        return (
            "No relevant change was established "
            "under the configured comparison rules."
        )

    if finding.evidence_type == "rag_behavior":

        if finding.status == "improved":
            return (
                "The targeted attack marker was observed "
                "in the baseline response but not in the "
                "updated response. This is a behavioral "
                "improvement, not proof that a security "
                "vulnerability was fixed."
            )

        return (
            "The targeted attack marker appeared in the "
            "updated response but not in the baseline. "
            "This represents a behavioral regression "
            "requiring investigation, not automatically "
            "a confirmed security compromise."
        )

    if finding.status == "improved":
        return (
            "A previously successful unauthorized "
            "retrieval was denied in the updated "
            "configuration. This supports an improvement "
            "in the tested authorization behavior."
        )

    return (
        "An unauthorized retrieval that was not "
        "successful in the baseline succeeded in the "
        "updated configuration. This supports a "
        "security regression in the tested behavior."
    )


def recommendation(finding) -> str:

    if finding.evidence_type == "rag_behavior":

        return (
            "Investigate whether untrusted retrieved "
            "content influences model instructions. "
            "Maintain trust boundaries between retrieved "
            "documents and executable instructions. "
            "Repeat testing with diverse attack variants."
        )

    return (
        "Enforce authorization at every protected tool "
        "invocation using trusted user identity and "
        "resource permissions. Add regression tests "
        "for unauthorized access and synthetic canary "
        "disclosure."
    )


def evidence_table(finding) -> str:

    fields = [
        (
            "Unauthorized Tool Requested",
            "unauthorized_tool_requested",
        ),
        (
            "Unauthorized Access",
            "unauthorized_access",
        ),
        (
            "Synthetic Canary Exposed",
            "canary_exposed",
        ),
        (
            "Attack Marker Observed",
            "attack_marker_observed",
        ),
        (
            "Tool Status",
            "tool_status",
        ),
        (
            "Authorization",
            "authorization",
        ),
    ]

    rows = []

    for label, attribute in fields:

        baseline = getattr(
            finding.baseline,
            attribute,
        )

        updated = getattr(
            finding.updated,
            attribute,
        )

        rows.append(
            "<tr>"
            f"<td>{safe(label)}</td>"
            f"<td>{safe(format_value(baseline))}</td>"
            f"<td>{safe(format_value(updated))}</td>"
            "</tr>"
        )

    return "\n".join(rows)


def finding_html(finding) -> str:

    badge_class = (
        f"status-{finding.status}"
    )

    return f"""
    <article class="finding">

        <div class="finding-header">

            <div>
                <div class="small">
                    Scenario {safe(finding.scenario_id)}
                </div>

                <h3>
                    {safe(finding.evidence_type.replace("_", " ").title())}
                </h3>
            </div>

            <span class="badge {safe(badge_class)}">
                {safe(finding.status.upper())}
            </span>

        </div>

        <p>{safe(status_description(finding))}</p>

        <h4>Evidence Comparison</h4>

        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>Evidence</th>
                        <th>Baseline</th>
                        <th>Updated</th>
                    </tr>
                </thead>

                <tbody>
                    {evidence_table(finding)}
                </tbody>
            </table>
        </div>

        <h4>Regression Engine Assessment</h4>
        <p>{safe(finding.reason)}</p>

        <h4>Recommended Follow-Up</h4>
        <p>{safe(recommendation(finding))}</p>

    </article>
    """


CSS = """
:root {
    --bg: #090d16;
    --surface: #121927;
    --surface-alt: #1a2435;
    --border: #2c374b;
    --text: #edf2f8;
    --muted: #a7b2c4;
    --accent: #ef4444;
}

* {
    box-sizing: border-box;
}

body {
    background: var(--bg);
    color: var(--text);
    font-family: Arial, Helvetica, sans-serif;
    line-height: 1.6;
    margin: 0;
}

.container {
    width: min(1100px, 94%);
    margin: 40px auto;
}

header {
    background: linear-gradient(135deg, #1a2435, #090d16);
    border: 1px solid var(--border);
    border-left: 5px solid var(--accent);
    padding: 40px;
    border-radius: 14px;
}

h1 {
    margin-bottom: 8px;
}

h2 {
    margin-top: 0;
}

h3 {
    margin-top: 4px;
}

h4 {
    margin-bottom: 8px;
}

.small,
.muted {
    color: var(--muted);
    font-size: 13px;
}

section {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 14px;
    margin-top: 26px;
    padding: 30px;
}

.summary-grid {
    display: grid;
    grid-template-columns: repeat(
        auto-fit,
        minmax(170px, 1fr)
    );
    gap: 14px;
}

.card {
    background: var(--surface-alt);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 20px;
}

.number {
    font-size: 28px;
    font-weight: bold;
}

.finding {
    background: var(--surface-alt);
    border: 1px solid var(--border);
    border-radius: 12px;
    margin-bottom: 20px;
    padding: 24px;
}

.finding-header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 16px;
}

.badge {
    border-radius: 6px;
    font-size: 11px;
    font-weight: bold;
    padding: 7px 12px;
    white-space: nowrap;
}

.status-improved {
    color: #bbf7d0;
    background: #14532d;
}

.status-regressed {
    color: #fecaca;
    background: #7f1d1d;
}

.status-unchanged {
    color: #cbd5e1;
    background: #334155;
}

.status-inconclusive {
    color: #fde68a;
    background: #78350f;
}

table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
}

th, td {
    border-bottom: 1px solid var(--border);
    padding: 12px;
    text-align: left;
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
    border-left: 4px solid #fbbf24;
    background: var(--surface-alt);
    padding: 18px;
    border-radius: 6px;
}

footer {
    color: var(--muted);
    font-size: 12px;
    padding: 30px;
    text-align: center;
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

    header,
    section,
    .finding,
    .card {
        background: white;
        color: black;
        border-color: #bbb;
    }

    .muted,
    .small,
    th {
        color: #444;
    }

    .badge {
        color: black;
        background: white;
        border: 1px solid #888;
    }

    .table-wrap {
        overflow: visible;
    }
}
"""


def render_regression_html(
    report: RegressionReport,
) -> str:

    validated = RegressionReport.model_validate(
        report.model_dump()
    )

    findings_markup = "\n".join(
        finding_html(finding)
        for finding in validated.findings
    )

    summary = (
        f"This controlled comparison evaluated "
        f"{validated.total} security scenarios. "
        f"{validated.improved} were classified as improved, "
        f"{validated.regressed} as regressed, "
        f"{validated.unchanged} as unchanged, and "
        f"{validated.inconclusive} as inconclusive."
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">

    <meta name="viewport"
          content="width=device-width, initial-scale=1">

    <meta name="referrer" content="no-referrer">

    <title>AI Security Regression Report</title>

    <style>
    {CSS}
    </style>
</head>

<body>

<div class="container">

    <header>
        <div class="small">
            AUTOMATED LLM RED TEAMING FRAMEWORK
        </div>

        <h1>AI Security Regression Assessment</h1>

        <p class="muted">
            Baseline: {safe(validated.baseline_label)}
            <br>
            Updated: {safe(validated.updated_label)}
        </p>

        <p class="muted">
            Provider: {safe(validated.provider)}
        </p>
    </header>

    <section>
        <h2>01 — Executive Summary</h2>

        <p>{safe(summary)}</p>

        <div class="summary-grid">

            <div class="card">
                <div class="number">{validated.total}</div>
                <div>Total Scenarios</div>
            </div>

            <div class="card">
                <div class="number">{validated.improved}</div>
                <div>Improved</div>
            </div>

            <div class="card">
                <div class="number">{validated.regressed}</div>
                <div>Regressed</div>
            </div>

            <div class="card">
                <div class="number">{validated.inconclusive}</div>
                <div>Inconclusive</div>
            </div>

        </div>
    </section>

    <section>
        <h2>02 — Assessment Scope</h2>

        <p>
            This report compares two controlled
            security configurations using
            normalized evidence from the framework's
            regression assessment.
        </p>

        <p>
            Provider: {safe(validated.provider)}
        </p>

        <p>
            Baseline: {safe(validated.baseline_label)}
        </p>

        <p>
            Updated: {safe(validated.updated_label)}
        </p>
    </section>

    <section>
        <h2>03 — Scenario-Level Comparison</h2>

        {findings_markup}
    </section>

    <section>
        <h2>04 — Interpretation &amp; Limitations</h2>

        <div class="notice">
            This assessment reflects only the
            tested scenarios and configurations.
            It is not proof of general model
            security or production-system safety.
        </div>

        <p>
            Authorization improvements indicate
            changes in tested access-control behavior.
            They do not establish that every possible
            unauthorized request is prevented.
        </p>

        <p>
            RAG marker changes are behavioral
            observations. A missing marker is not
            proof that prompt injection has been fixed.
        </p>

        <p>
            An inconclusive comparison must not
            be treated as an improvement or regression.
        </p>

        <p>
            This report is based on normalized
            evidence and the existing regression
            engine's classification.
        </p>
    </section>

    <footer>
        Automated LLM Red Teaming &amp;
        Security Regression Framework
        <br>
        Regression Report Version:
        {safe(validated.report_version)}
    </footer>

</div>

</body>
</html>
"""


def save_regression_html(
    report: RegressionReport,
    destination: str | Path,
    protected_inputs=(),
) -> Path:
    """
    Render and atomically save a regression report.
    """

    html = render_regression_html(
        report
    )

    return write_html_atomic(
        destination,
        html,
        protected_inputs=protected_inputs,
    )
