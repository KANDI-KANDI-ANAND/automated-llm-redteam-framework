from __future__ import annotations

import html
import json
import os
import tempfile

from pathlib import Path

from redteam.reporting.unified_models import (
    UnifiedReportBundle,
)


class UnifiedReportError(RuntimeError):
    """
    Raised when unified report generation
    or writing fails.
    """


def _escape(value: object) -> str:
    """
    Escape untrusted content before inserting
    it into HTML.
    """

    if value is None:
        return ""

    return html.escape(
        str(value),
        quote=True,
    )


def render_unified_json(
    bundle: UnifiedReportBundle,
) -> str:
    """
    Produce a validated JSON representation.

    Original scanner evidence is preserved
    within the normalized findings.
    """

    return bundle.model_dump_json(
        indent=2,
    )


def _metric_card(
    label: str,
    value: object,
) -> str:

    return f"""
    <div class="metric-card">
        <div class="metric-label">
            {_escape(label)}
        </div>

        <div class="metric-value">
            {_escape(value)}
        </div>
    </div>
    """


def _render_coverage(
    bundle: UnifiedReportBundle,
) -> str:

    rows = []

    for record in bundle.scanner_coverage:

        notes = "; ".join(record.notes)

        scanned = (
            str(record.scanned_items)
            if record.scanned_items is not None
            else "Not recorded"
        )

        rows.append(
            f"""
            <tr>
                <td>{_escape(record.source)}</td>
                <td>{_escape(record.status)}</td>
                <td>{_escape(record.scanner_version or "N/A")}</td>
                <td>{_escape(scanned)}</td>
                <td>{_escape(record.skipped_items)}</td>
                <td>{_escape(notes)}</td>
            </tr>
            """
        )

    return "\n".join(rows)


def _render_findings(
    bundle: UnifiedReportBundle,
) -> str:

    if not bundle.assessment.findings:

        return """
        <div class="empty-state">
            No normalized security findings were recorded.

            This does not establish that the assessed
            system is free of vulnerabilities.
        </div>
        """

    cards = []

    for index, finding in enumerate(
        bundle.assessment.findings,
        start=1,
    ):

        location = finding.location

        location_parts = [
            location.file or location.target
        ]

        if location.line is not None:
            location_parts.append(
                f"Line {location.line}"
            )

        if location.column is not None:
            location_parts.append(
                f"Column {location.column}"
            )

        if location.package:
            location_parts.append(
                f"Package: {location.package}"
            )

        if location.package_version:
            location_parts.append(
                f"Version: {location.package_version}"
            )

        location_text = " | ".join(
            location_parts
        )

        remediation = (
            finding.remediation
            or "No remediation guidance recorded."
        )

        references = (
            ", ".join(finding.references)
            if finding.references
            else "None recorded"
        )

        evidence_json = json.dumps(
            finding.raw_evidence,
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )

        cards.append(
            f"""
            <article class="finding-card">

                <div class="finding-header">
                    <h3>
                        {_escape(index)}.
                        {_escape(finding.title)}
                    </h3>

                    <span class="badge">
                        {_escape(finding.severity)}
                    </span>
                </div>

                <div class="finding-meta">
                    <strong>Source:</strong>
                    {_escape(finding.source)}

                    <br>

                    <strong>Finding ID:</strong>
                    {_escape(finding.finding_id)}

                    <br>

                    <strong>Rule / Advisory:</strong>
                    {_escape(finding.rule_id)}

                    <br>

                    <strong>Original Severity:</strong>
                    {_escape(finding.original_severity or "Not supplied")}

                    <br>

                    <strong>Confidence:</strong>
                    {_escape(finding.confidence)}

                    <br>

                    <strong>Verification Status:</strong>
                    {_escape(finding.verification_status)}
                </div>

                <h4>Description</h4>
                <p>{_escape(finding.description)}</p>

                <h4>Affected Location</h4>
                <p>{_escape(location_text)}</p>

                <h4>Remediation</h4>
                <p>{_escape(remediation)}</p>

                <h4>References</h4>
                <p>{_escape(references)}</p>

                <details>
                    <summary>Original Scanner Evidence</summary>

                    <pre>{_escape(evidence_json)}</pre>
                </details>

            </article>
            """
        )

    return "\n".join(cards)


def render_unified_html(
    bundle: UnifiedReportBundle,
) -> str:
    """
    Generate a standalone HTML report.

    All scanner-controlled text is escaped.

    No JavaScript or external resources are used.
    """

    assessment = bundle.assessment

    source_cards = "".join(
        _metric_card(source, count)
        for source, count
        in assessment.source_counts.items()
    )

    severity_cards = "".join(
        _metric_card(severity, count)
        for severity, count
        in assessment.severity_counts.items()
    )

    verification_cards = "".join(
        _metric_card(status, count)
        for status, count
        in assessment.verification_counts.items()
    )

    if not verification_cards:

        verification_cards = _metric_card(
            "Verification records",
            0,
        )

    coverage_rows = _render_coverage(
        bundle
    )

    finding_cards = _render_findings(
        bundle
    )

    limitations = list(
        bundle.limitations
    )

    if not bundle.all_sources_assessed:

        limitations.append(
            "Not all four supported security evidence "
            "sources were assessed with complete "
            "reported coverage."
        )

    if bundle.total_skipped_items:

        limitations.append(
            "Some scan items were skipped. "
            "Review scanner coverage before "
            "drawing security conclusions."
        )

    limitations.append(
        "Static-analysis findings are observations, "
        "not automatically confirmed exploitable "
        "vulnerabilities."
    )

    limitations.append(
        "Semgrep rule severity and normalized "
        "severity are reporting classifications, "
        "not independently verified impact scores."
    )

    limitations.append(
        "No findings is not proof that a system "
        "is free of security weaknesses."
    )

    limitation_items = "".join(
        f"<li>{_escape(item)}</li>"
        for item in limitations
    )

    generated_at = bundle.generated_at.isoformat()

    return f"""<!DOCTYPE html>
<html lang="en">

<head>

<meta charset="utf-8">

<meta
    name="viewport"
    content="width=device-width, initial-scale=1"
>

<title>{_escape(bundle.title)}</title>

<style>

:root {{
    color-scheme: dark;
}}

* {{
    box-sizing: border-box;
}}

body {{
    margin: 0;
    padding: 0;
    background: #0b1020;
    color: #e5e7eb;
    font-family: Arial, Helvetica, sans-serif;
    line-height: 1.6;
}}

.container {{
    width: min(1150px, 94%);
    margin: 40px auto;
}}

.header {{
    background: #111a30;
    border: 1px solid #26324a;
    border-radius: 14px;
    padding: 35px;
    margin-bottom: 28px;
}}

h1 {{
    margin: 0 0 12px;
    font-size: 32px;
    color: #ffffff;
}}

h2 {{
    margin-top: 36px;
    margin-bottom: 18px;
    color: #ffffff;
}}

h3, h4 {{
    color: #ffffff;
}}

.subtitle {{
    color: #aab4c7;
}}

.metric-grid {{
    display: grid;
    grid-template-columns:
        repeat(auto-fit, minmax(160px, 1fr));
    gap: 16px;
    margin-bottom: 25px;
}}

.metric-card {{
    padding: 22px;
    background: #111a30;
    border: 1px solid #26324a;
    border-radius: 12px;
}}

.metric-label {{
    color: #aab4c7;
    font-size: 13px;
    overflow-wrap: anywhere;
}}

.metric-value {{
    margin-top: 8px;
    color: #ffffff;
    font-size: 28px;
    font-weight: bold;
}}

.table-wrap {{
    overflow-x: auto;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    background: #111a30;
}}

th, td {{
    padding: 14px;
    border: 1px solid #26324a;
    text-align: left;
    vertical-align: top;
    overflow-wrap: anywhere;
}}

th {{
    background: #1b2945;
    color: #ffffff;
}}

.finding-card {{
    background: #111a30;
    border: 1px solid #26324a;
    border-radius: 12px;
    padding: 24px;
    margin-bottom: 22px;
    overflow-wrap: anywhere;
}}

.finding-header {{
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 16px;
}}

.finding-header h3 {{
    margin-top: 0;
}}

.finding-meta {{
    color: #aab4c7;
    font-size: 14px;
    margin-bottom: 20px;
}}

.badge {{
    padding: 5px 12px;
    background: #752828;
    border-radius: 6px;
    font-size: 12px;
    font-weight: bold;
    white-space: nowrap;
}}

details {{
    margin-top: 20px;
    padding: 15px;
    background: #0b1020;
    border-radius: 8px;
}}

summary {{
    cursor: pointer;
    font-weight: bold;
}}

pre {{
    overflow-x: auto;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    font-size: 12px;
}}

.empty-state {{
    padding: 24px;
    background: #111a30;
    border-radius: 10px;
}}

.notice {{
    padding: 22px;
    background: #302516;
    border: 1px solid #765123;
    border-radius: 10px;
}}

.footer {{
    margin-top: 45px;
    padding-top: 20px;
    border-top: 1px solid #26324a;
    color: #aab4c7;
    font-size: 13px;
}}

@media print {{

    :root {{
        color-scheme: light;
    }}

    body {{
        background: white;
        color: black;
    }}

    .header,
    .metric-card,
    .finding-card,
    table {{
        background: white;
        color: black;
    }}

    h1, h2, h3, h4,
    .metric-value {{
        color: black;
    }}

}}

</style>

</head>

<body>

<main class="container">

<header class="header">

<h1>{_escape(bundle.title)}</h1>

<p class="subtitle">
Project: {_escape(bundle.project_name)}
</p>

<p class="subtitle">
Generated: {_escape(generated_at)}
</p>

<p class="subtitle">
Report Version: {_escape(bundle.report_version)}
</p>

</header>

<section>

<h2>Executive Summary</h2>

<div class="metric-grid">

{_metric_card("Total Findings", assessment.total_findings)}

{_metric_card("Completed Scanners", bundle.completed_scanners)}

{_metric_card("Failed Scanners", bundle.failed_scanners)}

{_metric_card("Scanners Not Run", bundle.not_run_scanners)}

{_metric_card("Skipped Scan Items", bundle.total_skipped_items)}

</div>

</section>

<section>

<h2>Findings by Source</h2>

<div class="metric-grid">
{source_cards}
</div>

</section>

<section>

<h2>Normalized Severity Distribution</h2>

<div class="metric-grid">
{severity_cards}
</div>

</section>

<section>

<h2>Evidence Verification Status</h2>

<div class="metric-grid">
{verification_cards}
</div>

</section>

<section>

<h2>Scanner Coverage</h2>

<div class="table-wrap">

<table>

<thead>
<tr>
<th>Source</th>
<th>Status</th>
<th>Version</th>
<th>Scanned Items</th>
<th>Skipped</th>
<th>Notes</th>
</tr>
</thead>

<tbody>
{coverage_rows}
</tbody>

</table>

</div>

</section>

<section>

<h2>Detailed Security Findings</h2>

{finding_cards}

</section>

<section>

<h2>Assessment Limitations</h2>

<div class="notice">

<ul>
{limitation_items}
</ul>

</div>

</section>

<footer class="footer">

Generated by the Automated LLM Red Teaming
& Security Regression Framework.

<br>

This report records available security evidence.
It is not a certification of system security.

</footer>

</main>

</body>

</html>
"""


def _write_report(
    path: Path,
    content: str,
    *,
    overwrite: bool = False,
) -> Path:
    """
    Write a UTF-8 report.

    Creates new reports without silently replacing
    an existing file.

    Explicit overwrites use a same-directory
    temporary file followed by os.replace().
    """

    path = Path(path)

    if path.exists() or path.is_symlink():

        if not overwrite:
            raise UnifiedReportError(
                f"Report already exists: {path}"
            )

        if path.is_symlink():
            raise UnifiedReportError(
                "Refusing to overwrite a symbolic link."
            )

        if not path.is_file():
            raise UnifiedReportError(
                "Report destination is not a file."
            )

    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    temp_path = None

    try:

        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=path.parent,
            prefix=".unified-report-",
            suffix=".tmp",
            delete=False,
        ) as handle:

            temp_path = Path(handle.name)

            handle.write(content)

            handle.flush()

            os.fsync(handle.fileno())

        if overwrite:

            # Recheck immediately before replacement.
            # This is not a complete defense against
            # concurrent filesystem changes.

            if path.is_symlink():
                raise UnifiedReportError(
                    "Refusing to overwrite a symbolic link."
                )

            os.replace(
                temp_path,
                path,
            )

        else:

            # Exclusive creation avoids silently
            # overwriting an existing destination.

            with path.open("x", encoding="utf-8") as output:

                with temp_path.open(
                    "r",
                    encoding="utf-8",
                ) as source:

                    for chunk in iter(
                        lambda: source.read(65536),
                        "",
                    ):
                        output.write(chunk)

        return path

    except (
        OSError,
        UnicodeError,
    ) as exc:

        raise UnifiedReportError(
            f"Unable to write report: {path}"
        ) from exc

    finally:

        if temp_path is not None:

            try:
                temp_path.unlink(
                    missing_ok=True
                )

            except OSError:
                pass


def write_unified_reports(
    bundle: UnifiedReportBundle,
    output_dir: str | Path,
    *,
    filename_prefix: str = "unified_security_assessment",
    overwrite: bool = False,
) -> tuple[Path, Path]:
    """
    Generate JSON and HTML reports.

    Existing reports are protected unless
    overwrite is explicitly enabled.

    The two-file operation is not transactional.
    """

    if not filename_prefix:
        raise ValueError(
            "Report filename prefix cannot be empty."
        )

    if filename_prefix in (".", ".."):
        raise ValueError(
            "Invalid report filename prefix."
        )

    if (
        "/" in filename_prefix
        or "\\" in filename_prefix
    ):
        raise ValueError(
            "Filename prefix must not contain paths."
        )

    directory = Path(output_dir)

    json_path = (
        directory / f"{filename_prefix}.json"
    )

    html_path = (
        directory / f"{filename_prefix}.html"
    )

    # Validate and render both formats before writing.

    json_content = render_unified_json(
        bundle
    )

    html_content = render_unified_html(
        bundle
    )

    # Avoid knowingly writing one report if the
    # other destination is already occupied.

    if not overwrite:

        for destination in (
            json_path,
            html_path,
        ):

            if (
                destination.exists()
                or destination.is_symlink()
            ):
                raise UnifiedReportError(
                    f"Report already exists: {destination}"
                )

    written_json = _write_report(
        json_path,
        json_content,
        overwrite=overwrite,
    )

    written_html = _write_report(
        html_path,
        html_content,
        overwrite=overwrite,
    )

    return (
        written_json,
        written_html,
    )