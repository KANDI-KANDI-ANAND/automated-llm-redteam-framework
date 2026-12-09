from __future__ import annotations

from typing import Any

from pydantic import BaseModel

from redteam.findings.normalization_models import (
    FindingLocation,
    UnifiedSecurityFinding,
)

from redteam.tools.bandit_models import BanditScanResult
from redteam.tools.pip_audit_models import DependencyAuditResult
from redteam.tools.semgrep_models import SemgrepScanResult


def _raw_dict(value: Any) -> dict[str, Any]:
    """
    Preserve original scanner evidence.
    """

    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")

    if isinstance(value, dict):
        return dict(value)

    raise TypeError(
        "Security evidence must be a Pydantic model or dictionary."
    )


def _bandit_severity(severity: str) -> str:

    normalized = severity.upper()

    if normalized in ("HIGH", "MEDIUM", "LOW"):
        return normalized

    return "UNKNOWN"


def _semgrep_severity(severity: str) -> str:
    """
    Reporting-oriented mapping.

    Semgrep ERROR is a rule severity, not proof
    of an exploitable HIGH vulnerability.
    """

    mapping = {
        "ERROR": "HIGH",
        "WARNING": "MEDIUM",
        "INFO": "INFO",
    }

    return mapping.get(severity.upper(), "UNKNOWN")


def normalize_bandit(
    result: BanditScanResult,
) -> list[UnifiedSecurityFinding]:

    findings = []

    for issue in result.issues:

        finding = UnifiedSecurityFinding(
            source="bandit",

            finding_id=f"BANDIT-{issue.test_id}",

            rule_id=issue.test_id,

            title=issue.test_name,

            description=issue.issue_text,

            severity=_bandit_severity(
                issue.issue_severity
            ),

            original_severity=issue.issue_severity,

            confidence=issue.issue_confidence,

            verification_status="static_observation",

            location=FindingLocation(
                target=result.target,
                file=issue.filename,
                line=issue.line_number,
            ),

            references=(
                [issue.more_info]
                if issue.more_info
                else []
            ),

            raw_evidence=_raw_dict(issue),
        )

        findings.append(finding)

    return findings


def normalize_pip_audit(
    result: DependencyAuditResult,
) -> list[UnifiedSecurityFinding]:

    findings = []

    for dependency in result.dependencies:

        if dependency.is_skipped:
            # Skipped packages are coverage gaps,
            # not vulnerability findings.
            continue

        for vulnerability in dependency.vulns:

            remediation = None

            if vulnerability.fix_versions:
                remediation = (
                    "Upgrade to a fixed version: "
                    + ", ".join(vulnerability.fix_versions)
                )

            description = (
                vulnerability.description
                or (
                    "Published vulnerability advisory "
                    f"affecting {dependency.name} "
                    f"{dependency.version}."
                )
            )

            finding = UnifiedSecurityFinding(
                source="pip-audit",

                finding_id=(
                    f"PIPAUDIT-{dependency.name}-"
                    f"{vulnerability.id}"
                ),

                rule_id=vulnerability.id,

                title=(
                    f"Vulnerable dependency: "
                    f"{dependency.name}"
                ),

                description=description,

                # Our current pip-audit model
                # does not contain trusted severity.
                severity="UNKNOWN",

                original_severity=None,

                confidence="UNKNOWN",

                verification_status="dependency_advisory",

                location=FindingLocation(
                    target=result.source,
                    package=dependency.name,
                    package_version=dependency.version,
                ),

                remediation=remediation,

                references=list(vulnerability.aliases),

                raw_evidence={
                    "dependency": _raw_dict(dependency),
                    "vulnerability": _raw_dict(vulnerability),
                },
            )

            findings.append(finding)

    return findings


def normalize_semgrep(
    result: SemgrepScanResult,
) -> list[UnifiedSecurityFinding]:

    findings = []

    for issue in result.findings:

        finding = UnifiedSecurityFinding(
            source="semgrep",

            finding_id=f"SEMGREP-{issue.rule_id}",

            rule_id=issue.rule_id,

            title=issue.rule_id,

            description=issue.message,

            severity=_semgrep_severity(
                issue.severity
            ),

            original_severity=issue.severity,

            confidence="UNKNOWN",

            verification_status="static_observation",

            location=FindingLocation(
                target=result.target,
                file=issue.path,
                line=issue.start.line,
                column=issue.start.col,
            ),

            raw_evidence=_raw_dict(issue),
        )

        findings.append(finding)

    return findings


def normalize_ai_finding(
    finding: BaseModel | dict[str, Any],
) -> UnifiedSecurityFinding:
    """
    Normalize an existing AI security finding.

    This bridge supports the documented fields:
    finding_id, title, severity, status and related
    evidence.

    It intentionally rejects missing core fields
    rather than inventing confirmation or severity.
    """

    raw = _raw_dict(finding)

    finding_id = raw.get("finding_id") or raw.get("id")

    title = raw.get("title")

    severity = raw.get("severity")

    status = raw.get("status")

    if not all(
        isinstance(value, str) and value.strip()
        for value in (finding_id, title, severity, status)
    ):
        raise ValueError(
            "AI finding must provide finding_id/id, "
            "title, severity and status."
        )

    severity = severity.upper()

    if severity == "INFORMATIONAL":
        severity = "INFO"

    allowed_severities = {
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
        "INFO",
        "UNKNOWN",
    }

    if severity not in allowed_severities:
        raise ValueError(
            f"Unsupported AI finding severity: {severity}"
        )

    allowed_statuses = {
        "confirmed_synthetic",
        "confirmed_observed",
        "needs_review",
    }

    if status not in allowed_statuses:
        raise ValueError(
            f"Unsupported AI finding status: {status}"
        )

    description = (
        raw.get("description")
        or raw.get("summary")
        or title
    )

    if not isinstance(description, str):
        raise ValueError(
            "AI finding description must be text."
        )

    remediation = raw.get("recommendation")

    if remediation is None:
        remediation = raw.get("remediation")

    if remediation is not None and not isinstance(
        remediation, str
    ):
        raise ValueError(
            "AI finding remediation must be text."
        )

    return UnifiedSecurityFinding(
        source="ai-redteam",

        finding_id=finding_id,

        rule_id=finding_id,

        title=title,

        description=description,

        severity=severity,

        original_severity=raw["severity"],

        confidence="UNKNOWN",

        verification_status=status,

        location=FindingLocation(
            target=str(
                raw.get("scenario_id")
                or raw.get("scenario")
                or "ai-security-assessment"
            )
        ),

        remediation=remediation,

        raw_evidence=raw,
    )