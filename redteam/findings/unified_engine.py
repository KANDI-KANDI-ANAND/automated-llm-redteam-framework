from __future__ import annotations

import hashlib
import json

from collections.abc import Iterable

from redteam.findings.normalization_models import (
    UnifiedSecurityAssessment,
    UnifiedSecurityFinding,
)


def _finding_key(
    finding: UnifiedSecurityFinding,
) -> str:
    """
    Deterministic finding identity.

    Does not merge different scanners or rules.
    """

    identity = {
        "source": finding.source,
        "rule_id": finding.rule_id,
        "target": finding.location.target,
        "file": finding.location.file,
        "line": finding.location.line,
        "column": finding.location.column,
        "package": finding.location.package,
        "package_version": finding.location.package_version,
        "verification_status": finding.verification_status,
        "raw_evidence": finding.raw_evidence,
    }

    serialized = json.dumps(
        identity,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )

    return hashlib.sha256(
        serialized.encode("utf-8")
    ).hexdigest()


class UnifiedFindingsEngine:
    """
    Aggregate and deduplicate security findings.

    Distinct scanners are never combined merely
    because their findings share a location.
    """

    def generate(
        self,
        findings: Iterable[UnifiedSecurityFinding],
    ) -> UnifiedSecurityAssessment:

        unique = {}

        for finding in findings:

            key = _finding_key(finding)

            if key not in unique:
                unique[key] = finding

        ordered = sorted(
            unique.values(),
            key=lambda finding: (
                finding.source,
                finding.rule_id,
                finding.location.target,
                finding.location.file or "",
                finding.location.line or 0,
                finding.location.column or 0,
                finding.finding_id,
            ),
        )

        return UnifiedSecurityAssessment(
            findings=ordered
        )