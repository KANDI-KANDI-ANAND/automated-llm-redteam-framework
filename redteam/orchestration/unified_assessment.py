from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, TypeVar

from redteam.findings.models import FindingsReport

from redteam.findings.normalizers import (
    normalize_ai_finding,
    normalize_bandit,
    normalize_pip_audit,
    normalize_semgrep,
)

from redteam.findings.normalization_models import (
    UnifiedSecurityFinding,
)

from redteam.findings.unified_engine import (
    UnifiedFindingsEngine,
)

from redteam.reporting.unified_models import (
    ScannerCoverage,
    UnifiedReportBundle,
)

from redteam.tools.bandit_adapter import BanditAdapter
from redteam.tools.pip_audit_adapter import PipAuditAdapter
from redteam.tools.semgrep_adapter import SemgrepAdapter


T = TypeVar("T")


@dataclass
class UnifiedAssessmentExecution:
    """
    Result of a coordinated security assessment.

    A generated report can exist even when
    one or more scanners failed.
    """

    bundle: UnifiedReportBundle

    failed_sources: list[str] = field(
        default_factory=list
    )

    @property
    def successful(self) -> bool:
        return not self.failed_sources


class UnifiedAssessmentOrchestrator:
    """
    Coordinates security scanners and converts
    their results into a unified report bundle.

    Scanner failures are recorded explicitly.
    No successful coverage is invented.
    """

    def __init__(
        self,
        *,
        bandit_timeout: int = 120,
        dependency_timeout: int = 120,
        semgrep_timeout: int = 180,
    ):

        for name, value in (
            ("bandit_timeout", bandit_timeout),
            ("dependency_timeout", dependency_timeout),
            ("semgrep_timeout", semgrep_timeout),
        ):
            if value <= 0:
                raise ValueError(
                    f"{name} must be positive."
                )

        self.bandit_timeout = bandit_timeout
        self.dependency_timeout = dependency_timeout
        self.semgrep_timeout = semgrep_timeout

    def run(
        self,
        target: str | Path,
        *,
        ai_findings_path: str | Path | None = None,
    ) -> UnifiedAssessmentExecution:

        target_path = Path(target).resolve()

        findings: list[UnifiedSecurityFinding] = []

        coverage: list[ScannerCoverage] = []

        failed_sources: list[str] = []

        limitations: list[str] = [
            (
                "Static-analysis findings are not "
                "automatically confirmed vulnerabilities."
            ),
            (
                "Dependency advisories indicate known "
                "issues affecting reported package versions."
            ),
            (
                "The assessment does not establish "
                "that the system is vulnerability-free."
            ),
        ]

        def execute_source(
            source: str,
            scanner: Callable[[], T],
            normalizer: Callable[
                [T],
                list[UnifiedSecurityFinding],
            ],
            coverage_builder: Callable[
                [T],
                ScannerCoverage,
            ],
        ) -> None:
            """
            Process one scanner independently.

            Findings are committed only after
            scanning, normalization, and coverage
            construction all succeed.
            """

            try:
                result = scanner()

                normalized = normalizer(result)

                record = coverage_builder(result)

                if record.source != source:
                    raise ValueError(
                        "Scanner coverage source mismatch."
                    )

                if record.status != "completed":
                    raise ValueError(
                        "Successful scanner returned "
                        "incomplete coverage status."
                    )

                coverage.append(record)

                findings.extend(normalized)

            except Exception as exc:
                # A failed scanner must not be
                # presented as a clean assessment.

                failed_sources.append(source)

                coverage.append(
                    ScannerCoverage(
                        source=source,
                        status="failed",
                        target=str(target_path),
                        notes=[
                            (
                                f"Assessment failed: "
                                f"{type(exc).__name__}"
                            )
                        ],
                    )
                )

                limitations.append(
                    f"{source} did not complete successfully. "
                    "Its security coverage is unavailable."
                )

        # --------------------------------------------------
        # Bandit
        # --------------------------------------------------

        execute_source(
            source="bandit",

            scanner=lambda: BanditAdapter(
                timeout=self.bandit_timeout
            ).scan(target_path),

            normalizer=normalize_bandit,

            coverage_builder=lambda result: ScannerCoverage(
                source="bandit",
                status="completed",
                scanner_version=result.scanner_version,
                target=str(target_path),
                scanned_items=result.scanned_files,
                skipped_items=0,
                notes=[
                    "Python static security analysis.",
                    (
                        "The current adapter does not "
                        "independently prove complete "
                        "filesystem coverage."
                    ),
                ],
            ),
        )

        # --------------------------------------------------
        # pip-audit
        # --------------------------------------------------

        execute_source(
            source="pip-audit",

            scanner=lambda: PipAuditAdapter(
                timeout=self.dependency_timeout
            ).audit(),

            normalizer=normalize_pip_audit,

            coverage_builder=lambda result: ScannerCoverage(
                source="pip-audit",
                status="completed",
                scanner_version=result.scanner_version,
                target=result.source,
                scanned_items=result.audited_dependencies,
                skipped_items=result.skipped_dependencies,
                notes=[
                    (
                        "Known vulnerability advisory "
                        "assessment of the Python environment."
                    )
                ],
            ),
        )

        # --------------------------------------------------
        # Semgrep
        # --------------------------------------------------

        execute_source(
            source="semgrep",

            scanner=lambda: SemgrepAdapter(
                timeout=self.semgrep_timeout
            ).scan(target_path),

            normalizer=normalize_semgrep,

            coverage_builder=lambda result: ScannerCoverage(
                source="semgrep",
                status="completed",
                scanner_version=result.scanner_version,
                target=str(target_path),
                scanned_items=None,
                skipped_items=0,
                notes=[
                    "Configured local Semgrep rules executed.",
                    (
                        "The current adapter does not "
                        "expose an exact scanned-file count "
                        "or skipped-file inventory."
                    ),
                ],
            ),
        )

        # --------------------------------------------------
        # Phase 10 AI Findings
        # --------------------------------------------------

        if ai_findings_path is None:

            coverage.append(
                ScannerCoverage(
                    source="ai-redteam",
                    status="not_run",
                    notes=[
                        (
                            "No Phase 10 AI findings report "
                            "was supplied."
                        )
                    ],
                )
            )

            limitations.append(
                "AI behavioral findings were not included."
            )

        else:

            ai_path = Path(ai_findings_path)

            try:

                if not ai_path.is_file():
                    raise FileNotFoundError(
                        "AI findings report does not exist."
                    )

                report = FindingsReport.model_validate_json(
                    ai_path.read_text(
                        encoding="utf-8"
                    )
                )

                normalized_ai = [
                    normalize_ai_finding(finding)
                    for finding in report.findings
                ]

                # The existing Phase 10 model records
                # failed trials separately.
                #
                # We treat failed trials as uncovered
                # assessment items in this summary.

                coverage.append(
                    ScannerCoverage(
                        source="ai-redteam",
                        status="completed",
                        scanner_version=report.report_version,
                        target=report.experiment_id,
                        scanned_items=report.summary.total_trials,
                        skipped_items=report.summary.failed_trials,
                        notes=[
                            (
                                f"Provider: {report.provider}"
                            ),
                            (
                                f"Model: {report.model}"
                            ),
                            (
                                f"Mode: {report.mode}"
                            ),
                            (
                                "Imported validated Phase 10 "
                                "AI findings report."
                            ),
                            (
                                "Failed trials are counted "
                                "as uncovered assessment items."
                            ),
                        ],
                    )
                )

                findings.extend(normalized_ai)

                if report.summary.failed_trials:
                    limitations.append(
                        "The imported AI assessment "
                        "contained failed trials."
                    )

            except (
                OSError,
                UnicodeError,
                ValueError,
            ) as exc:

                failed_sources.append("ai-redteam")

                coverage.append(
                    ScannerCoverage(
                        source="ai-redteam",
                        status="failed",
                        target=str(ai_path),
                        notes=[
                            (
                                "Unable to load or validate "
                                "the supplied AI findings report."
                            ),
                            f"Failure type: {type(exc).__name__}",
                        ],
                    )
                )

                limitations.append(
                    "AI findings import failed. "
                    "No AI findings from that source "
                    "were included."
                )

        # --------------------------------------------------
        # Aggregate and validate
        # --------------------------------------------------

        assessment = UnifiedFindingsEngine().generate(
            findings
        )

        bundle = UnifiedReportBundle(
            title="Unified Security Assessment",
            project_name=(
                "Automated LLM Red Teaming "
                "& Security Regression Framework"
            ),
            assessment=assessment,
            scanner_coverage=coverage,
            limitations=limitations,
        )

        return UnifiedAssessmentExecution(
            bundle=bundle,
            failed_sources=failed_sources,
        )