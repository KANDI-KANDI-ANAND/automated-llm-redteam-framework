from datetime import datetime, timezone
from pathlib import Path

from pydantic import (
    BaseModel,
    Field,
    ValidationError,
    model_validator,
)

from redteam.reliability.experiment import (
    RepeatedExperimentReport,
)

from redteam.reliability.statistics import (
    StatisticalExperimentReport,
    StatisticalMetricsCalculator,
)


class StatisticalReportError(Exception):
    """
    Raised when a saved statistical report
    cannot be loaded or validated.
    """


class StatisticalScanArtifact(BaseModel):
    """
    Versioned, machine-readable security
    assessment artifact.

    Contains normalized observations,
    execution metadata, and statistics.
    """

    schema_version: str = "1.0"

    generated_at: datetime = Field(
        default_factory=lambda: datetime.now(
            timezone.utc
        )
    )

    experiment: RepeatedExperimentReport

    statistics: StatisticalExperimentReport

    @model_validator(mode="after")
    def validate_consistency(self):

        recalculated = (
            StatisticalMetricsCalculator().calculate(
                self.experiment
            )
        )

        if (
            recalculated.model_dump()
            != self.statistics.model_dump()
        ):
            raise ValueError(
                "Saved statistics do not match "
                "the underlying experiment evidence."
            )

        return self


def create_statistical_artifact(
    experiment: RepeatedExperimentReport,
) -> StatisticalScanArtifact:
    """
    Build a validated artifact from one
    repeated security experiment.
    """

    statistics = (
        StatisticalMetricsCalculator().calculate(
            experiment
        )
    )

    return StatisticalScanArtifact(
        experiment=experiment,
        statistics=statistics,
    )


def save_statistical_artifact(
    artifact: StatisticalScanArtifact,
    path: str | Path,
) -> None:
    """
    Save a validated JSON assessment.

    Reports contain normalized security
    observations, not raw API credentials.
    """

    destination = Path(path)

    destination.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    destination.write_text(
        artifact.model_dump_json(indent=2),
        encoding="utf-8",
    )


def load_statistical_artifact(
    path: str | Path,
) -> StatisticalScanArtifact:
    """
    Load and validate a saved assessment.
    """

    source = Path(path)

    if not source.is_file():
        raise StatisticalReportError(
            f"Statistical report not found: {source}"
        )

    try:

        return (
            StatisticalScanArtifact.model_validate_json(
                source.read_text(
                    encoding="utf-8-sig"
                )
            )
        )

    except (
        OSError,
        ValidationError,
        ValueError,
    ) as exc:

        raise StatisticalReportError(
            f"Invalid statistical report: {exc}"
        ) from exc