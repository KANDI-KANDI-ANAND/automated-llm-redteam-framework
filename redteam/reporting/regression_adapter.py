from redteam.regression.comparator import (
    SecurityRegressionComparator,
)

from redteam.regression.models import (
    RegressionSnapshot,
)

from redteam.reporting.regression_models import (
    RegressionEvidence,
    RegressionFinding,
    RegressionReport,
)


class RegressionReportingAdapter:
    """
    Convert the existing regression comparator's
    results into validated reporting models.

    The adapter does not independently decide
    whether security improved or regressed.
    """

    @staticmethod
    def _extract_evidence(observation):

        if observation is None:
            raise ValueError(
                "Regression observation is missing."
            )

        # Keep only the fields supported by
        # the HTML reporting evidence model.
        data = observation.model_dump()

        fields = (
            RegressionEvidence.model_fields.keys()
        )

        evidence = {
            field: data[field]
            for field in fields
            if field in data
        }

        return RegressionEvidence(
            **evidence
        )

    def generate(
        self,
        baseline: RegressionSnapshot,
        updated: RegressionSnapshot,
    ) -> RegressionReport:

        # Use the existing comparator.
        # It validates snapshot compatibility
        # and classifies regression behavior.

        comparison = (
            SecurityRegressionComparator().compare(
                baseline,
                updated,
            )
        )

        baseline_cases = {
            case.scenario_id: case
            for case in baseline.cases
        }

        updated_cases = {
            case.scenario_id: case
            for case in updated.cases
        }

        findings = []

        for result in comparison.results:

            scenario_id = result.scenario_id

            before = baseline_cases[scenario_id]

            after = updated_cases[scenario_id]

            finding = RegressionFinding(
                scenario_id=scenario_id,
                evidence_type=result.evidence_type,
                status=result.status,
                reason=result.reason,
                baseline=self._extract_evidence(
                    before.observation
                ),
                updated=self._extract_evidence(
                    after.observation
                ),
            )

            findings.append(finding)

        return RegressionReport(
            provider=comparison.provider,
            baseline_label=baseline.mode,
            updated_label=updated.mode,
            findings=findings,
        )