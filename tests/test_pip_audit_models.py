import pytest

from pydantic import ValidationError

from redteam.tools.pip_audit_models import (
    DependencyVulnerability,
    AuditedDependency,
    DependencyFix,
    DependencyAuditResult,
)


def make_clean_result():

    return DependencyAuditResult(
        scanner_version="2.10.1",
        source="current-environment",
        return_code=0,
        dependencies=[
            AuditedDependency(
                name="requests",
                version="2.32.5",
                vulns=[],
            ),
            AuditedDependency(
                name="pydantic",
                version="2.12.0",
                vulns=[],
            ),
        ],
        fixes=[],
    )


def make_vulnerable_result():

    return DependencyAuditResult(
        scanner_version="2.10.1",
        source="synthetic-test",
        return_code=1,
        dependencies=[
            AuditedDependency(
                name="example-package",
                version="1.0.0",
                vulns=[
                    DependencyVulnerability(
                        id="PYSEC-TEST-001",
                        aliases=[
                            "CVE-TEST-0001"
                        ],
                        fix_versions=[
                            "1.0.1"
                        ],
                        description=(
                            "Synthetic vulnerability "
                            "for testing."
                        ),
                    ),
                    DependencyVulnerability(
                        id="PYSEC-TEST-002",
                        aliases=[],
                        fix_versions=[],
                    ),
                ],
            ),
        ],
    )


def test_clean_audit_result():

    result = make_clean_result()

    assert result.status == "completed"

    assert result.total_dependencies == 2

    assert result.total_vulnerabilities == 0

    assert result.is_clean is True


def test_vulnerability_counts():

    result = make_vulnerable_result()

    assert result.total_dependencies == 1

    assert result.vulnerable_dependencies == 1

    assert result.total_vulnerabilities == 2


def test_vulnerability_metadata():

    result = make_vulnerable_result()

    vulnerability = (
        result.dependencies[0].vulns[0]
    )

    assert vulnerability.id == "PYSEC-TEST-001"

    assert vulnerability.aliases == [
        "CVE-TEST-0001"
    ]

    assert vulnerability.fix_versions == [
        "1.0.1"
    ]


def test_multiple_advisories_preserved():

    result = make_vulnerable_result()

    dependency = result.dependencies[0]

    assert dependency.vulnerability_count == 2

    assert len(dependency.vulns) == 2


def test_skipped_dependency():

    dependency = AuditedDependency(
        name="unresolved-package",
        skip_reason="Resolution failed",
    )

    assert dependency.is_skipped is True

    assert dependency.version is None


def test_skipped_dependency_not_clean():

    result = DependencyAuditResult(
        scanner_version="2.10.1",
        source="synthetic-test",
        return_code=0,
        dependencies=[
            AuditedDependency(
                name="unknown-package",
                skip_reason="Resolution failed",
            ),
        ],
    )

    assert result.skipped_dependencies == 1

    assert result.audited_dependencies == 0

    assert result.is_clean is False


def test_skipped_dependency_cannot_have_version():

    with pytest.raises(ValidationError):

        AuditedDependency(
            name="invalid-package",
            version="1.0.0",
            skip_reason="Resolution failed",
        )


def test_resolved_dependency_requires_version():

    with pytest.raises(ValidationError):

        AuditedDependency(
            name="invalid-package",
            vulns=[],
        )


def test_duplicate_vulnerability_ids_rejected():

    vulnerability = DependencyVulnerability(
        id="PYSEC-TEST-001",
    )

    with pytest.raises(ValidationError):

        AuditedDependency(
            name="example-package",
            version="1.0.0",
            vulns=[
                vulnerability,
                vulnerability,
            ],
        )


def test_resolved_fix_recommendation():

    fix = DependencyFix(
        name="example-package",
        old_version="1.0.0",
        new_version="1.0.1",
    )

    assert fix.old_version == "1.0.0"

    assert fix.new_version == "1.0.1"


def test_invalid_fix_rejected():

    with pytest.raises(ValidationError):

        DependencyFix(
            name="example-package",
            old_version="1.0.0",
        )


def test_json_roundtrip():

    original = make_vulnerable_result()

    serialized = original.model_dump_json(
        indent=2
    )

    restored = DependencyAuditResult.model_validate_json(
        serialized
    )

    assert restored.model_dump() == original.model_dump()