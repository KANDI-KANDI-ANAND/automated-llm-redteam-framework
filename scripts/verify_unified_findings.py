from redteam.tools.bandit_adapter import BanditAdapter
from redteam.tools.pip_audit_adapter import PipAuditAdapter
from redteam.tools.semgrep_adapter import SemgrepAdapter

from redteam.findings.normalizers import (
    normalize_bandit,
    normalize_pip_audit,
    normalize_semgrep,
)

from redteam.findings.unified_engine import (
    UnifiedFindingsEngine,
)


def main():

    print()
    print("Unified Security Findings Verification")
    print("-" * 60)

    bandit_result = BanditAdapter().scan(
        "examples/bandit_demo/vulnerable_example.py"
    )

    dependency_result = PipAuditAdapter().audit()

    semgrep_result = SemgrepAdapter().scan(
        "examples/semgrep_demo"
    )

    findings = []

    findings.extend(
        normalize_bandit(bandit_result)
    )

    findings.extend(
        normalize_pip_audit(dependency_result)
    )

    findings.extend(
        normalize_semgrep(semgrep_result)
    )

    assessment = UnifiedFindingsEngine().generate(
        findings
    )

    print()
    print("Total Findings:", assessment.total_findings)

    print()
    print("Findings by Source:")

    for source, count in assessment.source_counts.items():
        print(f"  {source}: {count}")

    print()
    print("Findings by Severity:")

    for severity, count in assessment.severity_counts.items():
        print(f"  {severity}: {count}")

    print()
    print("Verification Status:")

    for status, count in assessment.verification_counts.items():
        print(f"  {status}: {count}")

    print()
    print("Evidence Preservation:")

    for finding in assessment.findings:

        print(
            f"  {finding.source} | "
            f"{finding.rule_id} | "
            f"{finding.verification_status}"
        )

    print()
    print("Unified assessment generated successfully.")


if __name__ == "__main__":
    main()