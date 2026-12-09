from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    model_validator,
)


class DependencyVulnerability(BaseModel):
    """
    One known vulnerability reported by pip-audit.

    A vulnerability advisory does not automatically
    establish exploitability in the application.
    """

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)

    fix_versions: list[str] = Field(
        default_factory=list
    )

    aliases: list[str] = Field(
        default_factory=list
    )

    description: str | None = None

    @model_validator(mode="after")
    def validate_vulnerability(self):

        if not self.id.strip():
            raise ValueError(
                "Vulnerability ID cannot be blank."
            )

        if len(self.aliases) != len(set(self.aliases)):
            raise ValueError(
                "Duplicate vulnerability aliases."
            )

        if len(self.fix_versions) != len(
            set(self.fix_versions)
        ):
            raise ValueError(
                "Duplicate fixed versions."
            )

        if any(
            not version.strip()
            for version in self.fix_versions
        ):
            raise ValueError(
                "Fixed versions cannot be blank."
            )

        return self


class AuditedDependency(BaseModel):
    """
    One dependency from pip-audit JSON output.

    Resolved dependencies contain:
        name, version, vulns

    Skipped dependencies contain:
        name, skip_reason

    These two states must not be confused.
    """

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)

    version: str | None = None

    vulns: list[DependencyVulnerability] = Field(
        default_factory=list
    )

    skip_reason: str | None = None

    @model_validator(mode="after")
    def validate_dependency(self):

        if not self.name.strip():
            raise ValueError(
                "Dependency name cannot be blank."
            )

        if self.skip_reason is not None:

            if not self.skip_reason.strip():
                raise ValueError(
                    "Skip reason cannot be blank."
                )

            if self.version is not None or self.vulns:
                raise ValueError(
                    "Skipped dependencies cannot contain "
                    "resolved version or vulnerability data."
                )

        else:

            if not self.version or not self.version.strip():
                raise ValueError(
                    "Resolved dependencies require "
                    "a package version."
                )

        ids = [
            vulnerability.id
            for vulnerability in self.vulns
        ]

        if len(ids) != len(set(ids)):
            raise ValueError(
                "Duplicate vulnerability IDs "
                "within one dependency."
            )

        return self

    @property
    def is_skipped(self) -> bool:

        return self.skip_reason is not None

    @property
    def vulnerability_count(self) -> int:

        return len(self.vulns)


class DependencyFix(BaseModel):
    """
    An optional fix recommendation from pip-audit.

    A successful fix recommendation contains:
        name, old_version, new_version

    A skipped fix recommendation contains:
        name, version, skip_reason
    """

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)

    old_version: str | None = None

    new_version: str | None = None

    version: str | None = None

    skip_reason: str | None = None

    @model_validator(mode="after")
    def validate_fix(self):

        if not self.name.strip():
            raise ValueError(
                "Fix dependency name cannot be blank."
            )

        if self.skip_reason is not None:

            if not self.skip_reason.strip():
                raise ValueError(
                    "Fix skip reason cannot be blank."
                )

            if (
                self.version is None
                or self.old_version is not None
                or self.new_version is not None
            ):
                raise ValueError(
                    "Invalid skipped-fix structure."
                )

        else:

            if (
                not self.old_version
                or not self.new_version
                or self.version is not None
            ):
                raise ValueError(
                    "Resolved fixes require old_version "
                    "and new_version."
                )

        return self


class DependencyAuditResult(BaseModel):
    """
    Validated result of a completed pip-audit scan.

    Scanner execution failures are represented
    separately by the adapter, not as clean audits.
    """

    model_config = ConfigDict(extra="forbid")

    scanner: Literal["pip-audit"] = "pip-audit"

    scanner_version: str = Field(min_length=1)

    status: Literal["completed"] = "completed"

    source: str = Field(min_length=1)

    return_code: int

    dependencies: list[AuditedDependency]

    fixes: list[DependencyFix] = Field(
        default_factory=list
    )

    @model_validator(mode="after")
    def validate_audit(self):

        if self.return_code not in (0, 1):
            raise ValueError(
                "Completed pip-audit scans must have "
                "return code 0 or 1."
            )

        names = [
            dependency.name.lower().replace("_", "-")
            for dependency in self.dependencies
        ]

        if len(names) != len(set(names)):
            raise ValueError(
                "Duplicate audited dependency names."
            )

        return self

    @property
    def total_dependencies(self) -> int:

        return len(self.dependencies)

    @property
    def audited_dependencies(self) -> int:

        return sum(
            not dependency.is_skipped
            for dependency in self.dependencies
        )

    @property
    def skipped_dependencies(self) -> int:

        return sum(
            dependency.is_skipped
            for dependency in self.dependencies
        )

    @property
    def vulnerable_dependencies(self) -> int:

        return sum(
            dependency.vulnerability_count > 0
            for dependency in self.dependencies
        )

    @property
    def total_vulnerabilities(self) -> int:

        return sum(
            dependency.vulnerability_count
            for dependency in self.dependencies
        )

    @property
    def dependencies_with_fixes(self) -> int:

        return sum(
            any(
                vulnerability.fix_versions
                for vulnerability in dependency.vulns
            )
            for dependency in self.dependencies
        )

    @property
    def is_clean(self) -> bool:
        """
        A clean result requires no reported advisories
        and no skipped dependencies.
        """

        return (
            self.total_vulnerabilities == 0
            and self.skipped_dependencies == 0
        )