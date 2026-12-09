# Security Policy and Assessment Limitations

## Project Overview

The Automated LLM Red Teaming & Security Regression Framework is an experimental security assessment platform designed for authorized evaluation of AI applications.

The framework includes AI behavioral testing, security regression analysis, static application security scanning, dependency auditing, and unified security reporting.

## Security Assessment Status

**Last reviewed:** December 9, 2026

### Main Python Environment

The project's main Python environment was audited using pip-audit.

Results:

- Audited dependencies: 66
- Skipped dependencies: 0
- Known vulnerabilities reported: 0

These results reflect the advisory information available at the time of assessment and do not guarantee that the environment is vulnerability-free.

### Bandit Static Analysis

Bandit reported eight low-severity findings associated with subprocess imports and execution.

The findings relate to the framework's security scanner adapters.

The detected subprocess operations require further review of executable trust, argument handling, and command construction.

These findings have not been automatically suppressed.

### Semgrep Tool Environment

Semgrep is installed in a separate uv-managed tool environment.

**Installed version:** 1.188.0

The dependency audit identified six known vulnerabilities affecting two packages.

| Package | Installed version | Reported advisories |
|---|---|---|
| mcp | 1.29.0 | CVE-2026-59951, CVE-2026-116685, CVE-2026-116684, CVE-2026-116686, CVE-2026-115563 |
| wcmatch | 8.5.2 | CVE-2026-132276 |

At the time of review, Semgrep's declared dependency constraints did not permit straightforward upgrades to the identified patched versions.

The advisories remain unresolved.

Installing Semgrep in an isolated tool environment separates its dependencies from the main project's virtual environment. This isolation does not eliminate the vulnerabilities or establish that they are unexploitable.

The impact of these advisories on the framework's particular Semgrep usage has not been fully assessed.

### Semgrep Residual Risk Assessment

**Review date:** December 9, 2026

**Status:** Known vulnerabilities remain unresolved.

The framework uses Semgrep 1.188.0 in an isolated uv-managed environment.

A dependency audit identified five advisories affecting `mcp 1.29.0` and one affecting `wcmatch 8.5.2`.

The affected dependencies are maintained by third parties. Upgrading them independently may violate Semgrep's declared dependency constraints.

**Risk considerations:**

- The main framework's Python environment does not include the vulnerable Semgrep tool dependencies.
- Tool-environment isolation does not eliminate vulnerabilities within that environment.
- The framework invokes Semgrep through a subprocess and uses locally configured analysis rules.
- The `wcmatch` vulnerability may present a denial-of-service risk when processing specially constructed filenames or patterns.
- The applicability of the `mcp` advisories to the framework's scanner-only usage has not been fully established.

**Temporary operational restrictions:**

1. Execute Semgrep only against trusted, authorized demonstration projects.
2. Do not expose the Semgrep CLI as an unrestricted public scanning service.
3. Keep the tool environment isolated from the core application.
4. Reassess advisories when upstream Semgrep dependency updates become available.
5. Do not classify these vulnerabilities as remediated until a verified fix is installed.

**Residual risk:** Unresolved. The current configuration is intended for controlled portfolio demonstrations, not an unrestricted production scanning service.

These restrictions reduce some exposure but do not guarantee that the affected functionality is unreachable.

## AI Security Testing Limitations

The framework distinguishes between synthetic security findings, observed security outcomes, and behavioral signals requiring further review.

A confirmed synthetic finding demonstrates an outcome within a controlled test environment. It must not be interpreted as proof of a vulnerability in a production AI system.

A successful scanner execution does not guarantee complete assessment coverage.

## Responsible Use

Use this framework only against systems you own or are authorized to test.

Do not commit API keys, private credentials, confidential prompts, personal information, or sensitive assessment reports.

## Vulnerability Reporting

Security issues should be reported privately to the repository maintainers through an available private reporting channel.

Do not disclose active credentials, sensitive user data, or exploitable vulnerabilities in public GitHub issues.