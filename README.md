# Automated LLM Red Teaming & Security Regression Framework

[![Security Framework CI](https://github.com/KANDI-KANDI-ANAND/automated-llm-redteam-framework/actions/workflows/security-ci.yml/badge.svg)](https://github.com/KANDI-KANDI-ANAND/automated-llm-redteam-framework/actions/workflows/security-ci.yml)

An AI security testing framework designed to evaluate LLM applications, RAG pipelines, and AI agents through controlled adversarial testing, security regression analysis, static security scanning, and dependency vulnerability assessment.

The framework combines behavioral AI security evidence with traditional application security tools to generate structured, reviewable assessment reports.

## Key Capabilities

### 1. Automated LLM Security Testing

Supports controlled adversarial assessment of AI applications, including:

- Prompt injection scenarios
- Retrieval-Augmented Generation security testing
- AI agent tool misuse
- Multi-turn attack scenarios
- Authorization boundary testing

### 2. Security Regression Testing

Compares assessment results across different executions to identify changes in observed security behavior.

Regression outcomes are interpreted according to their underlying evidence rather than automatically treating behavioral changes as confirmed vulnerability fixes.

### 3. Statistical Assessment

Provides structured trial-level assessment data and statistical summaries.

Results distinguish between confirmed experimental outcomes, behavioral observations, blocked attempts, inconclusive trials, and execution failures.

### 4. Static Application Security Testing

Integrates:

- **Bandit:** Python security analysis.
- **Semgrep:** Configurable static-analysis rules.
- **pip-audit:** Known Python dependency vulnerability assessment.

### 5. Unified Security Findings

Normalizes scanner outputs into a consistent structure while preserving:

- Original scanner evidence
- Rule identifiers
- Security severity
- Verification status
- Finding locations
- Remediation recommendations

### 6. Unified Security Reporting

Generates structured JSON and standalone HTML assessment reports.

Reports include finding summaries, scanner execution status, evidence classifications, and assessment limitations.

## Architecture

The framework contains:

1. An adversarial AI testing engine.
2. Security observation and evaluation components.
3. Statistical assessment and regression analysis.
4. Security findings generation.
5. External security scanner adapters.
6. A findings normalization layer.
7. Unified assessment orchestration.
8. JSON and HTML reporting.

## Technology Stack

- Python
- Pydantic
- Typer
- pytest
- uv
- Bandit
- pip-audit
- Semgrep
- Google Gemini API integration

## Installation

### Requirements

- Python 3.11
- uv
- Git
- Semgrep CLI

Clone the repository and restore the locked environment:

```bash
uv sync --locked --python 3.11
```

Install Semgrep separately:

```bash
uv tool install "semgrep==1.188.0"
```

Verify the framework:

```bash
uv run python -m redteam.cli doctor
```

## Running Tests

```bash
uv run python -m pytest tests/ -q
```

## Security Scanning

### Bandit

```bash
uv run python -m redteam.cli bandit-scan --target redteam
```

### Dependency Audit

```bash
uv run python -m redteam.cli dependency-audit
```

### Semgrep

```bash
uv run python -m redteam.cli semgrep-scan --target redteam
```

## Unified Security Assessment

Run all three external scanners and generate a unified report:

```bash
uv run python -m redteam.cli unified-assessment --target redteam
```

The command generates:

```text
reports/unified/unified_security_assessment.json
reports/unified/unified_security_assessment.html
```

To incorporate a validated existing AI findings report:

```bash
uv run python -m redteam.cli unified-assessment \
    --target redteam \
    --ai-findings reports/phase10_findings.json \
    --overwrite
```

The AI findings input must follow the framework's validated Phase 10 findings schema.

## Security Evidence Classification

The framework distinguishes between:

**Static observations:** Potential issues identified by security analysis rules.

**Dependency advisories:** Known vulnerabilities associated with dependency versions.

**Confirmed synthetic violations:** Security outcomes confirmed within controlled synthetic testing environments.

**Confirmed observed outcomes:** Findings supported by assessment observations, subject to the limitations of the tested environment.

**Needs review:** Behavioral observations that do not independently establish a security violation.

These categories are not interchangeable.

## Demonstration Results

A controlled assessment generated nine normalized findings:

- Eight low-severity Bandit observations.
- One high-severity synthetic AI agent authorization finding.
- No findings from the configured Semgrep rules.
- No known dependency vulnerabilities reported in the main Python environment at the time of assessment.

The AI finding was confirmed only in a controlled mock environment. It does not demonstrate a vulnerability in a production model provider.

## Security Limitations

This framework is intended for authorized security testing and research.

Important limitations include:

- Static-analysis matches are not automatically confirmed vulnerabilities.
- Scanner execution does not establish complete source-code coverage.
- Zero findings does not prove that a system is secure.
- Synthetic attack results do not establish real-world exploitability.
- Dependency vulnerability results depend on available advisory information.
- Some filesystem security tests require operating-system permissions not available in every environment.
- Scanner dependencies and execution environments require independent maintenance.

## Responsible Use

Run security assessments only against systems you own or are explicitly authorized to test.

Do not include private data, live credentials, or confidential assessment evidence in public reports.

## Project Status

Core implementation is complete.

CI/CD integration, security hardening, compatibility verification, and publication checks are part of the final release process.