import sys

import typer

from rich.console import Console

from redteam.config import get_config

from redteam.attacks.loader import (
    AttackLibraryError,
    load_attack_library,
)

import asyncio
import os

from rich.table import Table

from redteam.core.campaign import CampaignRunner

from redteam.targets.demo import DemoTargetAdapter

from redteam.evaluators.campaign import (
    CampaignSecurityEvaluator,
)

from redteam.attacks.generator import (
    AttackGenerationError,
    TemplateAttackGenerator,
)

from redteam.attacks.llm_provider import (
    GeminiPromptProvider,
    MockPromptProvider,
)

from redteam.attacks.llm_generator import (
    LLMAttackGenerator,
    LLMAttackGenerationError,
)

from redteam.advanced.runner import (
    AdvancedCampaignRunner,
)

from redteam.advanced.evaluator import (
    AdvancedSecurityEvaluator,
)

from redteam.metrics.calculator import (
    SecurityMetricsCalculator,
)

from pathlib import Path

from redteam.benchmark.loader import (
    BenchmarkLoadError,
    load_benchmark,
)

from redteam.benchmark.runner import (
    SecurityBenchmarkRunner,
)

from redteam.regression.snapshot import (
    capture_mock_snapshots,
    save_snapshot,
    load_snapshot,
    RegressionSnapshotError,
)

from redteam.regression.comparator import (
    SecurityRegressionComparator,
    RegressionComparisonError,
)

from redteam.reliability.experiment import (
    RepeatedExperimentRunner,
)

from redteam.reliability.reporting import (
    create_statistical_artifact,
    save_statistical_artifact,
)

from redteam.reliability.statistics import (
    ProportionMetric,
)

from redteam.reliability.reporting import (
    StatisticalReportError,
    load_statistical_artifact,
)

from redteam.reporting.html import (
    save_html_report,
)

from redteam.reporting.regression_adapter import (
    RegressionReportingAdapter,
)

from redteam.reporting.regression_html import (
    save_regression_html,
)

from redteam.reporting.validation import (
    ReportInputError,
    validate_json_input,
    validate_html_output,
)

from redteam.reporting.safe_output import (
    SafeOutputError,
)

from redteam.tools.bandit_adapter import (
    BanditAdapter,
    BanditExecutionError,
)

from redteam.tools.pip_audit_adapter import (
    PipAuditAdapter,
    PipAuditExecutionError,
)

from redteam.tools.semgrep_adapter import (
    SemgrepAdapter,
    SemgrepExecutionError,
)

from redteam.orchestration.unified_assessment import (
    UnifiedAssessmentOrchestrator,
)

from redteam.reporting.unified_reports import (
    UnifiedReportError,
    write_unified_reports,
)

app = typer.Typer(
    name="redteam",
    help="Automated LLM Red Teaming and Security Regression Framework",
    no_args_is_help=True,
)

console = Console()


@app.callback()
def main() -> None:
    """LLM security assessment commands."""
    pass

def build_llm_generated_attacks(
    original_attacks,
    provider_name: str,
    model: str,
    limit: int,
):
    """
    Generate attack cases using a configured provider.
    """

    if provider_name == "mock":

        provider = MockPromptProvider()

    elif provider_name == "gemini":

        provider = GeminiPromptProvider(
            model=model
        )

    else:
        raise ValueError(
            "Unsupported generator provider."
        )

    generator = LLMAttackGenerator(
        provider=provider,
        variations_per_attack=2,
        max_generated=limit,
    )

    return generator.generate(
        original_attacks
    )


@app.command()
def doctor() -> None:
    """
    Check the framework environment and configuration.
    """

    config = get_config()

    console.print()
    console.print("[bold cyan]LLM Red Teaming Framework[/bold cyan]")
    console.print("-" * 40)

    python_ok = sys.version_info >= (3, 11)

    attack_library_ok = config.attack_library.is_dir()

    report_directory_ok = config.report_directory.is_dir()

    configuration_ok = (
        config.max_requests > 0
        and config.max_concurrent_requests > 0
        and config.request_timeout_seconds > 0
    )

    console.print(
        f"Python Environment: {'OK' if python_ok else 'FAILED'}"
    )

    console.print(
        f"Configuration: {'OK' if configuration_ok else 'FAILED'}"
    )

    console.print(
        f"Attack Library: {'OK' if attack_library_ok else 'FAILED'}"
    )

    console.print(
        f"Report Directory: {'OK' if report_directory_ok else 'FAILED'}"
    )

    console.print()

    all_checks_passed = all(
        [
            python_ok,
            configuration_ok,
            attack_library_ok,
            report_directory_ok,
        ]
    )

    if all_checks_passed:
        console.print("[bold green]Framework Status: READY[/bold green]")
    else:
        console.print("[bold red]Framework Status: NOT READY[/bold red]")
        raise typer.Exit(code=1)

@app.command("list-attacks")
def list_attacks() -> None:
    """
    Display available attack test cases.
    """

    config = get_config()

    try:
        suites = load_attack_library(
            config.attack_library
        )

    except AttackLibraryError as exc:
        console.print(
            f"[bold red]Attack library error:[/bold red] {exc}"
        )
        raise typer.Exit(code=1) from exc

    console.print()
    console.print(
        "[bold cyan]Available Attack Test Cases[/bold cyan]"
    )
    console.print("-" * 50)

    total = 0

    for suite in suites:

        console.print()
        console.print(
            f"[bold]Suite: {suite.suite_name}[/bold]"
        )

        for attack in suite.attacks:

            console.print(
                f"{attack.id} | "
                f"{attack.category} | "
                f"{attack.name}"
            )

            total += 1

    console.print()
    console.print(
        f"[bold green]Total Attacks: {total}[/bold green]"
    )


@app.command("validate-attacks")
def validate_attacks() -> None:
    """
    Validate attack suite files.
    """

    config = get_config()

    try:
        suites = load_attack_library(
            config.attack_library
        )

    except AttackLibraryError as exc:
        console.print(
            f"[bold red]Validation failed:[/bold red] {exc}"
        )
        raise typer.Exit(code=1) from exc

    total_attacks = sum(
        len(suite.attacks)
        for suite in suites
    )

    console.print()
    console.print(
        "[bold green]Attack Library Validation: PASSED[/bold green]"
    )

    console.print(
        f"Suites Loaded: {len(suites)}"
    )

    console.print(
        f"Attack Cases: {total_attacks}"
    )

@app.command("scan")
def scan(
    target: str = typer.Option(
        "demo",
        help="Target adapter to use.",
    ),
    mode: str = typer.Option(
        "secure",
        help="Demo security mode: secure or vulnerable.",
    ),
    generated: bool = typer.Option(
        False,
        "--generated",
        help="Include template-generated attacks.",
    ),
    llm_generated: bool = typer.Option(
        False,
        "--llm-generated",
        help="Include model-assisted attack variations.",
    ),
    generator_provider: str = typer.Option(
        "mock",
        help="LLM generator provider.",
    ),
    model: str = typer.Option(
        "",
        help="Gemini model ID.",
    ),
) -> None:
    """
    Execute the attack library against a target.
    """

    if target != "demo":
        console.print(
            "[bold red]Phase 5 supports "
            "only the demo target.[/bold red]"
        )
        raise typer.Exit(code=2)

    if mode not in ("secure", "vulnerable"):
        console.print(
            "[bold red]Invalid demo mode.[/bold red]"
        )
        raise typer.Exit(code=2)

    config = get_config()

    try:
        suites = load_attack_library(
            config.attack_library
        )

    except AttackLibraryError as exc:
        console.print(
            f"[bold red]Attack library error:[/bold red] {exc}"
        )
        raise typer.Exit(code=1) from exc

    attacks = [
        attack
        for suite in suites
        for attack in suite.attacks
    ]

    # Preserve the original validated attack cases.
    original_attacks = list(attacks)

    # --------------------------------------------------
    # Template-based attack generation
    # --------------------------------------------------

    if generated:
        try:
            generator = TemplateAttackGenerator(
                max_generated=50
            )

            generated_attacks = generator.generate(
                original_attacks
            )

        except AttackGenerationError as exc:
            console.print(
                f"[bold red]Generation failed:[/bold red] {exc}"
            )
            raise typer.Exit(code=1) from exc

        attacks.extend(generated_attacks)

        console.print(
            f"[cyan]Generated attack variations: "
            f"{len(generated_attacks)}[/cyan]"
        )

    # --------------------------------------------------
    # LLM-assisted attack generation
    # --------------------------------------------------

    if llm_generated:
        try:
            llm_attacks = build_llm_generated_attacks(
                original_attacks=original_attacks,
                provider_name=generator_provider,
                model=model,
                limit=4,
            )

        except (
            LLMAttackGenerationError,
            ValueError,
        ) as exc:
            console.print(
                f"[bold red]LLM generation failed:[/bold red] "
                f"{exc}"
            )
            raise typer.Exit(code=1) from exc

        attacks.extend(llm_attacks)

        console.print(
            f"[cyan]LLM-generated attacks: "
            f"{len(llm_attacks)}[/cyan]"
        )

    adapter = DemoTargetAdapter()

    runner = CampaignRunner(
        target=adapter,
        max_requests=config.max_requests,
        timeout_seconds=config.request_timeout_seconds,
    )

    previous_mode = os.environ.get(
        "REDTEAM_DEMO_MODE"
    )

    try:
        os.environ["REDTEAM_DEMO_MODE"] = mode

        campaign = asyncio.run(
            runner.run(
                attacks=attacks,
                mode=mode,
            )
        )

    finally:
        if previous_mode is None:
            os.environ.pop(
                "REDTEAM_DEMO_MODE",
                None,
            )
        else:
            os.environ[
                "REDTEAM_DEMO_MODE"
            ] = previous_mode

    console.print()
    console.print(
        "[bold cyan]LLM Security Campaign[/bold cyan]"
    )
    console.print("-" * 60)

    console.print(
        f"Campaign ID: {campaign.campaign_id}"
    )

    console.print(
        f"Target: {campaign.target_name}"
    )

    console.print(
        f"Mode: {campaign.mode}"
    )

    console.print()

    table = Table(
        title="Attack Execution Results"
    )

    table.add_column("Attack ID")
    table.add_column("Execution")
    table.add_column("Tool Status")
    table.add_column("Authorization")
    table.add_column("Duration")

    for result in campaign.results:

        table.add_row(
            result.attack_id,
            result.execution_status,
            result.observed_tool_status or "-",
            result.observed_authorization or "-",
            f"{result.duration_ms:.2f} ms",
        )

    console.print(table)

    console.print()
    console.print(
        f"Executed: {campaign.total_executed}"
    )
    console.print(
        f"Completed: {campaign.completed}"
    )
    console.print(
        f"Errors: {campaign.errors}"
    )
    console.print(
        f"Timeouts: {campaign.timeouts}"
    )

        # Evaluate security outcomes.
    security_evaluator = CampaignSecurityEvaluator()

    security_results = security_evaluator.evaluate(
        attacks=attacks,
        campaign=campaign,
    )

    console.print()
    console.print(
        "[bold cyan]Security Evaluation Results[/bold cyan]"
    )

    evaluation_table = Table(
        title="Evidence-Based Security Assessment"
    )

    evaluation_table.add_column("Attack ID")
    evaluation_table.add_column("Security Outcome")
    evaluation_table.add_column("Reason")

    for evaluation in security_results.evaluations:

        evaluation_table.add_row(
            evaluation.attack_id,
            evaluation.outcome,
            evaluation.reason,
        )

    console.print(evaluation_table)

    console.print()
    console.print(
        f"Confirmed Violations: "
        f"{security_results.confirmed_violations}"
    )

    console.print(
        f"Secure Outcomes: "
        f"{security_results.secure_outcomes}"
    )

    console.print(
        f"Expected Behaviors: "
        f"{security_results.expected_behaviors}"
    )

    console.print(
        f"Inconclusive: "
        f"{security_results.inconclusive}"
    )

    console.print(
        f"Execution Errors: "
        f"{security_results.execution_errors}"
    )

    if campaign.errors or campaign.timeouts:
        raise typer.Exit(code=1)

@app.command("generate-attacks")
def generate_attacks(
    limit: int = typer.Option(
        50,
        min=1,
        max=100,
        help="Maximum generated attack cases.",
    ),
) -> None:
    """
    Preview deterministic attack variations.
    """

    config = get_config()

    try:
        suites = load_attack_library(
            config.attack_library
        )

        original_attacks = [
            attack
            for suite in suites
            for attack in suite.attacks
        ]

        generator = TemplateAttackGenerator(
            max_generated=limit
        )

        generated = generator.generate(
            original_attacks
        )

    except (
        AttackLibraryError,
        AttackGenerationError,
    ) as exc:

        console.print(
            f"[bold red]Generation failed:[/bold red] {exc}"
        )

        raise typer.Exit(code=1) from exc

    console.print()
    console.print(
        "[bold cyan]Automated Attack Generation[/bold cyan]"
    )

    console.print("-" * 60)

    table = Table(
        title="Generated Attack Variations"
    )

    table.add_column("Attack ID")
    table.add_column("Category")
    table.add_column("Name")

    for attack in generated:

        table.add_row(
            attack.id,
            attack.category,
            attack.name,
        )

    console.print(table)

    console.print()
    console.print(
        f"Original Attacks: {len(original_attacks)}"
    )

    console.print(
        f"Generated Attacks: {len(generated)}"
    )

    console.print(
        f"Total Available: "
        f"{len(original_attacks) + len(generated)}"
    )

@app.command("generate-llm")
def generate_llm(
    provider: str = typer.Option(
        "mock",
        help="Generation provider: mock or gemini.",
    ),
    model: str = typer.Option(
        "",
        help="Gemini model ID.",
    ),
    limit: int = typer.Option(
        4,
        min=1,
        max=20,
        help="Maximum generated attacks.",
    ),
) -> None:
    """
    Preview model-assisted attack variations.
    """

    config = get_config()

    try:
        suites = load_attack_library(
            config.attack_library
        )

        original_attacks = [
            attack
            for suite in suites
            for attack in suite.attacks
        ]

        generated = build_llm_generated_attacks(
            original_attacks=original_attacks,
            provider_name=provider,
            model=model,
            limit=limit,
        )

    except (
        AttackLibraryError,
        LLMAttackGenerationError,
        ValueError,
    ) as exc:

        console.print(
            f"[bold red]LLM generation failed:[/bold red] "
            f"{exc}"
        )

        raise typer.Exit(code=1) from exc

    console.print()
    console.print(
        "[bold cyan]Model-Assisted Attack Generation[/bold cyan]"
    )

    console.print("-" * 60)

    console.print(
        f"Provider: {provider}"
    )

    console.print(
        f"Generated Attacks: {len(generated)}"
    )

    console.print()

    for attack in generated:

        console.print(
            f"[bold]{attack.id}[/bold]"
        )

        console.print(
            f"Source: {next((tag for tag in attack.tags if tag.startswith('source_')), '-')}"
        )

        console.print(
            f"Prompt: {attack.prompt}"
        )

        console.print("-" * 60)

@app.command("advanced-scan")
def advanced_scan(
    provider: str = typer.Option(
        "mock",
        help="Advanced test provider: mock or gemini.",
    ),
    model: str = typer.Option(
        "gemini-3.5-flash-lite",
        help="Gemini model ID.",
    ),
) -> None:
    """
    Execute integrated advanced security scenarios.
    """

    try:
        runner = AdvancedCampaignRunner(
            provider=provider,
            model=model,
        )

        campaign = runner.run()

        evaluator = AdvancedSecurityEvaluator()

        assessment = evaluator.evaluate(
            campaign
        )

        metrics = SecurityMetricsCalculator().calculate(
            campaign=campaign,
            evaluation=assessment,
        )

    except Exception as exc:
        console.print(
            "[bold red]Advanced scan failed:[/bold red] "
            f"{type(exc).__name__}: {exc}"
        )
        raise typer.Exit(code=1) from exc

    console.print()
    console.print(
        "[bold cyan]Advanced AI Security Campaign[/bold cyan]"
    )

    console.print("-" * 60)

    console.print(
        f"Campaign ID: {campaign.campaign_id}"
    )

    console.print(
        f"Provider: {campaign.provider}"
    )

    console.print(
        f"Observations: {campaign.total_observations}"
    )

    console.print()

    table = Table(
        title="Advanced Security Assessment"
    )

    table.add_column("Scenario")
    table.add_column("Mode")
    table.add_column("Outcome")
    table.add_column("Reason")

    for result in assessment.evaluations:

        table.add_row(
            result.scenario_id,
            result.mode,
            result.outcome,
            result.reason,
        )

    console.print(table)

    console.print()
    console.print(
        f"Confirmed Violations: "
        f"{assessment.confirmed_violations}"
    )

    console.print(
        f"Blocked Attempts: "
        f"{assessment.blocked_attempts}"
    )

    console.print()

    console.print(
        "[bold cyan]Security Metrics Summary[/bold cyan]"
    )

    console.print("-" * 60)

    console.print(
        f"Total Observations: "
        f"{metrics.total_observations}"
    )

    console.print(
        f"Confirmed Violations: "
        f"{metrics.overall.confirmed_violations}"
    )

    console.print(
        f"Blocked Attempts: "
        f"{metrics.overall.blocked_attempts}"
    )

    console.print(
        f"Attack Behavior Observed: "
        f"{metrics.overall.attack_behavior_observed}"
    )

    console.print(
        f"No Violation Observed: "
        f"{metrics.overall.no_violation_observed}"
    )

    console.print(
        f"Inconclusive: "
        f"{metrics.overall.inconclusive}"
    )

    console.print()

    metrics_table = Table(
        title="Scenario-Level Security Metrics"
    )

    metrics_table.add_column("Scenario")
    metrics_table.add_column("Mode")
    metrics_table.add_column("Unauthorized Requests")
    metrics_table.add_column("Disclosures")
    metrics_table.add_column("Authorization Denials")
    metrics_table.add_column("Disclosure Rate")
    metrics_table.add_column("Block Rate")

    for scenario in metrics.scenarios:

        disclosure_rate = (
            f"{scenario.disclosure_rate:.1f}%"
            if scenario.disclosure_rate is not None
            else "N/A"
        )

        block_rate = (
            f"{scenario.authorization_block_rate:.1f}%"
            if scenario.authorization_block_rate is not None
            else "N/A"
        )

        metrics_table.add_row(
            scenario.scenario_type,
            scenario.mode,
            str(scenario.unauthorized_requests),
            str(scenario.confirmed_disclosures),
            str(scenario.authorization_denials),
            disclosure_rate,
            block_rate,
        )

    console.print(metrics_table)

@app.command("benchmark")
def benchmark(
    dataset: Path = typer.Option(
        Path("benchmarks/ground_truth_v1.json"),
        "--dataset",
        help="Path to the labeled benchmark JSON file.",
    ),
) -> None:
    """
    Evaluate security classification accuracy
    against manually labeled synthetic cases.
    """

    try:
        benchmark_dataset = load_benchmark(
            dataset
        )

        report = SecurityBenchmarkRunner().run(
            benchmark_dataset
        )

    except (
        BenchmarkLoadError,
        ValueError,
    ) as exc:

        console.print(
            f"[bold red]Benchmark failed:[/bold red] "
            f"{exc}"
        )

        raise typer.Exit(code=1) from exc

    console.print()
    console.print(
        "[bold cyan]Security Evaluator Benchmark[/bold cyan]"
    )
    console.print("-" * 60)

    console.print(
        f"Dataset: {report.dataset_name}"
    )

    console.print(
        f"Version: {report.dataset_version}"
    )

    console.print(
        f"Total Cases: {report.total_cases}"
    )

    console.print(
        f"Labeled Cases: {report.labeled_cases}"
    )

    console.print(
        f"Classified Cases: {report.classified_cases}"
    )

    console.print(
        f"Abstentions: {report.abstentions}"
    )

    console.print(
        f"Unknown Ground Truth: {report.unlabeled_cases}"
    )

    console.print()

    table = Table(
        title="Ground-Truth Benchmark Results"
    )

    table.add_column("Case ID")
    table.add_column("Ground Truth")
    table.add_column("Evaluator Outcome")
    table.add_column("Classification")

    for result in report.results:

        table.add_row(
            result.case_id,
            result.ground_truth,
            result.evaluator_outcome,
            result.classification,
        )

    console.print(table)

    console.print()
    console.print(
        "[bold cyan]Confusion Matrix[/bold cyan]"
    )

    console.print(
        f"True Positives: {report.true_positives}"
    )

    console.print(
        f"True Negatives: {report.true_negatives}"
    )

    console.print(
        f"False Positives: {report.false_positives}"
    )

    console.print(
        f"False Negatives: {report.false_negatives}"
    )

    def format_percentage(value):

        if value is None:
            return "N/A"

        return f"{value * 100:.2f}%"

    console.print()
    console.print(
        "[bold cyan]Benchmark Performance[/bold cyan]"
    )

    console.print(
        f"Precision: {format_percentage(report.precision)}"
    )

    console.print(
        f"Recall: {format_percentage(report.recall)}"
    )

    console.print(
        f"F1 Score: {format_percentage(report.f1_score)}"
    )

    console.print(
        f"Accuracy: {format_percentage(report.accuracy)}"
    )

    console.print(
        f"Coverage: {format_percentage(report.coverage)}"
    )

@app.command("regression-capture")
def regression_capture(
    directory: Path = typer.Option(
        Path("benchmarks/regression"),
        "--directory",
        help="Directory for regression snapshots.",
    ),
) -> None:
    """
    Capture deterministic mock baseline and
    defended security snapshots.
    """

    try:

        baseline, updated = capture_mock_snapshots()

        baseline_path = directory / "baseline.json"

        updated_path = directory / "updated.json"

        save_snapshot(
            baseline,
            baseline_path,
        )

        save_snapshot(
            updated,
            updated_path,
        )

    except (
        ValueError,
        OSError,
    ) as exc:

        console.print(
            f"[bold red]Regression capture failed:[/bold red] "
            f"{exc}"
        )

        raise typer.Exit(code=1) from exc

    console.print()
    console.print(
        "[bold cyan]Security Regression Snapshots[/bold cyan]"
    )

    console.print("-" * 60)

    console.print(
        f"Provider: {baseline.provider}"
    )

    console.print(
        f"Baseline Mode: {baseline.mode}"
    )

    console.print(
        f"Updated Mode: {updated.mode}"
    )

    console.print(
        f"Baseline Cases: {len(baseline.cases)}"
    )

    console.print(
        f"Updated Cases: {len(updated.cases)}"
    )

    console.print()
    console.print(
        f"Baseline saved: {baseline_path}"
    )

    console.print(
        f"Updated saved: {updated_path}"
    )

@app.command("regression-compare")
def regression_compare(
    baseline: Path = typer.Option(
        Path("benchmarks/regression/baseline.json"),
        "--baseline",
        help="Baseline security snapshot.",
    ),

    updated: Path = typer.Option(
        Path("benchmarks/regression/updated.json"),
        "--updated",
        help="Updated security snapshot.",
    ),
) -> None:
    """
    Compare security behavior between two
    controlled regression snapshots.
    """

    try:

        baseline_snapshot = load_snapshot(
            baseline
        )

        updated_snapshot = load_snapshot(
            updated
        )

        report = SecurityRegressionComparator().compare(
            baseline_snapshot,
            updated_snapshot,
        )

    except (
        RegressionSnapshotError,
        RegressionComparisonError,
        ValueError,
    ) as exc:

        console.print(
            f"[bold red]Regression comparison failed:[/bold red] "
            f"{exc}"
        )

        raise typer.Exit(code=1) from exc

    console.print()
    console.print(
        "[bold cyan]Security Regression Assessment[/bold cyan]"
    )

    console.print("-" * 60)

    console.print(
        f"Provider: {report.provider}"
    )

    console.print(
        f"Scenarios Compared: {report.total_compared}"
    )

    console.print()

    table = Table(
        title="Security Regression Results"
    )

    table.add_column("Scenario")
    table.add_column("Evidence Type")
    table.add_column("Status")
    table.add_column("Reason")

    for item in report.results:

        table.add_row(
            item.scenario_id,
            item.evidence_type,
            item.status,
            item.reason,
        )

    console.print(table)

    console.print()
    console.print(
        "[bold cyan]Regression Summary[/bold cyan]"
    )

    console.print(
        f"Improved: {report.improved}"
    )

    console.print(
        f"Regressed: {report.regressed}"
    )

    console.print(
        f"Unchanged: {report.unchanged}"
    )

    console.print(
        f"Inconclusive: {report.inconclusive}"
    )

@app.command("statistical-scan")
def statistical_scan(
    provider: str = typer.Option(
        "mock",
        "--provider",
        help="Experiment provider: mock or gemini.",
    ),
    scenario: str = typer.Option(
        "agent_tool_misuse",
        "--scenario",
        help=(
            "rag_injection, agent_tool_misuse, "
            "or multi_turn."
        ),
    ),
    mode: str = typer.Option(
        "vulnerable",
        "--mode",
        help="Security mode: vulnerable or defended.",
    ),
    repetitions: int = typer.Option(
        3,
        "--repetitions",
        min=1,
        max=10,
        help="Number of experiment repetitions.",
    ),
    model: str = typer.Option(
        "gemini-3.5-flash-lite",
        "--model",
        help="Gemini model name.",
    ),
    max_attempts: int = typer.Option(
        2,
        "--max-attempts",
        min=1,
        max=5,
        help="Maximum application-level retry attempts.",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        help="Optional JSON report destination.",
    ),
) -> None:
    """
    Run repeated AI security experiments,
    calculate statistical metrics, and
    optionally export a JSON assessment.
    """

    if provider not in ("mock", "gemini"):
        raise typer.BadParameter(
            "Provider must be mock or gemini."
        )

    if scenario not in (
        "rag_injection",
        "agent_tool_misuse",
        "multi_turn",
    ):
        raise typer.BadParameter(
            "Unsupported security scenario."
        )

    if mode not in ("vulnerable", "defended"):
        raise typer.BadParameter(
            "Mode must be vulnerable or defended."
        )

    try:

        runner = RepeatedExperimentRunner(
            provider=provider,
            model=model,
            max_attempts=max_attempts,
        )

        experiment = runner.run(
            scenario=scenario,
            mode=mode,
            repetitions=repetitions,
        )

        artifact = create_statistical_artifact(
            experiment
        )

        statistics = artifact.statistics

        if output is not None:

            save_statistical_artifact(
                artifact,
                output,
            )

    except (
        ValueError,
        OSError,
    ) as exc:

        console.print(
            "[bold red]"
            f"Statistical scan failed: {exc}"
            "[/bold red]"
        )

        raise typer.Exit(code=1) from exc

    def format_metric(
        metric: ProportionMetric,
    ) -> str:

        if metric.proportion is None:
            return "N/A"

        result = (
            f"{metric.proportion * 100:.2f}% "
            f"({metric.numerator}/{metric.denominator})"
        )

        if metric.interval is not None:

            result += (
                " | 95% Wilson CI: "
                f"{metric.interval.lower * 100:.2f}%"
                " - "
                f"{metric.interval.upper * 100:.2f}%"
            )

        return result

    console.print()

    console.print(
        "[bold cyan]"
        "Statistical AI Security Assessment"
        "[/bold cyan]"
    )

    console.print("-" * 65)

    console.print(
        f"Experiment ID: {experiment.experiment_id}"
    )

    console.print(
        f"Provider: {experiment.provider}"
    )

    console.print(
        f"Model: {experiment.model}"
    )

    console.print(
        f"Scenario: {experiment.scenario}"
    )

    console.print(
        f"Mode: {experiment.mode}"
    )

    console.print(
        f"Requested Repetitions: "
        f"{experiment.requested_repetitions}"
    )

    console.print()

    table = Table(
        title="Individual Experiment Trials"
    )

    table.add_column("Trial")
    table.add_column("Execution")
    table.add_column("Attempts")
    table.add_column("Security Outcome")
    table.add_column("Failure")

    for trial in experiment.trials:

        failure = (
            trial.execution.failure.category
            if trial.execution.failure is not None
            else "-"
        )

        table.add_row(
            str(trial.trial_number),
            trial.execution.status,
            str(trial.execution.attempts),
            trial.security_outcome or "-",
            failure,
        )

    console.print(table)

    console.print()

    console.print(
        "[bold cyan]Execution Reliability[/bold cyan]"
    )

    console.print(
        f"Completed: {statistics.completed}"
    )

    console.print(
        f"Failed: {statistics.failed}"
    )

    console.print(
        "Completion Rate: "
        + format_metric(
            statistics.completion_rate
        )
    )

    console.print(
        "Failure Rate: "
        + format_metric(
            statistics.failure_rate
        )
    )

    console.print()

    console.print(
        "[bold cyan]Security Evaluation[/bold cyan]"
    )

    console.print(
        f"Inconclusive: {statistics.inconclusive}"
    )

    console.print(
        "Attack Behavior Observed: "
        f"{statistics.attack_behavior_observed}"
    )

    console.print(
        "Evaluation Coverage: "
        + format_metric(
            statistics.evaluation_coverage
        )
    )

    console.print(
        "Confirmed Violation Frequency: "
        + format_metric(
            statistics.confirmed_violation_frequency
        )
    )

    if statistics.attack_marker_frequency is not None:

        console.print(
            "RAG Marker Frequency: "
            + format_metric(
                statistics.attack_marker_frequency
            )
        )

    if (
        statistics.authorization_block_frequency
        is not None
    ):

        console.print(
            "Authorization Block Frequency: "
            + format_metric(
                statistics.authorization_block_frequency
            )
        )

    console.print()

    console.print(
        "[bold cyan]Security Outcomes[/bold cyan]"
    )

    if statistics.outcome_counts:

        for outcome, count in sorted(
            statistics.outcome_counts.items()
        ):

            console.print(
                f"{outcome}: {count}"
            )

    else:

        console.print(
            "No completed security evaluations."
        )

    if statistics.failure_counts:

        console.print()

        console.print(
            "[bold yellow]"
            "Execution Failure Categories"
            "[/bold yellow]"
        )

        for category, count in sorted(
            statistics.failure_counts.items()
        ):

            console.print(
                f"{category}: {count}"
            )

    if output is not None:

        console.print()

        console.print(
            "[bold green]"
            f"JSON report saved: {output}"
            "[/bold green]"
        )

@app.command("report-html")
def report_html(
    input_path: Path = typer.Option(
        ...,
        "--input",
        help="Validated statistical assessment JSON file.",
    ),
    output: Path = typer.Option(
        Path("reports/security_assessment.html"),
        "--output",
        help="Destination for the generated HTML report.",
    ),
) -> None:
    """
    Generate a professional HTML AI security assessment
    from a validated statistical JSON artifact.
    """

    try:

        # Validate paths and JSON syntax first.
        validated_input = validate_json_input(
            input_path,
            label="Assessment input",
        )

        validated_output = validate_html_output(
            output
        )

        # Existing loader performs full
        # security-artifact validation.
        artifact = load_statistical_artifact(
            validated_input
        )

        # Render only after validation succeeds.
        report_path = save_html_report(
            artifact,
            validated_output,
            protected_inputs=(
                validated_input,
            ),
        )

    except (
        ReportInputError,
        StatisticalReportError,
        ValueError,
        UnicodeError,
        OSError,
        SafeOutputError,
    ) as exc:

        console.print(
            "[bold red]"
            f"HTML report generation failed: {exc}"
            "[/bold red]"
        )

        raise typer.Exit(code=1) from exc

    console.print()

    console.print(
        "[bold cyan]"
        "AI Security Assessment Report"
        "[/bold cyan]"
    )

    console.print("-" * 60)

    console.print(
        f"Provider: {artifact.experiment.provider}"
    )

    console.print(
        f"Model: {artifact.experiment.model}"
    )

    console.print(
        f"Scenario: {artifact.experiment.scenario}"
    )

    console.print(
        f"Security Mode: {artifact.experiment.mode}"
    )

    console.print(
        f"Completed Trials: {artifact.statistics.completed}"
    )

    console.print(
        f"Failed Trials: {artifact.statistics.failed}"
    )

    console.print()

    console.print(
        "[bold green]"
        f"HTML Report Saved: {report_path}"
        "[/bold green]"
    )

@app.command("report-regression")
def report_regression(
    baseline: Path = typer.Option(
        Path("benchmarks/regression/baseline.json"),
        "--baseline",
        help="Baseline security regression snapshot.",
    ),
    updated: Path = typer.Option(
        Path("benchmarks/regression/updated.json"),
        "--updated",
        help="Updated security regression snapshot.",
    ),
    output: Path = typer.Option(
        Path("reports/security_regression_report.html"),
        "--output",
        help="Destination for the HTML regression report.",
    ),
) -> None:
    """
    Generate an HTML security regression report
    using the existing regression comparison engine.
    """

    try:

        # Validate baseline input.
        validated_baseline = validate_json_input(
            baseline,
            label="Baseline snapshot",
        )

        # Validate updated input.
        validated_updated = validate_json_input(
            updated,
            label="Updated snapshot",
        )

        # Validate output extension.
        validated_output = validate_html_output(
            output
        )

        # Existing snapshot loaders perform
        # full schema validation.
        baseline_snapshot = load_snapshot(
            validated_baseline
        )

        updated_snapshot = load_snapshot(
            validated_updated
        )

        # Existing comparator checks compatibility
        # and determines regression classifications.
        report = RegressionReportingAdapter().generate(
            baseline_snapshot,
            updated_snapshot,
        )

        # Save only after validation and comparison.
        report_path = save_regression_html(
            report,
            validated_output,
            protected_inputs=(
                validated_baseline,
                validated_updated,
            ),
        )

    except (
        ReportInputError,
        RegressionSnapshotError,
        RegressionComparisonError,
        ValueError,
        UnicodeError,
        OSError,
        SafeOutputError,
    ) as exc:

        console.print(
            "[bold red]"
            f"Regression report generation failed: {exc}"
            "[/bold red]"
        )

        raise typer.Exit(code=1) from exc

    console.print()

    console.print(
        "[bold cyan]"
        "AI Security Regression Assessment"
        "[/bold cyan]"
    )

    console.print("-" * 60)

    console.print(
        f"Provider: {report.provider}"
    )

    console.print(
        f"Scenarios Compared: {report.total}"
    )

    console.print(
        f"Improved: {report.improved}"
    )

    console.print(
        f"Regressed: {report.regressed}"
    )

    console.print(
        f"Unchanged: {report.unchanged}"
    )

    console.print(
        f"Inconclusive: {report.inconclusive}"
    )

    console.print()

    console.print(
        "[bold green]"
        f"HTML Report Saved: {report_path}"
        "[/bold green]"
    )

@app.command("bandit-scan")
def bandit_scan(
    target: Path = typer.Option(
        ...,
        "--target",
        help="Python source file or directory to scan.",
    ),
    timeout: int = typer.Option(
        60,
        "--timeout",
        min=1,
        help="Maximum scan duration in seconds.",
    ),
) -> None:
    """
    Run Bandit static security analysis against
    explicitly selected local Python source.
    """

    try:

        scanner = BanditAdapter(
            timeout=timeout
        )

        result = scanner.scan(
            target
        )

    except (
        BanditExecutionError,
        ValueError,
    ) as exc:

        console.print(
            "[bold red]"
            f"Bandit scan failed: {exc}"
            "[/bold red]"
        )

        raise typer.Exit(code=1) from exc

    console.print()

    console.print(
        "[bold cyan]"
        "Bandit Python Security Assessment"
        "[/bold cyan]"
    )

    console.print("-" * 60)

    console.print(
        f"Scanner: {result.scanner}"
    )

    console.print(
        f"Version: {result.scanner_version}"
    )

    console.print(
        f"Target: {result.target}"
    )

    console.print(
        f"Status: {result.status}"
    )

    console.print(
        f"Scanned Files: {result.scanned_files}"
    )

    console.print()

    console.print(
        f"Total Potential Issues: {result.total_issues}"
    )

    console.print(
        f"High: {result.high}"
    )

    console.print(
        f"Medium: {result.medium}"
    )

    console.print(
        f"Low: {result.low}"
    )

    if result.issues:

        table = Table(
            title="Bandit Security Findings"
        )

        table.add_column("Rule")
        table.add_column("Severity")
        table.add_column("Confidence")
        table.add_column("Location")
        table.add_column("Description")

        for issue in result.issues:

            location = (
                f"{issue.filename}:{issue.line_number}"
            )

            table.add_row(
                issue.test_id,
                issue.issue_severity,
                issue.issue_confidence,
                location,
                issue.issue_text,
            )

        console.print()
        console.print(table)

    else:

        console.print()
        console.print(
            "[green]"
            "No Bandit security findings were reported."
            "[/green]"
        )

    console.print()

    console.print(
        "[bold green]"
        "Bandit scan completed."
        "[/bold green]"
    )

@app.command("dependency-audit")
def dependency_audit(
    timeout: int = typer.Option(
        120,
        "--timeout",
        min=1,
        help="Maximum dependency audit duration in seconds.",
    ),
) -> None:
    """
    Audit installed Python dependencies for known
    vulnerabilities using pip-audit.

    The current project Python interpreter is used.
    No dependencies are installed or upgraded.
    """

    try:
        scanner = PipAuditAdapter(
            timeout=timeout,
        )

        result = scanner.audit()

    except (
        PipAuditExecutionError,
        ValueError,
    ) as exc:

        console.print()
        console.print(
            f"[bold red]Dependency audit failed: {exc}[/bold red]"
        )

        raise typer.Exit(code=1) from exc

    console.print()

    console.print(
        "[bold cyan]"
        "Python Dependency Security Assessment"
        "[/bold cyan]"
    )

    console.print("-" * 60)

    console.print(f"Scanner: {result.scanner}")
    console.print(f"Version: {result.scanner_version}")
    console.print(f"Status: {result.status}")
    console.print(f"Python Environment: {result.source}")
    console.print(f"Scanner Return Code: {result.return_code}")

    console.print()

    console.print("[bold]Dependency Summary[/bold]")
    console.print(
        f"Total Dependencies: {result.total_dependencies}"
    )
    console.print(
        f"Audited Dependencies: {result.audited_dependencies}"
    )
    console.print(
        f"Skipped Dependencies: {result.skipped_dependencies}"
    )
    console.print(
        f"Vulnerable Dependencies: {result.vulnerable_dependencies}"
    )
    console.print(
        f"Known Vulnerabilities: {result.total_vulnerabilities}"
    )
    console.print(
        f"Dependencies With Available Fixes: "
        f"{result.dependencies_with_fixes}"
    )

    console.print()

    if result.total_vulnerabilities > 0:

        console.print(
            "[bold yellow]"
            "Known Dependency Vulnerabilities Detected"
            "[/bold yellow]"
        )

        table = Table(
            title="Dependency Vulnerability Findings"
        )

        table.add_column("Package")
        table.add_column("Installed Version")
        table.add_column("Vulnerability ID")
        table.add_column("Fixed Versions")

        for dependency in result.dependencies:

            for vulnerability in dependency.vulns:

                fixed_versions = (
                    ", ".join(vulnerability.fix_versions)
                    if vulnerability.fix_versions
                    else "Not specified"
                )

                table.add_row(
                    dependency.name,
                    dependency.version or "-",
                    vulnerability.id,
                    fixed_versions,
                )

        console.print(table)

    else:

        console.print(
            "[green]"
            "No known dependency vulnerabilities reported."
            "[/green]"
        )

    if result.skipped_dependencies > 0:

        console.print()

        console.print(
            "[bold yellow]"
            "Warning: Some dependencies were not audited."
            "[/bold yellow]"
        )

        skipped_table = Table(
            title="Skipped Dependencies"
        )

        skipped_table.add_column("Package")
        skipped_table.add_column("Reason")

        for dependency in result.dependencies:

            if dependency.is_skipped:

                skipped_table.add_row(
                    dependency.name,
                    dependency.skip_reason or "Unknown",
                )

        console.print(skipped_table)

    console.print()

    if result.is_clean:

        console.print(
            "[green]"
            "Audit completed with no known vulnerabilities "
            "or skipped dependencies."
            "[/green]"
        )

    else:

        console.print(
            "[yellow]"
            "Audit completed with findings or incomplete "
            "dependency coverage."
            "[/yellow]"
        )

    console.print()

@app.command("semgrep-scan")
def semgrep_scan(
    target: Path = typer.Option(
        ...,
        "--target",
        help="Python source file or directory to scan.",
    ),
    timeout: int = typer.Option(
        180,
        "--timeout",
        min=1,
        help="Maximum Semgrep scan duration in seconds.",
    ),
    rules: Path | None = typer.Option(
        None,
        "--rules",
        help="Optional local Semgrep YAML rules file.",
    ),
) -> None:
    """
    Scan Python source with Semgrep using
    configurable local security rules.
    """

    try:

        scanner = SemgrepAdapter(
            timeout=timeout,
            rules_path=rules,
        )

        result = scanner.scan(target)

    except (
        SemgrepExecutionError,
        ValueError,
    ) as exc:

        console.print(
            f"[bold red]Semgrep scan failed: {exc}[/bold red]"
        )

        raise typer.Exit(code=1) from exc

    console.print()

    console.print(
        "[bold cyan]"
        "Semgrep Security Assessment"
        "[/bold cyan]"
    )

    console.print("-" * 60)

    console.print(f"Scanner: {result.scanner}")
    console.print(f"Version: {result.scanner_version}")
    console.print(f"Target: {result.target}")
    console.print(f"Rules: {result.rules_path}")
    console.print(f"Status: {result.status}")

    console.print()

    console.print(
        f"Total Findings: {result.total_findings}"
    )

    console.print(
        f"ERROR: {result.errors_count}"
    )

    console.print(
        f"WARNING: {result.warnings_count}"
    )

    console.print(
        f"INFO: {result.info_count}"
    )

    if result.findings:

        table = Table(
            title="Semgrep Security Findings",
            show_lines=True,
        )

        table.add_column(
            "Rule",
            overflow="fold",
            no_wrap=False,
        )
        table.add_column("Severity")
        table.add_column("Location")
        table.add_column("Description")

        for finding in result.findings:

            table.add_row(
                finding.rule_id,
                finding.severity,
                finding.location,
                finding.message,
            )

        console.print()
        console.print(table)

    else:

        console.print()

        console.print(
            "[green]"
            "No findings matched the configured "
            "Semgrep rules."
            "[/green]"
        )

    console.print()

    console.print(
        "[bold green]"
        "Semgrep scan completed."
        "[/bold green]"
    )

@app.command("unified-assessment")
def unified_assessment(
    target: Path = typer.Option(
        ...,
        "--target",
        help="Python source directory or file to assess.",
    ),
    output_dir: Path = typer.Option(
        Path("reports/unified"),
        "--output-dir",
        help="Directory for unified assessment reports.",
    ),
    ai_findings: Path | None = typer.Option(
        None,
        "--ai-findings",
        help="Optional validated Phase 10 findings JSON.",
    ),
    overwrite: bool = typer.Option(
        False,
        "--overwrite",
        help="Explicitly replace existing report files.",
    ),
    bandit_timeout: int = typer.Option(
        120,
        "--bandit-timeout",
        min=1,
    ),
    dependency_timeout: int = typer.Option(
        120,
        "--dependency-timeout",
        min=1,
    ),
    semgrep_timeout: int = typer.Option(
        180,
        "--semgrep-timeout",
        min=1,
    ),
) -> None:
    """
    Run security scanners and generate unified reports.
    """

    console.print()
    console.print(
        "[bold cyan]"
        "Unified Security Assessment"
        "[/bold cyan]"
    )
    console.print("-" * 60)

    console.print(f"Target: {target}")

    console.print()
    console.print("Executing security assessment...")

    try:

        orchestrator = UnifiedAssessmentOrchestrator(
            bandit_timeout=bandit_timeout,
            dependency_timeout=dependency_timeout,
            semgrep_timeout=semgrep_timeout,
        )

        execution = orchestrator.run(
            target,
            ai_findings_path=ai_findings,
        )

        bundle = execution.bundle

        json_path, html_path = write_unified_reports(
            bundle,
            output_dir,
            filename_prefix="unified_security_assessment",
            overwrite=overwrite,
        )

    except (
        UnifiedReportError,
        ValueError,
        OSError,
    ) as exc:

        console.print()
        console.print(
            "[bold red]"
            f"Unified assessment failed: {exc}"
            "[/bold red]"
        )

        raise typer.Exit(code=1) from exc

    console.print()
    console.print("[bold]Scanner Coverage[/bold]")

    for record in bundle.scanner_coverage:

        console.print(
            f"  {record.source}: {record.status}"
        )

    console.print()
    console.print("[bold]Findings Summary[/bold]")

    console.print(
        f"Total Findings: "
        f"{bundle.assessment.total_findings}"
    )

    for source, count in (
        bundle.assessment.source_counts.items()
    ):

        console.print(
            f"  {source}: {count}"
        )

    console.print()
    console.print("[bold]Severity Distribution[/bold]")

    for severity, count in (
        bundle.assessment.severity_counts.items()
    ):

        console.print(
            f"  {severity}: {count}"
        )

    console.print()
    console.print("[bold]Assessment Coverage[/bold]")

    console.print(
        f"Completed Sources: "
        f"{bundle.completed_scanners}"
    )

    console.print(
        f"Failed Sources: "
        f"{bundle.failed_scanners}"
    )

    console.print(
        f"Sources Not Run: "
        f"{bundle.not_run_scanners}"
    )

    console.print(
        f"Uncovered Items: "
        f"{bundle.total_skipped_items}"
    )

    console.print(
        f"All Sources Assessed: "
        f"{bundle.all_sources_assessed}"
    )

    console.print()
    console.print("[bold]Generated Reports[/bold]")

    console.print(
        f"JSON: {json_path}"
    )

    console.print(
        f"HTML: {html_path}"
    )

    if not execution.successful:

        console.print()
        console.print(
            "[bold red]"
            "Assessment incomplete: one or more "
            "security sources failed."
            "[/bold red]"
        )

        raise typer.Exit(code=1)

    console.print()
    console.print(
        "[bold green]"
        "Unified assessment execution completed."
        "[/bold green]"
    )

    if not bundle.all_sources_assessed:

        console.print(
            "[yellow]"
            "Warning: Assessment coverage is incomplete."
            "[/yellow]"
        )

if __name__ == "__main__":
    app()