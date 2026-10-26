import os
import sys
from pathlib import Path
from typing import Optional
import typer
from rich.console import Console
from rich.table import Table

from devsecops_agent.config import settings
from devsecops_agent.context.extractor import ContextExtractor
from devsecops_agent.orchestrator.pipeline import OrchestrationPipeline
from devsecops_agent.schemas.pipeline import PipelineStage

app = typer.Typer(
    help="Autonomous Multi-Agent Framework for Containerized Vulnerability Exploitation and Remediation"
)
console = Console()


@app.command()
def scan(
    repo: str = typer.Option(".", help="Path to target git repository or codebase"),
    base_branch: Optional[str] = typer.Option(None, help="Base Git branch (e.g. main)"),
    head_branch: Optional[str] = typer.Option(None, help="Head/PR Git branch (e.g. feature/pr)"),
    diff_file: Optional[str] = typer.Option(None, help="Optional path to static diff file (fallback)"),
    test_cmd: str = typer.Option("pytest", help="Regression test command to execute in sandbox"),
    driver: str = typer.Option("docker", help="Sandbox driver: docker, auto, or local"),
    provider: Optional[str] = typer.Option(None, help="LLM Provider: gemini, openai, ollama, or mock"),
    api_key: Optional[str] = typer.Option(None, help="API Key for hosted LLM provider"),
    output_report: Optional[str] = typer.Option("reports/remediation_report.md", help="Path to write output markdown report")
):
    """
    Analyzes code changes in a Pull Request, confirms vulnerabilities via dynamic exploitation,
    and synthesizes verified non-regressive patches.
    """
    console.print(
        "[bold cyan]Autonomous Multi-Agent DevSecOps Framework[/bold cyan] [green](CET Group 14)[/green]"
    )

    repo_path = Path(repo).resolve()
    if not repo_path.exists():
        console.print(f"[bold red]Error:[/bold red] Repository path '{repo}' not found.")
        raise typer.Exit(code=1)

    # Configure LLM provider override if specified
    if provider:
        settings.LLM_PROVIDER = provider
    if api_key:
        if settings.LLM_PROVIDER == "gemini":
            settings.GEMINI_API_KEY = api_key
        else:
            settings.OPENAI_API_KEY = api_key
            settings.HOSTED_LLM_API_KEY = api_key

    console.print(f"• Active LLM Provider: [bold yellow]{settings.LLM_PROVIDER.upper()}[/bold yellow]")
    console.print(f"• Sandbox Driver: [bold blue]{driver.upper()}[/bold blue]")

    extractor = ContextExtractor(str(repo_path))

    # Extract Git PR diff directly from repository
    if diff_file:
        df = Path(diff_file)
        if df.exists():
            diff_text = df.read_text(encoding="utf-8")
            console.print(f"• Loaded diff from file: [italic]{diff_file}[/italic]")
        else:
            console.print(f"[bold red]Error:[/bold red] Diff file '{diff_file}' not found.")
            raise typer.Exit(code=1)
    else:
        diff_text = extractor.get_git_diff(base_branch, head_branch)
        if base_branch and head_branch:
            console.print(f"• Extracted Git PR diff: [italic]{base_branch}...{head_branch}[/italic]")
        elif base_branch:
            console.print(f"• Extracted Git diff against: [italic]{base_branch}[/italic]")
        else:
            console.print("• Extracted Git diff from repository HEAD")

    if not diff_text.strip():
        console.print("[yellow]No code changes detected in the specified Git range.[/yellow]")
        return

    candidates = extractor.extract_candidates_from_diff(diff_text)
    if not candidates:
        console.print("[yellow]No Python changes or vulnerability candidates detected in diff.[/yellow]")
        return

    console.print(f"Extracted [bold]{len(candidates)}[/bold] candidate(s) for verification.")

    orchestrator = OrchestrationPipeline(
        repo_path=str(repo_path),
        sandbox_driver=driver,
        test_command=test_cmd
    )

    pr_ref = f"{base_branch or 'main'}...{head_branch or 'HEAD'}"
    report = orchestrator.run(candidates, pr_ref=pr_ref)

    # Print summary table
    table = Table(title="Autonomous Remediation Summary")
    table.add_column("Candidate ID", style="cyan")
    table.add_column("OWASP Category", style="magenta")
    table.add_column("Exploit Confirmed", style="yellow")
    table.add_column("Remediation Status", style="green")

    for rec in report.records:
        confirmed = "YES" if (rec.exploit_report and rec.exploit_report.confirmed) else "NO"
        status_color = "green" if rec.status == PipelineStage.REMEDIATION_SUCCESS else "red"
        table.add_row(
            rec.candidate.id,
            rec.candidate.owasp_category.value,
            confirmed,
            f"[{status_color}]{rec.status.value}[/{status_color}]"
        )

    console.print(table)

    if output_report:
        out_p = Path(output_report)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(report.summary_markdown, encoding="utf-8")
        console.print(f"[bold green]Report written to:[/bold green] {output_report}")


@app.command()
def version():
    """Display system version and configuration."""
    from devsecops_agent import __version__
    console.print(f"[bold cyan]DevSecOps Multi-Agent Version:[/bold cyan] {__version__}")


if __name__ == "__main__":
    app()
