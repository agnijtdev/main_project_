import asyncio
import os
import sys
from pathlib import Path
from typing import Optional
import typer
from rich.console import Console
from rich.table import Table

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
    diff_file: Optional[str] = typer.Option(None, help="Path to diff file (e.g. pr.diff)"),
    test_cmd: str = typer.Option("pytest", help="Regression test command to execute in sandbox"),
    driver: str = typer.Option("auto", help="Sandbox driver: auto, docker, or local"),
    output_report: Optional[str] = typer.Option(None, help="Path to write output markdown report")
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

    diff_text = ""
    if diff_file:
        df = Path(diff_file)
        if df.exists():
            diff_text = df.read_text(encoding="utf-8")
        else:
            console.print(f"[bold red]Error:[/bold red] Diff file '{diff_file}' not found.")
            raise typer.Exit(code=1)
    else:
        # Try running git diff HEAD~1 if in git repo
        try:
            import subprocess
            res = subprocess.run(["git", "diff", "HEAD~1"], cwd=str(repo_path), capture_output=True, text=True)
            diff_text = res.stdout
        except Exception:
            diff_text = ""

    extractor = ContextExtractor(str(repo_path))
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

    report = orchestrator.run(candidates)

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
