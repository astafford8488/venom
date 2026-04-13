"""VENOM CLI — command-line interface for malware analysis.

Commands:
    venom analyze    — Run full analysis pipeline on a sample
    venom static     — Static analysis only
    venom classify   — Neural classification only
    venom intel      — Threat intelligence lookup
    venom yara       — Generate YARA rules
    venom serve      — Start the REST API server
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.syntax import Syntax

from venom.engine import VenomEngine

console = Console()


@click.group()
@click.version_option(version="0.1.0")
def main() -> None:
    """VENOM — Neural Malware Analysis & Threat Intelligence Platform."""
    pass


@main.command()
@click.argument("file_path")
@click.option("--no-yara", is_flag=True, help="Skip YARA rule generation")
@click.option("--output", "-o", help="Output report as JSON")
def analyze(file_path: str, no_yara: bool, output: str | None) -> None:
    """Run the full malware analysis pipeline."""
    path = Path(file_path)
    if not path.exists():
        console.print(f"[red]File not found: {file_path}[/red]")
        sys.exit(1)

    engine = VenomEngine()
    console.print(f"[blue]Analyzing {path.name}...[/blue]")

    report = asyncio.run(engine.analyze(
        file_path=str(path),
        generate_yara=not no_yara,
    ))

    # Display report
    console.print(Panel(report.summary(), title="VENOM Report", border_style="cyan"))

    # Show YARA rule if generated
    if report.yara_rule:
        console.print(Panel(
            Syntax(report.yara_rule, "yara", theme="monokai"),
            title="Generated YARA Rule",
            border_style="green",
        ))

    if output:
        v = report.verdict
        out_data = {
            "classification": v.classification if v else "unknown",
            "risk_score": v.risk_score if v else 0,
            "confidence": v.confidence if v else 0,
            "malware_family": v.malware_family if v else "",
            "sha256": v.sample_hash if v else "",
            "iocs": report.iocs,
            "yara_rule": report.yara_rule,
        }
        Path(output).write_text(json.dumps(out_data, indent=2))
        console.print(f"[green]Report saved to {output}[/green]")


@main.command()
@click.argument("file_path")
def static(file_path: str) -> None:
    """Run static analysis on a sample."""
    from venom.static.analyzer import StaticAnalyzer

    path = Path(file_path)
    if not path.exists():
        console.print(f"[red]File not found: {file_path}[/red]")
        sys.exit(1)

    analyzer = StaticAnalyzer()
    data = path.read_bytes()
    report = analyzer.analyze(data, file_name=path.name)

    table = Table(title="Static Analysis")
    table.add_column("Property", style="bold")
    table.add_column("Value")

    table.add_row("File", report.file_name)
    table.add_row("Size", f"{report.file_size:,} bytes")
    table.add_row("Type", report.file_type)
    table.add_row("SHA-256", report.sha256)
    table.add_row("MD5", report.md5)
    table.add_row("Entropy", f"{report.entropy:.4f}")
    table.add_row("PE File", "Yes" if report.is_pe else "No")
    table.add_row("Packed", "Yes" if report.is_packed else "No")
    if report.machine:
        table.add_row("Architecture", report.machine)
    table.add_row("Suspicious Strings", str(len(report.suspicious_strings)))
    table.add_row("Suspicious Imports", str(len(report.suspicious_imports)))
    console.print(table)

    if report.risk_indicators:
        console.print("\n[red]Risk Indicators:[/red]")
        for ri in report.risk_indicators:
            console.print(f"  [red]•[/red] {ri}")

    if report.sections:
        sec_table = Table(title="PE Sections")
        sec_table.add_column("Name")
        sec_table.add_column("VSize", justify="right")
        sec_table.add_column("RSize", justify="right")
        sec_table.add_column("Entropy", justify="right")
        for s in report.sections:
            e_color = "red" if s.entropy > 7.0 else "yellow" if s.entropy > 6.0 else "green"
            sec_table.add_row(s.name, str(s.virtual_size), str(s.raw_size),
                            f"[{e_color}]{s.entropy:.2f}[/{e_color}]")
        console.print(sec_table)


@main.command()
@click.argument("file_path")
def classify(file_path: str) -> None:
    """Classify a sample using neural network."""
    from venom.static.analyzer import StaticAnalyzer
    from venom.neural.classifier import MalwareClassifier

    path = Path(file_path)
    if not path.exists():
        console.print(f"[red]File not found: {file_path}[/red]")
        sys.exit(1)

    analyzer = StaticAnalyzer()
    classifier = MalwareClassifier()

    data = path.read_bytes()
    features = analyzer.extract_features(data)
    predictions = classifier.predict(features)

    table = Table(title="Classification Results")
    table.add_column("Family", style="bold")
    table.add_column("Confidence", justify="right")
    table.add_column("Model")

    for pred in predictions[:10]:
        conf = pred["confidence"]
        color = "red" if conf > 0.5 else "yellow" if conf > 0.2 else "dim"
        table.add_row(
            pred["label"],
            f"[{color}]{conf:.1%}[/{color}]",
            pred.get("model", ""),
        )
    console.print(table)


@main.command()
@click.argument("hash_value")
def intel(hash_value: str) -> None:
    """Look up threat intelligence for a hash."""
    from venom.intelligence.lookup import ThreatIntelClient

    client = ThreatIntelClient()
    result = asyncio.run(client.lookup(hash_value))

    table = Table(title="Threat Intelligence")
    table.add_column("Property", style="bold")
    table.add_column("Value")

    table.add_row("SHA-256", result.get("sha256", "")[:32] + "...")
    table.add_row("Malicious", "Yes" if result.get("malicious") else "No")
    table.add_row("Risk Score", f"{result.get('risk_score', 0):.1f}/10")
    table.add_row("Family", result.get("malware_family", "N/A"))
    table.add_row("Sources", ", ".join(result.get("sources", [])) or "None")
    table.add_row("Tags", ", ".join(result.get("tags", [])) or "None")
    console.print(table)


@main.group()
def yara() -> None:
    """YARA rule generation."""
    pass


@yara.command("generate")
@click.argument("file_path")
@click.option("--output", "-o", help="Output YARA rule to file")
def yara_generate(file_path: str, output: str | None) -> None:
    """Generate a YARA rule from a sample."""
    from venom.static.analyzer import StaticAnalyzer
    from venom.yara.generator import YaraGenerator

    path = Path(file_path)
    if not path.exists():
        console.print(f"[red]File not found: {file_path}[/red]")
        sys.exit(1)

    analyzer = StaticAnalyzer()
    generator = YaraGenerator()

    data = path.read_bytes()
    static_report = analyzer.analyze(data, file_name=path.name)
    rule = generator.generate(data, static_report=static_report, file_name=path.name)

    console.print(Panel(
        Syntax(rule, "yara", theme="monokai"),
        title="Generated YARA Rule",
        border_style="green",
    ))

    if output:
        Path(output).write_text(rule, encoding="utf-8")
        console.print(f"[green]Rule saved to {output}[/green]")


@yara.command("from-description")
@click.argument("description")
@click.option("--model", "-m", default="claude-sonnet-4-20250514")
@click.option("--output", "-o", help="Output file")
def yara_from_description(description: str, model: str, output: str | None) -> None:
    """Generate a YARA rule from natural language description."""
    from venom.yara.generator import YaraGenerator

    generator = YaraGenerator()
    rule = asyncio.run(generator.generate_from_nl(description, model=model))

    console.print(Panel(
        Syntax(rule, "yara", theme="monokai"),
        title="LLM-Generated YARA Rule",
        border_style="green",
    ))

    if output:
        Path(output).write_text(rule, encoding="utf-8")
        console.print(f"[green]Rule saved to {output}[/green]")


@main.command()
@click.option("--host", default="0.0.0.0")
@click.option("--port", "-p", default=8000)
def serve(host: str, port: int) -> None:
    """Start the VENOM REST API server."""
    import uvicorn
    console.print(f"[cyan]Starting VENOM API on {host}:{port}[/cyan]")
    uvicorn.run("venom.api.server:app", host=host, port=port)


if __name__ == "__main__":
    main()
