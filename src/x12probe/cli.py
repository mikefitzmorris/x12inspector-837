"""Command line interface.

    x12probe check inbox/*.837          human-readable findings
    x12probe check inbox/ --json        machine-readable, for a pipeline gate
    x12probe codes                      every check this tool performs
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from .findings import SEVERITY_BY_NAME, Report
from .probe import probe

app = typer.Typer(
    add_completion=False,
    help="Structural and data-integrity checks for X12 837 claim files.",
)
console = Console()

SEVERITY_STYLE = {
    "INFO": "dim",
    "WARNING": "yellow",
    "ERROR": "red",
    "FATAL": "bold red",
}

CHECK_CODES = [
    ("IO001/IO002", "File unreadable or empty"),
    ("ENC001", "UTF-8 byte order mark before the ISA"),
    ("ENC002", "Bytes outside the X12 character set"),
    ("ENC003", "Control bytes, including NUL, in the data stream"),
    ("ENC004", "File is entirely whitespace"),
    ("TOK001", "ISA missing, short, or unparseable"),
    ("TOK002", "Data before the ISA"),
    ("TOK003", "No segments parsed"),
    ("DLM010", "Segment terminator is a line break"),
    ("DLM011", "Delimiters are not distinct"),
    ("ENV020", "Nested ISA -- interchanges concatenated"),
    ("ENV021/ENV024/ENV027", "Trailer with no matching header"),
    ("ENV022/ENV025", "Trailer closed while an inner envelope was open"),
    ("ENV023/ENV026", "Header outside its parent envelope"),
    ("ENV030/ENV031/ENV032", "Envelope opened and never closed"),
    ("CTL020/CTL021/CTL022", "Header and trailer control numbers disagree"),
    ("CTL040/CTL041", "Duplicate control numbers within the file"),
    ("CNT030/CNT031/CNT032", "Declared counts disagree with the actual contents"),
    ("TRN050", "File does not end on a segment terminator"),
    ("HL001/HL002/HL003", "HL ids missing, out of sequence, or reused"),
    ("HL004", "HL references a parent that does not exist"),
    ("HL005", "HL level code outside the 837 set"),
    ("HL006", "HL declares children that never appear"),
    ("AMT001/AMT004", "Amount fields that are not numbers"),
    ("AMT002", "Claim with no service lines"),
    ("AMT003", "CLM02 disagrees with the sum of its service lines"),
]


def _expand(paths: list[Path]) -> list[Path]:
    found: list[Path] = []
    for path in paths:
        if path.is_dir():
            found.extend(
                sorted(
                    p
                    for p in path.rglob("*")
                    if p.is_file() and not p.name.startswith(".")
                )
            )
        else:
            found.append(path)
    return found


def _render(report: Report, show_clean: bool) -> None:
    stats = "  ".join(f"{k}={v}" for k, v in report.stats.items())
    if not report.findings:
        if show_clean:
            console.print(f"[green]OK[/green]  {report.path}  [dim]{stats}[/dim]")
        return

    worst = report.worst
    style = SEVERITY_STYLE.get(worst.label, "white") if worst else "white"
    console.print(f"[{style}]{worst.label if worst else ''}[/{style}]  {report.path}")
    console.print(f"      [dim]{stats}[/dim]")

    table = Table("severity", "code", "location", "finding", show_lines=False)
    for finding in report.findings:
        message = finding.message
        if finding.hint:
            message += f"\n[dim]{finding.hint}[/dim]"
        table.add_row(
            f"[{SEVERITY_STYLE.get(finding.severity.label, 'white')}]"
            f"{finding.severity.label}[/]",
            finding.code,
            finding.location.render(),
            message,
        )
    console.print(table)


@app.command()
def check(
    paths: list[Path] = typer.Argument(..., help="Files or directories to check."),
    as_json: bool = typer.Option(False, "--json", help="Emit JSON instead of a table."),
    fail_on: str = typer.Option(
        "error",
        help="Exit non-zero at this severity or worse: info, warning, error, fatal.",
    ),
    quiet: bool = typer.Option(False, "--quiet", help="Only show files with findings."),
):
    """Check one or more X12 837 files for structural and data-integrity breakage."""
    threshold = SEVERITY_BY_NAME.get(fail_on.lower())
    if threshold is None:
        console.print(
            f"[bold red]Stopped.[/bold red] --fail-on must be one of: "
            f"{', '.join(SEVERITY_BY_NAME)}"
        )
        raise typer.Exit(code=2)

    targets = _expand(paths)
    if not targets:
        console.print("[bold red]Stopped.[/bold red] No files matched.")
        raise typer.Exit(code=2)

    reports = [probe(target) for target in targets]

    if as_json:
        typer.echo(json.dumps([r.to_dict() for r in reports], indent=2))
    else:
        for report in reports:
            _render(report, show_clean=not quiet)

        clean = sum(1 for r in reports if not r.findings)
        console.print(
            f"\n{len(reports)} file(s) checked, {clean} clean, "
            f"{len(reports) - clean} with findings."
        )

    breached = [r for r in reports if r.worst is not None and r.worst >= threshold]
    raise typer.Exit(code=1 if breached else 0)


@app.command()
def codes():
    """List every check performed, with its stable code."""
    table = Table("code", "checks for")
    for code, description in CHECK_CODES:
        table.add_row(code, description)
    console.print(table)
    console.print(
        "\n[dim]All checks are structural or arithmetic. None of them assess "
        "whether a claim is payable.[/dim]"
    )


def main() -> int:
    app()
    return 0


if __name__ == "__main__":
    sys.exit(main())
