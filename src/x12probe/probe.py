"""Run every check against one file and hand back a Report."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from .claims import check_claim_amounts, check_hl_hierarchy
from .envelope import check_delimiters, check_encoding, check_envelope
from .findings import Location, Report, Severity
from .tokenize import (
    UnreadableFile,
    decode,
    read_bytes,
    sniff,
    split_segments,
)


def probe(path: str | Path) -> Report:
    path = Path(path)
    report = Report(path=str(path))

    try:
        data = read_bytes(str(path))
    except OSError as exc:
        report.add("IO001", Severity.FATAL, f"Could not read the file: {exc}")
        return report

    report.stats["bytes"] = len(data)
    if not data:
        report.add("IO002", Severity.FATAL, "File is empty.")
        return report

    check_encoding(data, report)
    text = decode(data)

    try:
        delimiters, isa_offset = sniff(text)
    except UnreadableFile as exc:
        report.add(
            "TOK001",
            Severity.FATAL,
            str(exc),
            Location(byte_offset=exc.byte_offset),
            hint="Nothing downstream can run until the ISA parses.",
        )
        return report

    report.stats["delimiters"] = delimiters.describe()
    check_delimiters(delimiters, report)

    if isa_offset > 0:
        report.add(
            "TOK002",
            Severity.WARNING,
            f"{isa_offset} byte(s) precede the ISA segment.",
            Location(byte_offset=0),
            hint="Leading whitespace or a wrapper header. Some translators "
            "tolerate it; many do not.",
        )

    segments, remainder = split_segments(text, delimiters, start=isa_offset)
    report.stats["segments"] = len(segments)
    counts = Counter(s.id for s in segments)
    report.stats["transaction_sets"] = counts.get("ST", 0)
    report.stats["claims"] = counts.get("CLM", 0)
    report.stats["service_lines"] = sum(
        counts.get(sid, 0) for sid in ("SV1", "SV2", "SV3")
    )

    if not segments:
        report.add("TOK003", Severity.FATAL, "No segments could be parsed.")
        return report

    check_envelope(segments, remainder, report)
    check_hl_hierarchy(segments, report)
    check_claim_amounts(segments, report)

    report.findings.sort(
        key=lambda f: (
            f.location.byte_offset if f.location.byte_offset is not None else 1 << 62,
            f.code,
        )
    )
    return report


def probe_many(paths: list[str | Path]) -> list[Report]:
    return [probe(p) for p in paths]
