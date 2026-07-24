"""837-specific structural checks.

Scope boundary, stated once and enforced throughout: these check whether the
file is internally consistent, not whether a claim is correct. A claim can be
perfectly well-formed here and still be denied. Nothing in this module knows
about medical necessity, coverage, eligibility, timely filing, or payer edits.

Two things are checked:

* the HL hierarchy actually forms a tree, and
* the money adds up between the claim level and the service lines.

Both are arithmetic and graph properties of the file itself.
"""

from __future__ import annotations

from decimal import Decimal, InvalidOperation

from .findings import Location, Report, Severity
from .tokenize import Segment

# HL03 hierarchical level codes used in the 837.
HL_LEVEL_NAMES = {
    "20": "billing provider",
    "21": "pay-to provider",
    "22": "subscriber",
    "23": "patient",
}

# Service line charge amounts live in different elements by claim flavor.
SERVICE_LINE_SEGMENTS = {
    "SV1": 2,  # professional: SV102
    "SV2": 3,  # institutional: SV203
    "SV3": 2,  # dental: SV302
}


def _loc(segment: Segment) -> Location:
    return Location(
        byte_offset=segment.byte_offset,
        line=segment.line,
        segment_index=segment.index,
        segment_id=segment.id,
    )


def check_hl_hierarchy(segments: list[Segment], report: Report) -> None:
    """HL01 must count up from 1, and HL02 must point at an HL that exists."""
    seen: dict[str, Segment] = {}
    expected = 1
    declared_children: dict[str, Segment] = {}
    actual_children: dict[str, int] = {}

    for segment in (s for s in segments if s.id == "HL"):
        hl_id = segment.element(1).strip()
        parent = segment.element(2).strip()
        level = segment.element(3).strip()
        child_code = segment.element(4).strip()

        if not hl_id.isdigit():
            report.add(
                "HL001",
                Severity.ERROR,
                f"HL01 is {hl_id!r}; it must be a number.",
                _loc(segment),
            )
        else:
            if int(hl_id) != expected:
                report.add(
                    "HL002",
                    Severity.ERROR,
                    f"HL01 is {hl_id} but the hierarchy expected {expected}. "
                    "HL ids must increment by one from the start of the "
                    "transaction set.",
                    _loc(segment),
                    hint="A gap here usually means a loop was dropped during "
                    "file assembly.",
                )
            expected = int(hl_id) + 1

        if hl_id in seen:
            report.add(
                "HL003",
                Severity.ERROR,
                f"HL01 {hl_id} was already used at line {seen[hl_id].line}.",
                _loc(segment),
            )
        else:
            seen[hl_id] = segment

        if parent:
            if parent not in seen:
                report.add(
                    "HL004",
                    Severity.FATAL,
                    f"HL02 references parent {parent!r}, which does not exist "
                    "earlier in this transaction set.",
                    _loc(segment),
                    hint="An orphaned loop. Everything hanging off it is "
                    "unreachable, so the receiver cannot attribute the claim.",
                )
            else:
                actual_children[parent] = actual_children.get(parent, 0) + 1

        if level and level not in HL_LEVEL_NAMES:
            report.add(
                "HL005",
                Severity.WARNING,
                f"HL03 level code {level!r} is not one of the codes used in "
                f"the 837 ({', '.join(sorted(HL_LEVEL_NAMES))}).",
                _loc(segment),
            )

        if child_code == "1":
            declared_children[hl_id] = segment

    for hl_id, segment in declared_children.items():
        if actual_children.get(hl_id, 0) == 0:
            level = segment.element(3).strip()
            name = HL_LEVEL_NAMES.get(level, "level")
            report.add(
                "HL006",
                Severity.ERROR,
                f"HL {hl_id} ({name}) sets HL04=1, declaring that child loops "
                "follow, but no HL references it as a parent.",
                _loc(segment),
            )


def _amount(raw: str) -> Decimal | None:
    text = raw.strip()
    if not text:
        return None
    try:
        return Decimal(text)
    except InvalidOperation:
        return None


def check_claim_amounts(segments: list[Segment], report: Report) -> None:
    """CLM02 must equal the sum of the service line charges beneath it."""
    current: Segment | None = None
    total = Decimal("0")
    line_count = 0

    def close(next_segment: Segment | None = None) -> None:
        nonlocal current, total, line_count
        if current is not None:
            declared = _amount(current.element(2))
            if declared is None:
                report.add(
                    "AMT001",
                    Severity.ERROR,
                    f"CLM02 is {current.element(2)!r}, which is not a number.",
                    _loc(current),
                )
            elif line_count == 0:
                report.add(
                    "AMT002",
                    Severity.ERROR,
                    f"Claim {current.element(1)!r} has no service lines.",
                    _loc(current),
                    hint="The claim loop was opened but the LX/SV loops are "
                    "missing -- a common truncation signature mid-file.",
                )
            elif declared != total:
                difference = declared - total
                report.add(
                    "AMT003",
                    Severity.ERROR,
                    f"Claim {current.element(1)!r} declares CLM02={declared} but "
                    f"its {line_count} service line(s) sum to {total} "
                    f"(off by {difference}).",
                    _loc(current),
                    hint="Arithmetic only -- this says the file disagrees with "
                    "itself, not that the amount is wrong.",
                )
        current = next_segment
        total = Decimal("0")
        line_count = 0

    for segment in segments:
        if segment.id == "CLM":
            close(segment)
        elif segment.id in SERVICE_LINE_SEGMENTS and current is not None:
            position = SERVICE_LINE_SEGMENTS[segment.id]
            value = _amount(segment.element(position))
            if value is None:
                report.add(
                    "AMT004",
                    Severity.ERROR,
                    f"{segment.id}{position:02d} is "
                    f"{segment.element(position)!r}, which is not a "
                    "line charge amount.",
                    _loc(segment),
                )
            else:
                total += value
            line_count += 1
        elif segment.id in {"SE", "GE", "IEA"}:
            close(None)

    close(None)
