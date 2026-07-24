"""Interchange envelope integrity.

These are the checks that answer "where does this file break". They are
transaction-agnostic: an 835 or a 270 would be checked the same way. Nothing
here knows or cares what a claim means.
"""

from __future__ import annotations

from .findings import Location, Report, Severity
from .tokenize import (
    Delimiters,
    Segment,
    control_char_positions,
    non_ascii_positions,
)

UTF8_BOM = b"\xef\xbb\xbf"


def check_encoding(data: bytes, report: Report) -> None:
    if data.startswith(UTF8_BOM):
        report.add(
            "ENC001",
            Severity.ERROR,
            "File begins with a UTF-8 byte order mark before the ISA.",
            Location(byte_offset=0),
            hint="Most trading partners reject the interchange outright. Strip "
            "the first three bytes.",
        )

    for offset, value in non_ascii_positions(data):
        report.add(
            "ENC002",
            Severity.ERROR,
            f"Byte 0x{value:02X} is outside the X12 character set.",
            Location(byte_offset=offset),
            hint="Usually a smart quote, an em dash, or an accented character "
            "that survived a copy-paste into a patient or provider name.",
        )

    for offset, value in control_char_positions(data):
        report.add(
            "ENC003",
            Severity.FATAL if value == 0 else Severity.ERROR,
            f"Control byte 0x{value:02X} in the data stream.",
            Location(byte_offset=offset),
            hint="A NUL byte here usually means a partial write or a binary "
            "file that was concatenated onto the interchange.",
        )

    if data and not data.rstrip():
        report.add("ENC004", Severity.FATAL, "File contains only whitespace.")


def check_delimiters(delimiters: Delimiters, report: Report) -> None:
    if delimiters.segment in "\r\n":
        report.add(
            "DLM010",
            Severity.WARNING,
            "The segment terminator is a line break rather than a printable "
            "character.",
            hint="Legal but fragile: any transport that rewrites line endings "
            "will re-segment the file.",
        )

    seen = [delimiters.element, delimiters.component, delimiters.repetition]
    if delimiters.segment in seen or len(set(seen)) != len(seen):
        report.add(
            "DLM011",
            Severity.FATAL,
            f"Delimiters are not distinct: {delimiters.describe()}.",
            hint="Parsing past this point is guesswork.",
        )


def _loc(segment: Segment) -> Location:
    return Location(
        byte_offset=segment.byte_offset,
        line=segment.line,
        segment_index=segment.index,
        segment_id=segment.id,
    )


def check_envelope(segments: list[Segment], remainder: str, report: Report) -> None:
    """Walk the envelope, checking nesting, control numbers, and declared counts."""
    isa: Segment | None = None
    gs: Segment | None = None
    st: Segment | None = None

    groups_in_interchange = 0
    sets_in_group = 0
    interchange_controls: dict[str, Segment] = {}
    set_controls: dict[str, Segment] = {}

    for segment in segments:
        sid = segment.id

        if sid == "ISA":
            if isa is not None:
                report.add(
                    "ENV020",
                    Severity.ERROR,
                    "A second ISA opened before the previous one was closed "
                    "by an IEA.",
                    _loc(segment),
                    hint="Two interchanges were concatenated without closing "
                    "the first.",
                )
            isa = segment
            groups_in_interchange = 0
            control = segment.element(13)
            if control in interchange_controls:
                report.add(
                    "CTL040",
                    Severity.WARNING,
                    f"Interchange control number {control!r} was already used "
                    f"in this file at line {interchange_controls[control].line}.",
                    _loc(segment),
                    hint="Duplicate control numbers are the usual cause of a "
                    "payer silently discarding the second interchange.",
                )
            else:
                interchange_controls[control] = segment

        elif sid == "IEA":
            if isa is None:
                report.add(
                    "ENV021",
                    Severity.FATAL,
                    "IEA with no matching ISA.",
                    _loc(segment),
                )
                continue
            if gs is not None:
                report.add(
                    "ENV022",
                    Severity.ERROR,
                    "IEA closed the interchange while a functional group was "
                    f"still open (GS at line {gs.line}).",
                    _loc(segment),
                )
                gs = None
            _compare(
                report,
                "CTL020",
                "interchange control number",
                isa.element(13),
                segment.element(2),
                segment,
                "ISA13",
                "IEA02",
            )
            _compare_count(
                report,
                "CNT030",
                "functional groups",
                segment.element(1),
                groups_in_interchange,
                segment,
                "IEA01",
            )
            isa = None

        elif sid == "GS":
            if isa is None:
                report.add(
                    "ENV023",
                    Severity.ERROR,
                    "GS appears outside any interchange.",
                    _loc(segment),
                )
            gs = segment
            sets_in_group = 0
            groups_in_interchange += 1

        elif sid == "GE":
            if gs is None:
                report.add(
                    "ENV024", Severity.FATAL, "GE with no matching GS.", _loc(segment)
                )
                continue
            if st is not None:
                report.add(
                    "ENV025",
                    Severity.ERROR,
                    "GE closed the group while a transaction set was still "
                    f"open (ST at line {st.line}).",
                    _loc(segment),
                )
                st = None
            _compare(
                report,
                "CTL021",
                "group control number",
                gs.element(6),
                segment.element(2),
                segment,
                "GS06",
                "GE02",
            )
            _compare_count(
                report,
                "CNT031",
                "transaction sets",
                segment.element(1),
                sets_in_group,
                segment,
                "GE01",
            )
            gs = None

        elif sid == "ST":
            if gs is None:
                report.add(
                    "ENV026",
                    Severity.ERROR,
                    "ST appears outside any functional group.",
                    _loc(segment),
                )
            st = segment
            sets_in_group += 1
            control = segment.element(2)
            if control in set_controls:
                report.add(
                    "CTL041",
                    Severity.WARNING,
                    f"Transaction set control number {control!r} was already "
                    f"used at line {set_controls[control].line}.",
                    _loc(segment),
                )
            else:
                set_controls[control] = segment

        elif sid == "SE":
            if st is None:
                report.add(
                    "ENV027", Severity.FATAL, "SE with no matching ST.", _loc(segment)
                )
                continue
            _compare(
                report,
                "CTL022",
                "transaction set control number",
                st.element(2),
                segment.element(2),
                segment,
                "ST02",
                "SE02",
            )
            actual = segment.index - st.index + 1
            _compare_count(
                report,
                "CNT032",
                "segments between ST and SE inclusive",
                segment.element(1),
                actual,
                segment,
                "SE01",
                hint="A wrong SE01 almost always means segments were added or "
                "removed after the file was generated.",
            )
            st = None

    if st is not None:
        report.add(
            "ENV030",
            Severity.FATAL,
            f"Transaction set opened at line {st.line} was never closed by an SE.",
            _loc(st),
            hint="The file ends mid-transaction. This is the breakage point.",
        )
    if gs is not None:
        report.add(
            "ENV031",
            Severity.FATAL,
            f"Functional group opened at line {gs.line} was never closed by a GE.",
            _loc(gs),
        )
    if isa is not None:
        report.add(
            "ENV032",
            Severity.FATAL,
            f"Interchange opened at line {isa.line} was never closed by an IEA.",
            _loc(isa),
            hint="Truncated transmission, or the file was still being written "
            "when it was picked up.",
        )

    if remainder:
        preview = remainder[:60].replace("\n", " ")
        report.add(
            "TRN050",
            Severity.FATAL,
            f"File does not end on a segment terminator. Trailing data: {preview!r}",
            hint="Classic partial write. Compare the byte count against the "
            "sender's manifest.",
        )


def _compare(
    report: Report,
    code: str,
    what: str,
    opening: str,
    closing: str,
    segment: Segment,
    opening_name: str,
    closing_name: str,
) -> None:
    if opening.strip() != closing.strip():
        report.add(
            code,
            Severity.ERROR,
            f"Mismatched {what}: {opening_name}={opening!r} but "
            f"{closing_name}={closing!r}.",
            _loc(segment),
        )


def _compare_count(
    report: Report,
    code: str,
    what: str,
    declared: str,
    actual: int,
    segment: Segment,
    field_name: str,
    hint: str | None = None,
) -> None:
    text = declared.strip()
    if not text.isdigit():
        report.add(
            code,
            Severity.ERROR,
            f"{field_name} should be a count of {what} but is {declared!r}.",
            _loc(segment),
        )
        return
    if int(text) != actual:
        report.add(
            code,
            Severity.ERROR,
            f"{field_name} declares {int(text)} {what}; the file contains {actual}.",
            _loc(segment),
            hint=hint,
        )
