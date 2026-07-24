"""Reading an X12 interchange without trusting anything about it.

Two decisions worth explaining:

* The file is decoded as latin-1, not utf-8. Not because X12 is latin-1 -- it
  is supposed to be a restricted ASCII subset -- but because latin-1 maps every
  byte to exactly one character, so a character offset is a byte offset. A file
  that breaks is exactly the kind of file that will not decode as utf-8, and
  "could not decode" is a useless finding when the whole job is locating the
  break. Non-ASCII bytes are reported separately as findings.

* Delimiters are read out of the ISA segment by fixed position, not guessed.
  The ISA is the one segment in X12 with fixed-length elements: it is always
  106 characters including its terminator, which puts the element separator at
  offset 3, the repetition separator at 82, the component separator at 104, and
  the segment terminator at 105.
"""

from __future__ import annotations

from dataclasses import dataclass

ISA_LENGTH = 106
ELEMENT_SEP_POS = 3
REPETITION_SEP_POS = 82
COMPONENT_SEP_POS = 104
SEGMENT_TERM_POS = 105

# X12 basic + extended character set is ASCII; anything else is suspect.
ASCII_MAX = 0x7F


class UnreadableFile(Exception):
    """The file cannot be tokenized at all. Carries a byte offset when known."""

    def __init__(self, message: str, byte_offset: int | None = None):
        super().__init__(message)
        self.byte_offset = byte_offset


@dataclass(frozen=True)
class Delimiters:
    element: str
    component: str
    repetition: str
    segment: str

    def describe(self) -> str:
        def show(char: str) -> str:
            return repr(char)[1:-1] if char.isprintable() else f"0x{ord(char):02X}"

        return (
            f"element={show(self.element)} component={show(self.component)} "
            f"repetition={show(self.repetition)} segment={show(self.segment)}"
        )


@dataclass(frozen=True)
class Segment:
    index: int  # 1-based position in the file
    id: str
    elements: list[str]  # elements[0] is the segment id
    byte_offset: int
    line: int
    raw: str

    def element(self, position: int) -> str:
        """1-based element accessor, empty string when absent. NM101 -> element(1)."""
        return self.elements[position] if position < len(self.elements) else ""


def read_bytes(path: str) -> bytes:
    with open(path, "rb") as handle:
        return handle.read()


def decode(data: bytes) -> str:
    """Byte-preserving decode. See module docstring."""
    return data.decode("latin-1")


def find_isa(text: str) -> int:
    """Offset of the ISA, skipping any BOM or leading whitespace."""
    offset = text.find("ISA")
    if offset == -1:
        raise UnreadableFile(
            "No ISA segment found. This is not an X12 interchange -- check "
            "whether the file is a wrapper (zip, PGP, MIME) or was truncated "
            "at the front."
        )
    return offset


def sniff(text: str) -> tuple[Delimiters, int]:
    """Extract delimiters from the ISA. Returns (delimiters, isa_offset)."""
    start = find_isa(text)
    isa = text[start : start + ISA_LENGTH]

    if len(isa) < ISA_LENGTH:
        raise UnreadableFile(
            f"The ISA segment is {len(isa)} characters; it must be {ISA_LENGTH}. "
            "The file is truncated at the very beginning.",
            byte_offset=start,
        )

    element = isa[ELEMENT_SEP_POS]
    component = isa[COMPONENT_SEP_POS]
    repetition = isa[REPETITION_SEP_POS]
    segment = isa[SEGMENT_TERM_POS]

    if element.isalnum():
        raise UnreadableFile(
            f"Element separator at ISA offset {ELEMENT_SEP_POS} is "
            f"{element!r}, which is alphanumeric. The ISA is malformed or "
            "the elements are not the required fixed widths.",
            byte_offset=start + ELEMENT_SEP_POS,
        )

    return Delimiters(element, component, repetition, segment), start


def _line_index(text: str) -> list[int]:
    """Offsets of every newline, so line numbers can be looked up by bisection."""
    return [i for i, ch in enumerate(text) if ch == "\n"]


def _line_at(newlines: list[int], offset: int) -> int:
    lo, hi = 0, len(newlines)
    while lo < hi:
        mid = (lo + hi) // 2
        if newlines[mid] < offset:
            lo = mid + 1
        else:
            hi = mid
    return lo + 1


def split_segments(
    text: str, delimiters: Delimiters, start: int = 0
) -> tuple[list[Segment], str]:
    """Split into segments. Returns (segments, trailing_remainder).

    A non-empty remainder means the file did not end on a segment terminator --
    the single most common signature of a truncated transmission.
    """
    newlines = _line_index(text)
    segments: list[Segment] = []
    offset = start
    index = 0
    body = text[start:]

    for chunk in body.split(delimiters.segment):
        chunk_length = len(chunk)
        stripped = chunk.strip("\r\n \t")
        lead = len(chunk) - len(chunk.lstrip("\r\n \t"))

        if stripped:
            index += 1
            elements = stripped.split(delimiters.element)
            segments.append(
                Segment(
                    index=index,
                    id=elements[0].strip().upper(),
                    elements=elements,
                    byte_offset=offset + lead,
                    line=_line_at(newlines, offset + lead),
                    raw=stripped,
                )
            )
        offset += chunk_length + len(delimiters.segment)

    # The split leaves whatever followed the final terminator as the last chunk.
    remainder = body.rsplit(delimiters.segment, 1)[-1] if delimiters.segment in body else body
    return segments, remainder.strip("\r\n \t")


def non_ascii_positions(data: bytes, limit: int = 10) -> list[tuple[int, int]]:
    """(byte_offset, byte_value) for bytes outside ASCII, capped at `limit`."""
    out = []
    for offset, value in enumerate(data):
        if value > ASCII_MAX:
            out.append((offset, value))
            if len(out) >= limit:
                break
    return out


def control_char_positions(data: bytes, limit: int = 10) -> list[tuple[int, int]]:
    """Control bytes that are not CR, LF, or tab -- NULs in particular."""
    allowed = {0x09, 0x0A, 0x0D}
    out = []
    for offset, value in enumerate(data):
        if value < 0x20 and value not in allowed:
            out.append((offset, value))
            if len(out) >= limit:
                break
    return out
