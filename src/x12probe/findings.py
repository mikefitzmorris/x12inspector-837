"""Findings: what broke, and exactly where.

Every finding carries a location so it can be acted on without opening the file
in a hex editor. Codes are stable strings so downstream tooling can filter on
them; they are never renumbered.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    INFO = 10
    WARNING = 20
    ERROR = 30
    FATAL = 40

    @property
    def label(self) -> str:
        return self.name


SEVERITY_BY_NAME = {s.name.lower(): s for s in Severity}


@dataclass(frozen=True)
class Location:
    """Where in the file. Byte offset is authoritative; line is a convenience."""

    byte_offset: int | None = None
    line: int | None = None
    segment_index: int | None = None  # 1-based position in the segment stream
    segment_id: str | None = None

    def render(self) -> str:
        parts = []
        if self.line is not None:
            parts.append(f"line {self.line}")
        if self.segment_index is not None:
            label = self.segment_id or "segment"
            parts.append(f"{label} #{self.segment_index}")
        if self.byte_offset is not None:
            parts.append(f"byte {self.byte_offset}")
        return ", ".join(parts) or "-"


@dataclass(frozen=True)
class Finding:
    code: str
    severity: Severity
    message: str
    location: Location = field(default_factory=Location)
    hint: str | None = None

    def render(self) -> str:
        base = (
            f"[{self.severity.label}] {self.code} at "
            f"{self.location.render()}: {self.message}"
        )
        return f"{base}\n    hint: {self.hint}" if self.hint else base


@dataclass
class Report:
    """Everything found in one file."""

    path: str
    findings: list[Finding] = field(default_factory=list)
    stats: dict = field(default_factory=dict)

    def add(
        self,
        code: str,
        severity: Severity,
        message: str,
        location: Location | None = None,
        hint: str | None = None,
    ) -> None:
        self.findings.append(
            Finding(code, severity, message, location or Location(), hint)
        )

    @property
    def worst(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)

    def count_by_severity(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for finding in self.findings:
            out[finding.severity.label] = out.get(finding.severity.label, 0) + 1
        return out

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "stats": self.stats,
            "counts": self.count_by_severity(),
            "findings": [
                {
                    "code": f.code,
                    "severity": f.severity.label,
                    "message": f.message,
                    "hint": f.hint,
                    "byte_offset": f.location.byte_offset,
                    "line": f.location.line,
                    "segment_index": f.location.segment_index,
                    "segment_id": f.location.segment_id,
                }
                for f in self.findings
            ],
        }
