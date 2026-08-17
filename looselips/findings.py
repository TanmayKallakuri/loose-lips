"""Finding and severity types shared across the package."""

from __future__ import annotations

import enum
from dataclasses import dataclass


class Severity(enum.IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @classmethod
    def parse(cls, name: str) -> "Severity":
        try:
            return cls[name.upper()]
        except KeyError:
            raise ValueError(
                f"unknown severity {name!r} (expected low, medium, or high)"
            ) from None


@dataclass(frozen=True)
class Finding:
    detector: str
    severity: Severity
    path: str  # relative to scan root, posix separators
    line: int  # 1-based
    column: int  # 1-based
    matched: str  # already redacted where the detector requires it
    message: str

    def to_dict(self) -> dict:
        return {
            "detector": self.detector,
            "severity": self.severity.name.lower(),
            "path": self.path,
            "line": self.line,
            "column": self.column,
            "matched": self.matched,
            "message": self.message,
        }
