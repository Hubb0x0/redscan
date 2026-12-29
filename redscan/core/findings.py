"""Finding model and severity levels."""

from __future__ import annotations

import enum
from dataclasses import asdict, dataclass, field
from typing import Any


class Severity(enum.IntEnum):
    """Ordered so that higher = worse; sortable."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.capitalize()

    @classmethod
    def from_str(cls, value: str) -> Severity:
        return cls[value.strip().upper()]


# Confidence that a finding is a true positive, not noise.
class Confidence(enum.IntEnum):
    TENTATIVE = 0
    FIRM = 1
    CONFIRMED = 2

    @property
    def label(self) -> str:
        return self.name.capitalize()


@dataclass
class Finding:
    """A single issue reported by a detection module."""

    module: str
    name: str
    severity: Severity
    url: str
    confidence: Confidence = Confidence.FIRM
    parameter: str | None = None
    method: str = "GET"
    evidence: str = ""
    payload: str = ""
    description: str = ""
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)

    def dedup_key(self) -> tuple:
        """Identity used to collapse duplicate findings."""
        return (self.module, self.name, self.url, self.parameter, self.method)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.label
        d["confidence"] = self.confidence.label
        return d
