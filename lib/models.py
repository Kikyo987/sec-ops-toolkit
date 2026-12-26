"""Common report data. Check modules do not depend on an output format."""

import re
from dataclasses import dataclass
from typing import Dict, List

STATUSES = ("FAIL", "WARN", "UNKNOWN", "PASS", "INFO")
# Prevent escape sequences and direction overrides in terminal/report text.
_CONTROLS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


@dataclass(frozen=True)
class Finding:
    status: str
    title: str
    detail: str = ""
    recommendation: str = ""

    def __post_init__(self):
        if self.status not in STATUSES:
            raise ValueError("Invalid finding status")
        for key in ("title", "detail", "recommendation"):
            value = getattr(self, key).replace("\r\n", "\n")
            object.__setattr__(self, key, _CONTROLS.sub(" ", value))


@dataclass
class TargetResult:
    name: str
    connection: str
    checks: Dict[str, List[Finding]]


@dataclass
class Report:
    generated_at: str
    targets: List[TargetResult]
