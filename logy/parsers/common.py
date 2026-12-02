"""Thành phần dùng chung cho các parser."""

from __future__ import annotations

from dataclasses import dataclass, field

MONTHS: dict[str, int] = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


@dataclass(slots=True)
class ParseStats:
    """Thống kê một lần parse."""

    lines_read: int = 0
    events_created: int = 0
    lines_skipped: int = 0
    assumed_timestamps: int = 0
    skipped_reasons: dict[str, int] = field(default_factory=dict)

    def skip(self, reason: str) -> None:
        self.lines_skipped += 1
        self.skipped_reasons[reason] = self.skipped_reasons.get(reason, 0) + 1
