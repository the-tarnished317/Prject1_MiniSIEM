"""Luật quét web: nhiều yêu cầu lỗi (404 hoặc yêu cầu rác) từ một IP trong thời gian ngắn."""

from __future__ import annotations

from logy.models import AttackType, Event, ParseIssue, Severity, Source

from .base import Episode, WindowRule


class ScanningRule(WindowRule):
    attack_type = AttackType.SCANNING
    severity = Severity.MEDIUM

    def __init__(self, threshold: int = 20, window_seconds: int = 60,
                 count_parse_issues: bool = True) -> None:
        super().__init__(threshold, window_seconds)
        self.count_parse_issues = count_parse_issues

    def hit_from_event(self, event: Event):
        if event.source is Source.WEB and event.status_code == 404:
            return 1, ()
        return None

    def hit_from_issue(self, issue: ParseIssue):
        # Dòng rác (bắt tay TLS, "-", status lạ) thường do máy quét tạo ra.
        if self.count_parse_issues and issue.source is Source.WEB:
            return 1, ()
        return None

    def describe(self, episode: Episode) -> str:
        return (f"{episode.count} yêu cầu lỗi (404 hoặc yêu cầu rác) trong "
                f"{episode.duration_seconds} giây "
                f"(ngưỡng {self.threshold} lần/{self.window_seconds} giây)")
