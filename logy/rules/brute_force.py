"""Luật brute force SSH: nhiều lần đoán mật khẩu thất bại từ một IP trong thời gian ngắn.

Chỉ đếm `password` và `keyboard_interactive`; lần thử `publickey` sai không được tính.
"""

from __future__ import annotations

from logy.models import AttackType, Event, Outcome, Severity, Source

from .base import GUESSABLE_METHODS, Episode, WindowRule


class BruteForceRule(WindowRule):
    attack_type = AttackType.BRUTE_FORCE
    severity = Severity.HIGH

    def __init__(self, threshold: int = 5, window_seconds: int = 60) -> None:
        super().__init__(threshold, window_seconds)

    def hit_from_event(self, event: Event):
        if (event.source is Source.SSH and event.outcome is Outcome.FAILED
                and event.auth_method in GUESSABLE_METHODS):
            # Một dòng "message repeated N times" đại diện N lần, nên cộng repeat_count.
            return event.repeat_count, ()
        return None

    def describe(self, episode: Episode) -> str:
        return (f"{episode.count} lần đăng nhập SSH thất bại trong {episode.duration_seconds} giây "
                f"(ngưỡng {self.threshold} lần/{self.window_seconds} giây)")
