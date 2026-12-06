"""Luật "đăng nhập thành công sau chuỗi thất bại": dấu hiệu đoán đúng mật khẩu.

Với mỗi cặp (IP, phương thức), nhớ các lần thất bại trong `window_seconds` giây gần nhất.
Khi có một lần đăng nhập thành công bằng CÙNG phương thức và số lần thất bại đạt
`min_failures` thì báo Alert mức nghiêm trọng nhất. Chỉ xét `password` và
`keyboard_interactive`: đăng nhập bằng `publickey` không phải kết quả của việc đoán mật khẩu.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta

from logy.models import Alert, AttackType, AuthMethod, Event, Outcome, Severity, Source

from .base import GUESSABLE_METHODS, MAX_EVIDENCE_LINES, Rule, require_positive_int


@dataclass(slots=True)
class _Failure:
    timestamp: datetime
    weight: int
    line_no: int | None


class SuccessAfterFailureRule(Rule):
    attack_type = AttackType.SUCCESS_AFTER_FAILURE
    severity = Severity.CRITICAL

    def __init__(self, min_failures: int = 3, window_seconds: int = 300) -> None:
        self.min_failures = require_positive_int("min_failures", min_failures)
        self.window_seconds = require_positive_int("window_seconds", window_seconds)
        self._window = timedelta(seconds=self.window_seconds)
        self._failures: dict[tuple[str, AuthMethod], deque[_Failure]] = {}
        self._alerts: list[Alert] = []

    def on_event(self, event: Event) -> None:
        if event.source is not Source.SSH or event.auth_method not in GUESSABLE_METHODS:
            return
        key = (event.src_ip, event.auth_method)
        recent = self._failures.setdefault(key, deque())
        while recent and event.timestamp - recent[0].timestamp > self._window:
            recent.popleft()

        if event.outcome is Outcome.FAILED:
            recent.append(_Failure(event.timestamp, event.repeat_count, event.line_no))
            return

        # Đăng nhập thành công: kiểm tra chuỗi thất bại ngay trước đó.
        failures = sum(f.weight for f in recent)
        if event.outcome is Outcome.SUCCESS and failures >= self.min_failures:
            lines = [f.line_no for f in recent if f.line_no is not None]
            lines = lines[: MAX_EVIDENCE_LINES - 1]
            if event.line_no is not None:
                lines.append(event.line_no)
            self._alerts.append(Alert(
                rule=self.attack_type,
                severity=self.severity,
                src_ip=event.src_ip,
                start=recent[0].timestamp,
                end=event.timestamp,
                count=failures + 1,
                evidence_lines=tuple(lines),
                log_file=event.log_file,
                description=(f"Đăng nhập thành công bằng {event.auth_method.value} sau "
                             f"{failures} lần thất bại (ngưỡng {self.min_failures} lần/"
                             f"{self.window_seconds} giây)"),
            ))
        recent.clear()  # mỗi chuỗi thất bại chỉ được dùng cho một Alert

    def finish(self) -> list[Alert]:
        alerts = sorted(self._alerts, key=lambda a: (a.start, a.src_ip))
        self._failures.clear()
        self._alerts.clear()
        return alerts
