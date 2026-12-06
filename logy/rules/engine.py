"""Engine: chuyển từng Event/ParseIssue đến các luật rồi gom Alert."""

from __future__ import annotations

from collections.abc import Iterable

from logy.models import Alert, Event, ParseIssue

from .base import Rule


class Engine:
    """Dùng khi đọc log dạng streaming:

        engine = Engine(rules)
        for event in parse_access_log(f, on_issue=engine.feed):  # dòng rác đi thẳng vào engine
            engine.feed(event)
        alerts = engine.finish()

    Gọi `feed` theo đúng thứ tự dòng log để các cửa sổ thời gian đúng.
    """

    def __init__(self, rules: Iterable[Rule]) -> None:
        self.rules = list(rules)

    def feed(self, item: Event | ParseIssue) -> None:
        if isinstance(item, Event):
            for rule in self.rules:
                rule.on_event(item)
        elif isinstance(item, ParseIssue):
            for rule in self.rules:
                rule.on_issue(item)
        else:
            raise TypeError(f"Engine chỉ nhận Event hoặc ParseIssue, nhận được {type(item).__name__}")

    def finish(self) -> list[Alert]:
        """Đóng mọi đợt còn mở và trả về tất cả Alert, sắp theo thời gian bắt đầu."""
        alerts = [alert for rule in self.rules for alert in rule.finish()]
        return sorted(alerts, key=lambda a: (a.start, a.rule.value, a.src_ip))


def detect(items: Iterable[Event | ParseIssue], rules: Iterable[Rule]) -> list[Alert]:
    """Cách ngắn gọn khi đã có sẵn danh sách Event/ParseIssue theo thứ tự thời gian."""
    engine = Engine(rules)
    for item in items:
        engine.feed(item)
    return engine.finish()
