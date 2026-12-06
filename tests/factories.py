"""Hàm dựng Event/ParseIssue ngắn gọn cho test luật."""

from datetime import datetime, timedelta, timezone

from logy.models import Action, AuthMethod, Event, Outcome, ParseIssue, Source

T0 = datetime(2026, 11, 28, 10, 0, 0, tzinfo=timezone(timedelta(hours=7)))


def ssh_event(sec, ip="203.0.113.5", outcome=Outcome.FAILED, method=AuthMethod.PASSWORD,
              repeat=1, line=None):
    """Event SSH tại thời điểm T0 + `sec` giây."""
    return Event(
        timestamp=T0 + timedelta(seconds=sec), src_ip=ip, source=Source.SSH,
        action=Action.SSH_LOGIN, outcome=outcome, auth_method=method,
        repeat_count=repeat, user="root", line_no=line, log_file="auth.log",
    )


def web_event(sec, ip="203.0.113.9", status=200, path="/", line=None):
    """Event web tại thời điểm T0 + `sec` giây."""
    return Event(
        timestamp=T0 + timedelta(seconds=sec), src_ip=ip, source=Source.WEB,
        action=Action.HTTP_REQUEST, outcome=Outcome.UNKNOWN, method="GET", path=path,
        status_code=status, line_no=line, log_file="access.log",
    )


def web_issue(sec, ip="203.0.113.9", reason="bad_request", line=None):
    return ParseIssue(
        timestamp=T0 + timedelta(seconds=sec), src_ip=ip, source=Source.WEB, reason=reason,
        line_no=line, log_file="access.log",
    )
