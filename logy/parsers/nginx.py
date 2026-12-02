"""Streaming parser for Nginx/Apache combined access logs."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterable, Iterator
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from logy.models import Action, Event, Outcome, ParseIssue, Source

from .common import MONTHS, ParseStats

_QUOTED = r'"(?P<{name}>(?:\\.|[^"\\])*)"'
_COMBINED = re.compile(
    r"^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+"
    r"\[(?P<timestamp>[^\]]+)\]\s+"
    + _QUOTED.format(name="request")
    + r"\s+(?P<status>\d{3})\s+(?P<bytes>\S+)\s+"
    + _QUOTED.format(name="referer")
    + r"\s+"
    + _QUOTED.format(name="agent")
    + r"(?:\s+.*)?$"
)
_TIMESTAMP = re.compile(
    r"^(?P<day>\d{2})/(?P<month>[A-Za-z]{3})/(?P<year>\d{4})"
    r":(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})"
    r"\s+(?P<sign>[+-])(?P<off_h>\d{2})(?P<off_m>\d{2})$"
)
_METHOD = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_PROTOCOL = re.compile(r"HTTP/[0-9.]+")


def _split_request(request: str) -> tuple[str, str] | None:
    """Tách dòng yêu cầu `METHOD <target> [HTTP/x.y]` thành (method, target).

    Target là mọi thứ ở giữa, kể cả khoảng trắng, để không mất payload dạng
    `/?id=1 UNION SELECT ...`. Viết bằng split/rsplit (thời gian tuyến tính) thay vì
    regex có `.*?` lười, vì regex đó chậm theo bình phương độ dài khi dòng chứa
    hàng nghìn khoảng trắng liên tiếp (ReDoS).
    """
    parts = request.split(None, 1)
    if len(parts) < 2 or not _METHOD.fullmatch(parts[0]):
        return None
    rest = parts[1]
    tail = rest.rsplit(None, 1)
    if len(tail) == 2 and _PROTOCOL.fullmatch(tail[1]):
        rest = tail[0]
    rest = rest.strip()
    return (parts[0], rest) if rest else None


def _unescape_quoted(value: str) -> str:
    return re.sub(r"\\([\\\"])", r"\1", value)


def _parse_timestamp(value: str) -> datetime:
    """Parse `28/Nov/2026:10:02:11 +0700`, giữ nguyên offset, không phụ thuộc locale."""
    m = _TIMESTAMP.match(value)
    if not m:
        raise ValueError("bad timestamp")
    month = MONTHS.get(m["month"].title())
    if month is None:
        raise ValueError("bad month")
    offset_hours = int(m["off_h"])
    offset_minutes = int(m["off_m"])
    if offset_hours > 23 or offset_minutes > 59:
        raise ValueError("bad timezone offset")
    offset = timedelta(hours=offset_hours, minutes=offset_minutes)
    if m["sign"] == "-":
        offset = -offset
    return datetime(
        int(m["year"]), month, int(m["day"]),
        int(m["hour"]), int(m["minute"]), int(m["second"]),
        tzinfo=timezone(offset),
    )


def parse_access_log(
    lines: Iterable[str],
    *,
    log_file: str | None = None,
    stats: ParseStats | None = None,
    on_issue: Callable[[ParseIssue], None] | None = None,
) -> Iterator[Event]:
    """Yield combined-format access events, retaining path and query string.
    """
    counters = stats if stats is not None else ParseStats()

    def report(reason: str, ip: str, ts: datetime, raw: str, line_no: int) -> None:
        counters.skip(reason)
        if on_issue is not None:
            on_issue(
                ParseIssue(
                    timestamp=ts, src_ip=ip, source=Source.WEB, reason=reason,
                    raw=raw, log_file=log_file, line_no=line_no,
                )
            )

    for line_no, raw_line in enumerate(lines, start=1):
        counters.lines_read += 1
        raw = raw_line.rstrip("\r\n")
        if not raw.strip():
            counters.skip("blank")
            continue
        match = _COMBINED.match(raw)
        if not match:
            counters.skip("malformed")
            continue
        try:
            src_ip = str(ipaddress.ip_address(match["ip"]))
        except ValueError:
            counters.skip("bad_ip")
            continue
        try:
            timestamp = _parse_timestamp(match["timestamp"])
        except (ValueError, OverflowError):
            counters.skip("bad_timestamp")
            continue
        status_code = int(match["status"])
        if not 100 <= status_code <= 599:
            report("bad_status", src_ip, timestamp, raw, line_no)
            continue

        request = _unescape_quoted(match["request"]).strip()
        split = _split_request(request)
        if split is None:
            report("bad_request", src_ip, timestamp, raw, line_no)
            continue
        method, target = split
        if target.startswith(("http://", "https://")):
            parsed = urlsplit(target)
            target = parsed.path or "/"
            if parsed.query:
                target += "?" + parsed.query

        remote_user = match["user"]
        agent = _unescape_quoted(match["agent"])
        try:
            event = Event(
                timestamp=timestamp,
                src_ip=src_ip,
                source=Source.WEB,
                action=Action.HTTP_REQUEST,
                outcome=Outcome.UNKNOWN,
                user=None if remote_user == "-" else remote_user,
                method=method,
                path=target,
                status_code=status_code,
                user_agent=None if agent == "-" else agent,
                raw=raw,
                log_file=log_file,
                line_no=line_no,
            )
        except ValueError:
            counters.skip("invalid_event")
            continue
        counters.events_created += 1
        yield event
