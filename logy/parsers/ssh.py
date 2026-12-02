"""Đọc log SSH (auth.log) thành Event.

Chỉ dòng `Failed|Accepted ...` tạo Event. Dòng `Invalid user ...` bị bỏ vì sshd còn ghi
`Failed password for invalid user ...` cho cùng lần thử (tạo cả hai sẽ đếm đôi).
Dòng `message repeated N times: [ ... ]` tạo một Event có `repeat_count = N`.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Iterator
from datetime import datetime, timedelta, timezone, tzinfo

from logy.models import Action, AuthMethod, Event, Outcome, Source

from .common import MONTHS, ParseStats

#  Các mẫu regex 
# Giờ kiểu syslog: "Nov 28 10:02:11 host sshd[123]: "
_SYSLOG_PREFIX = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})\s+\S+\s+"
    r"sshd(?:\[\d+\])?:\s+"
)
# Giờ kiểu ISO: "2026-11-28T10:02:11.123456+07:00 host sshd[123]: "
_ISO_PREFIX = re.compile(
    r"^(?P<year>\d{4})-(?P<month>\d{2})-(?P<day>\d{2})T"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})"
    r"(?:[.,](?P<frac>\d{1,9}))?"
    r"(?P<tz>Z|[+-]\d{2}:?\d{2})\s+\S+\s+"
    r"sshd(?:\[\d+\])?:\s+"
)
# "message repeated 5 times: [ Failed password for ... ]" -> lấy số lần (n) và thông điệp gốc
_REPEATED = re.compile(
    r"^message repeated (?P<n>\d+) times?: \[\s*(?P<inner>.*?)\s*\]\s*$"
)
# "Failed|Accepted <phương thức> for [invalid user ]<user> from <ip> port <cổng>"
_AUTH = re.compile(
    r"^(?P<result>Failed|Accepted) "
    r"(?P<method>password|publickey|keyboard-interactive/pam) for "
    r"(?P<invalid>invalid user )?(?P<user>\S*?) from (?P<ip>\S+) port \d+\b"
)
_METHODS = {
    "password": AuthMethod.PASSWORD,
    "publickey": AuthMethod.PUBLICKEY,
    "keyboard-interactive/pam": AuthMethod.KEYBOARD_INTERACTIVE,
}
# Tháng giảm từ ngần này tháng trở lên so với dòng hợp lệ trước (Dec -> Jan) thì coi là sang năm mới. Giả định: log đầu vào theo thứ tự gần như thời gian.
_ROLLOVER_GAP = 6


# --- Xử lý thời gian 
def _parse_offset(value: str) -> tzinfo:
    """`Z`, `+07:00` hoặc `-0330` -> múi giờ."""
    if value == "Z":
        return timezone.utc
    sign = -1 if value[0] == "-" else 1
    digits = value[1:].replace(":", "")
    return timezone(sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:])))


def _iso_time(prefix: re.Match[str]) -> datetime | None:
    """Giờ ISO 8601 tự mang múi giờ. Trả None nếu ngày giờ không hợp lệ."""
    frac = (prefix["frac"] or "0").ljust(6, "0")[:6]
    try:
        return datetime(
            int(prefix["year"]), int(prefix["month"]), int(prefix["day"]),
            int(prefix["hour"]), int(prefix["minute"]), int(prefix["second"]),
            int(frac), tzinfo=_parse_offset(prefix["tz"]),
        )
    except (ValueError, OverflowError):
        return None


class _SyslogClock:
    """Gắn năm và múi giờ cho giờ syslog .Nhớ năm hiện tại và tháng của dòng hợp lệ trước đó để tự tăng năm khi qua Dec -> Jan.
    """
 
    def __init__(self, year: int, tz: tzinfo) -> None:
        self.year = year
        self.tz = tz
        self.last_month: int | None = None

    def at(self, month: int, prefix: re.Match[str]) -> datetime | None:
        """Giờ đầy đủ của dòng, hoặc None nếu ngày không tồn tại (ví dụ Feb 30)."""
        rolled = self.last_month is not None and self.last_month - month >= _ROLLOVER_GAP
        year = self.year + 1 if rolled else self.year
        try:
            moment = datetime(
                year, month, int(prefix["day"]),
                int(prefix["hour"]), int(prefix["minute"]), int(prefix["second"]),
                tzinfo=self.tz,
            )
        except ValueError:
            return None  # dòng lỗi không được làm thay đổi năm hay mốc tháng
        self.year, self.last_month = year, month
        return moment


# --- Hàm chính 
def parse_auth_log(
    lines: Iterable[str],
    *,
    default_year: int | None = None,
    assumed_timezone: tzinfo = timezone.utc,
    log_file: str | None = None,
    stats: ParseStats | None = None,
) -> Iterator[Event]:
    """Đọc từng dòng log SSH và yield Event.

    Giờ syslog không có năm và múi giờ nên truyền `default_year` (năm của dòng đầu tiên) và
    `assumed_timezone` (múi giờ thật của máy chủ). `stats.assumed_timestamps` đếm số Event
    dùng hai giá trị suy đoán này. Dòng không thành Event được đếm theo lý do trong
    `stats.skipped_reasons`: blank, malformed, bad_timestamp, bad_ip, repeated_message,
    unsupported_message, invalid_event.
    """
    counters = stats if stats is not None else ParseStats()
    clock = _SyslogClock(
        default_year if default_year is not None else datetime.now().year, assumed_timezone
    )

    for line_no, raw_line in enumerate(lines, start=1):
        counters.lines_read += 1
        raw = raw_line.rstrip("\r\n")
        if not raw.strip():
            counters.skip("blank")
            continue

        # đọc phần đầu dòng để lấy giờ.
        prefix = _SYSLOG_PREFIX.match(raw)
        assumed = prefix is not None  # giờ syslog dùng năm/múi giờ suy đoán
        if prefix:
            month = MONTHS.get(prefix["month"])
            if month is None:
                counters.skip("bad_timestamp")
                continue
            timestamp = clock.at(month, prefix)
        else:
            prefix = _ISO_PREFIX.match(raw)
            timestamp = _iso_time(prefix) if prefix else None
        if prefix is None:
            counters.skip("malformed")
            continue

        # mở dòng "message repeated N times: [ ... ]" nếu có.
        message = raw[prefix.end():]
        repeat_count = 1
        if message.startswith("message repeated"):
            repeated = _REPEATED.match(message)
            if not repeated:
                counters.skip("repeated_message")
                continue
            repeat_count = int(repeated["n"])
            message = repeated["inner"]

        # nhận dạng thông điệp đăng nhập.
        login = _AUTH.match(message)
        if not login:
            counters.skip("unsupported_message")
            continue
        if timestamp is None:
            counters.skip("bad_timestamp")
            continue
        try:
            src_ip = str(ipaddress.ip_address(login["ip"]))
        except ValueError:
            counters.skip("bad_ip")
            continue

        # tạo Event (Event tự kiểm tra tính hợp lệ).
        try:
            event = Event(
                timestamp=timestamp,
                src_ip=src_ip,
                source=Source.SSH,
                action=Action.SSH_LOGIN,
                outcome=Outcome.FAILED if login["result"] == "Failed" else Outcome.SUCCESS,
                invalid_user=login["invalid"] is not None,
                user=login["user"] or None,
                auth_method=_METHODS[login["method"]],
                repeat_count=repeat_count,
                raw=raw,
                log_file=log_file,
                line_no=line_no,
            )
        except ValueError:
            counters.skip("invalid_event")
            continue
        counters.events_created += 1
        if assumed:
            counters.assumed_timestamps += 1
        yield event
