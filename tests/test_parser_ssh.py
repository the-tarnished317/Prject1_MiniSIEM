from datetime import timedelta, timezone

import pytest

from logy.models import AuthMethod, Outcome
from logy.parsers import ParseStats
from logy.parsers.ssh import parse_auth_log

IP = "203.0.113.7"


def parse(lines, **kw):
    stats = ParseStats()
    events = list(parse_auth_log(lines, default_year=2026, stats=stats, **kw))
    assert stats.lines_read == stats.events_created + stats.lines_skipped  # bất biến
    assert stats.events_created == len(events)
    return events, stats


def line(msg, ts="Nov 28 10:02:11", host="srv", pid=101):
    return f"{ts} {host} sshd[{pid}]: {msg}"


def test_failed_password():
    (ev,), _ = parse([line(f"Failed password for root from {IP} port 4022 ssh2")])
    assert ev.outcome is Outcome.FAILED
    assert (ev.user, ev.src_ip, ev.invalid_user) == ("root", IP, False)
    assert ev.auth_method is AuthMethod.PASSWORD and ev.repeat_count == 1
    assert ev.status_code is None
    assert ev.timestamp.year == 2026 and ev.timestamp.tzinfo is not None


def test_failed_password_invalid_user():
    (ev,), _ = parse([line(f"Failed password for invalid user admin from {IP} port 4023 ssh2")])
    assert ev.outcome is Outcome.FAILED and ev.invalid_user and ev.user == "admin"


def test_accepted_password():
    (ev,), _ = parse([line(f"Accepted password for alice from {IP} port 4030 ssh2")])
    assert ev.outcome is Outcome.SUCCESS and ev.user == "alice"


@pytest.mark.parametrize(
    "msg,outcome,method",
    [
        (f"Accepted publickey for alice from {IP} port 4031 ssh2: RSA SHA256:abc",
         Outcome.SUCCESS, AuthMethod.PUBLICKEY),
        (f"Failed publickey for root from {IP} port 4032 ssh2",
         Outcome.FAILED, AuthMethod.PUBLICKEY),
        (f"Failed keyboard-interactive/pam for root from {IP} port 4033 ssh2",
         Outcome.FAILED, AuthMethod.KEYBOARD_INTERACTIVE),
        (f"Accepted password for alice from {IP} port 4034 ssh2",
         Outcome.SUCCESS, AuthMethod.PASSWORD),
    ],
)
def test_auth_methods(msg, outcome, method):
    (ev,), _ = parse([line(msg)])
    assert ev.outcome is outcome and ev.auth_method is method


def test_repeated_message_sets_repeat_count():
    inner = f"Failed password for root from {IP} port 4035 ssh2"
    events, _ = parse([
        line(inner, ts="Nov 28 10:02:11"),
        line(f"message repeated 3 times: [ {inner}]", ts="Nov 28 10:02:20"),
        line(f"message repeated 1 time: [ {inner} ]", ts="Nov 28 10:02:25"),
    ])
    assert [e.repeat_count for e in events] == [1, 3, 1]
    assert all(e.outcome is Outcome.FAILED and e.auth_method is AuthMethod.PASSWORD for e in events)
    assert events[1].timestamp.second == 20  # thời gian của dòng tóm tắt
    assert sum(e.repeat_count for e in events) == 5


def test_assumed_timestamps_counted_only_for_syslog():
    msg = f"Failed password for root from {IP} port 22 ssh2"
    _, stats = parse([
        line(msg),
        f"2026-11-28T10:02:11+07:00 srv sshd[1]: {msg}",
    ])
    assert stats.events_created == 2 and stats.assumed_timestamps == 1


def test_empty_username():
    (ev,), _ = parse([line(f"Failed password for invalid user  from {IP} port 4034 ssh2")])
    assert ev.user is None and ev.invalid_user


def test_invalid_user_line_does_not_double_count():
    lines = [
        line(f"Invalid user test from {IP} port 4033"),
        line(f"Failed password for invalid user test from {IP} port 4033 ssh2"),
    ]
    events, stats = parse(lines)
    assert len(events) == 1
    assert stats.skipped_reasons == {"unsupported_message": 1}


def test_ipv6():
    (ev,), _ = parse([line("Failed password for root from 2001:db8::1 port 22 ssh2")])
    assert ev.src_ip == "2001:db8::1"


def test_skip_reasons():
    lines = [
        "",
        "   ",
        "random garbage",
        "Nov 28 10:02:11 srv CRON[9]: pam_unix(cron:session): session opened",
        line("Connection closed by 203.0.113.7 port 4022 [preauth]"),
        line("message repeated: no count or brackets"),
        line("message repeated 2 times: [ Connection closed by 203.0.113.7 port 1 [preauth] ]"),
        line("Failed password for root from not-an-ip port 22 ssh2"),
        "Foo 28 10:02:11 srv sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2",
    ]
    events, stats = parse(lines)
    assert events == []
    assert stats.skipped_reasons == {
        "blank": 2,
        "malformed": 2,
        "unsupported_message": 2,
        "repeated_message": 1,
        "bad_ip": 1,
        "bad_timestamp": 1,
    }


def test_iso_timestamp_with_offset():
    msg = f"Failed password for root from {IP} port 22 ssh2"
    (ev,), _ = parse([f"2026-11-28T10:02:11.123456+07:00 srv sshd[1]: {msg}"])
    assert ev.timestamp.isoformat() == "2026-11-28T10:02:11.123456+07:00"
    assert ev.timestamp.utcoffset() == timedelta(hours=7)


def test_iso_timestamp_zulu_and_no_fraction():
    msg = f"Failed password for root from {IP} port 22 ssh2"
    (a, b), _ = parse([
        f"2026-11-28T10:02:11Z srv sshd[1]: {msg}",
        f"2026-11-28T10:02:12.5-0330 srv sshd[1]: {msg}",
    ])
    assert a.timestamp.utcoffset() == timedelta(0)
    assert b.timestamp.utcoffset() == -timedelta(hours=3, minutes=30)
    assert b.timestamp.microsecond == 500000


def test_assumed_timezone_applied_to_syslog():
    tz = timezone(timedelta(hours=7))
    (ev,), _ = parse(
        [line(f"Failed password for root from {IP} port 22 ssh2")], assumed_timezone=tz
    )
    assert ev.timestamp.utcoffset() == timedelta(hours=7)


def test_year_rollover_keeps_time_increasing():
    msg = f"Failed password for root from {IP} port 22 ssh2"
    events, _ = parse([
        line(msg, ts="Dec 31 23:59:58"),
        line(msg, ts="Jan  1 00:00:02"),
        line(msg, ts="Jan  1 00:00:05"),
    ])
    stamps = [e.timestamp for e in events]
    assert [t.year for t in stamps] == [2026, 2027, 2027]
    assert stamps == sorted(stamps)


def test_invalid_date_does_not_move_month_marker():
    # Feb 30 không hợp lệ: không được làm mất mốc tháng 12, nếu không Jan 1 sẽ không sang năm.
    msg = f"Failed password for root from {IP} port 22 ssh2"
    events, stats = parse([
        line(msg, ts="Dec 31 23:59:58"),
        line(msg, ts="Feb 30 00:00:00"),
        line(msg, ts="Jan  1 00:00:02"),
    ])
    assert [e.timestamp.year for e in events] == [2026, 2027]
    assert stats.skipped_reasons == {"bad_timestamp": 1}


def test_small_disorder_does_not_roll_year():
    msg = f"Failed password for root from {IP} port 22 ssh2"
    events, _ = parse([line(msg, ts="Mar 10 10:00:00"), line(msg, ts="Mar  9 10:00:00")])
    assert {e.timestamp.year for e in events} == {2026}


def test_feb_29_depends_on_leap_year():
    msg = line(f"Failed password for root from {IP} port 22 ssh2", ts="Feb 29 10:00:00")
    events, stats = parse([msg])
    assert events == [] and stats.skipped_reasons == {"bad_timestamp": 1}
    ok = list(parse_auth_log([msg], default_year=2028))
    assert len(ok) == 1


def test_line_numbers_and_log_file():
    events, _ = parse(
        ["noise", line(f"Failed password for root from {IP} port 22 ssh2")],
        log_file="auth.log",
    )
    assert events[0].line_no == 2 and events[0].log_file == "auth.log"


def test_streaming_from_file_with_bad_bytes(tmp_path):
    path = tmp_path / "auth.log"
    good = line(f"Failed password for root from {IP} port 22 ssh2").encode()
    path.write_bytes(good + b"\n\xff\xfe broken bytes\n" + good + b"\r\n")
    stats = ParseStats()
    with path.open(encoding="utf-8", errors="replace") as stream:
        events = list(parse_auth_log(stream, default_year=2026, stats=stats))
    assert len(events) == 2 and stats.lines_read == 3 and stats.lines_skipped == 1
    assert not events[1].raw.endswith("\r")
