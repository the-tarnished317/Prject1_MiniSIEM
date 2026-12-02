from datetime import timedelta

import pytest

from logy.models import Outcome
from logy.parsers import ParseStats
from logy.parsers.nginx import parse_access_log


def parse(lines, **kw):
    stats = ParseStats()
    events = list(parse_access_log(lines, stats=stats, **kw))
    assert stats.lines_read == stats.events_created + stats.lines_skipped  # bất biến
    assert stats.events_created == len(events)
    return events, stats


def line(request="GET /index.html HTTP/1.1", status="200", ip="203.0.113.7",
         user="-", ts="28/Nov/2026:10:02:11 +0700", referer="-", agent="curl/8"):
    return f'{ip} - {user} [{ts}] "{request}" {status} 512 "{referer}" "{agent}"'


@pytest.mark.parametrize("status", [200, 301, 404, 403, 500, 503])
def test_status_codes(status):
    (ev,), _ = parse([line(status=str(status))])
    assert ev.status_code == status
    assert ev.outcome is Outcome.UNKNOWN
    assert (ev.method, ev.path, ev.user_agent) == ("GET", "/index.html", "curl/8")


def test_timestamp_keeps_offset():
    (ev,), _ = parse([line()])
    assert ev.timestamp.isoformat() == "2026-11-28T10:02:11+07:00"
    (neg,), _ = parse([line(ts="28/Nov/2026:10:02:11 -0330")])
    assert neg.timestamp.utcoffset() == -timedelta(hours=3, minutes=30)


@pytest.mark.parametrize("offset", ["+1260", "+0060", "+2400"])
def test_invalid_timezone_offset_is_skipped_and_parser_continues(offset):
    invalid = line(ts=f"28/Nov/2026:10:02:11 {offset}")
    events, stats = parse([invalid, line()])
    assert len(events) == 1
    assert events[0].line_no == 2
    assert stats.skipped_reasons == {"bad_timestamp": 1}


def test_query_string_kept():
    (ev,), _ = parse([line("GET /search?q=a&page=2 HTTP/1.1")])
    assert ev.path == "/search?q=a&page=2"


def test_payload_with_spaces_is_not_truncated():
    (ev,), _ = parse([line("GET /?id=1 UNION SELECT 1,2 HTTP/1.1", agent="sqlmap")])
    assert ev.path == "/?id=1 UNION SELECT 1,2"


def test_request_without_protocol():
    (ev,), _ = parse([line("GET /old")])
    assert (ev.method, ev.path) == ("GET", "/old")


def test_connect_and_absolute_uri():
    (a, b), _ = parse([
        line("CONNECT example.com:443 HTTP/1.1"),
        line("GET http://example.com/a/b?x=1 HTTP/1.1"),
    ])
    assert a.method == "CONNECT" and a.path == "example.com:443"
    assert b.path == "/a/b?x=1"


def test_remote_user_and_quoted_agent():
    (ev,), _ = parse([line(user="alice", agent=r"Mozilla \"quoted\" agent")])
    assert ev.user == "alice"
    assert ev.user_agent == 'Mozilla "quoted" agent'


def test_dash_agent_becomes_none():
    (ev,), _ = parse([line(agent="-")])
    assert ev.user_agent is None


def test_extra_trailing_fields_ok():
    (ev,), _ = parse([line() + ' 0.012 "extra"'])
    assert ev.status_code == 200


def test_ipv6():
    (ev,), _ = parse([line(ip="2001:db8::1")])
    assert ev.src_ip == "2001:db8::1"


@pytest.mark.parametrize("status", ["000", "099", "600", "999"])
def test_out_of_range_status_is_skipped_not_crash(status):
    good = line()
    events, stats = parse([line(status=status), good])
    assert len(events) == 1
    assert stats.skipped_reasons == {"bad_status": 1}
    assert events[0].line_no == 2


@pytest.mark.parametrize("request_line", [r"\x16\x03\x01", "-", "GET", ""])
def test_garbage_request_counted_as_bad_request(request_line):
    events, stats = parse([line(request=request_line, status="400")])
    assert events == [] and stats.skipped_reasons == {"bad_request": 1}


def test_on_issue_reports_scanner_lines_with_ip_and_time():
    issues = []
    stats = ParseStats()
    lines = [
        line(),                                                   # Event bình thường
        line(request=r"\x16\x03\x01", status="400", ip="198.51.100.9"),
        line(request="-", status="408", ip="198.51.100.9", ts="28/Nov/2026:10:02:15 +0700"),
        line(status="999", ip="198.51.100.10"),
        "not a log line",                                         # không có IP/time: không có issue
        line(ip="999.1.1.1"),                                     # IP sai: không có issue
    ]
    events = list(parse_access_log(lines, log_file="a.log", stats=stats, on_issue=issues.append))
    assert len(events) == 1
    assert [(i.reason, i.src_ip, i.line_no) for i in issues] == [
        ("bad_request", "198.51.100.9", 2),
        ("bad_request", "198.51.100.9", 3),
        ("bad_status", "198.51.100.10", 4),
    ]
    assert issues[1].timestamp.isoformat() == "2026-11-28T10:02:15+07:00"
    assert issues[0].raw.startswith("198.51.100.9") and issues[0].log_file == "a.log"
    assert stats.skipped_reasons == {"bad_request": 2, "bad_status": 1, "malformed": 1, "bad_ip": 1}


def test_no_issue_callback_is_fine():
    events, stats = parse([line(request="-", status="408")])
    assert events == [] and stats.skipped_reasons == {"bad_request": 1}


def test_skip_reasons():
    lines = [
        "",
        "  ",
        "not a log line",
        line(ip="999.1.1.1"),
        line(ts="32/Nov/2026:10:02:11 +0700"),
        line(ts="28/Foo/2026:10:02:11 +0700"),
    ]
    events, stats = parse(lines)
    assert events == []
    assert stats.skipped_reasons == {"blank": 2, "malformed": 1, "bad_ip": 1, "bad_timestamp": 2}


def test_line_numbers_and_log_file():
    events, _ = parse(["", line()], log_file="access.log")
    assert events[0].line_no == 2 and events[0].log_file == "access.log"


def test_streaming_from_file(tmp_path):
    path = tmp_path / "access.log"
    path.write_bytes(
        line().encode() + b"\r\n" + b"\xff\xfe junk\n" + line("GET /b HTTP/1.1").encode() + b"\n"
    )
    stats = ParseStats()
    with path.open(encoding="utf-8", errors="replace") as stream:
        events = list(parse_access_log(stream, stats=stats))
    assert [e.path for e in events] == ["/index.html", "/b"]
    assert stats.lines_read == 3 and stats.lines_skipped == 1
