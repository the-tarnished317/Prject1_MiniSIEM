import time

import pytest

from logy.models import AttackType, Severity
from logy.rules import WebAttackRule, classify_path, detect
from tests.factories import web_event


@pytest.mark.parametrize("path, kind", [
    ("/products?id=1%27%20OR%20%271%27%3D%271", "sqli"),
    ("/products?id=1 UNION SELECT username,password FROM users", "sqli"),
    ("/products?id=1+union+all+select+1,2", "sqli"),
    ("/x?id=1;DROP%20TABLE%20users", "sqli"),
    ("/x?q=information_schema.tables", "sqli"),
    ("/x?id=1%20AND%20sleep(5)", "sqli"),
    ("/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "xss"),
    ("/search?q=<img src=x onerror=alert(1)>", "xss"),
    ("/go?u=javascript:alert(1)", "xss"),
    ("/download?file=../../../../etc/passwd", "path_traversal"),
    ("/download?file=..%2f..%2fetc%2fshadow", "path_traversal"),
    ("/download?file=%252e%252e%252fsecret", "path_traversal"),  # mã hóa hai lần
    ("/static/..\\..\\win.ini", "path_traversal"),
    ("/read?f=C:/boot.ini", "path_traversal"),
])
def test_attack_paths_are_classified(path, kind):
    assert kind in classify_path(path)


@pytest.mark.parametrize("path", [
    "/", "/products?id=42", "/search?q=credit+union+selection", "/about/color-1=1",
    "/blog/how-to-sort-or-filter", "/static/app.js", "/api/items?page=2&sort=name",
    "/search?q=%E0%B8%AA%E0%B8%A7%E0%B8%B1%E0%B8%AA%E0%B8%94%E0%B8%B5",
])
def test_normal_paths_are_not_flagged(path):
    assert classify_path(path) == ()


def test_one_request_is_enough_and_alert_has_kinds():
    alerts = detect([web_event(0, path="/p?id=1 UNION SELECT 1", line=7)], [WebAttackRule()])
    assert len(alerts) == 1
    a = alerts[0]
    assert (a.rule, a.severity, a.count) == (AttackType.WEB_ATTACK, Severity.HIGH, 1)
    assert a.evidence_lines == (7,) and "sqli" in a.description


def test_requests_from_one_ip_merge_into_one_alert():
    events = [web_event(0, path="/p?id=1 UNION SELECT 1"),
              web_event(10, path="/s?q=<script>"),
              web_event(20, path="/d?f=../../etc/passwd")]
    alerts = detect(events, [WebAttackRule()])
    assert len(alerts) == 1 and alerts[0].count == 3
    for kind in ("sqli", "xss", "path_traversal"):
        assert kind in alerts[0].description


def test_gap_longer_than_window_splits_alerts():
    events = [web_event(0, path="/s?q=<script>"), web_event(200, path="/s?q=<script>")]
    assert len(detect(events, [WebAttackRule()])) == 2


def test_different_ips_give_different_alerts():
    events = [web_event(0, ip="203.0.113.1", path="/a?q=<script>"),
              web_event(1, ip="203.0.113.2", path="/a?q=<script>")]
    assert len(detect(events, [WebAttackRule()])) == 2


def test_decoding_terminates_and_is_fast_on_hostile_input():
    start = time.perf_counter()
    classify_path("%25" * 50000)
    classify_path("union" + " " * 100000)
    classify_path("<" + " " * 100000)
    classify_path("or" + " " * 100000)
    assert time.perf_counter() - start < 1.0


@pytest.mark.parametrize("path", [
    "/x?q=@@version",
    "/x?q=group_concat(user)",
    "/x?q=select%20version()",
    "/x?q=table_schema",
])
def test_extra_sqli_signatures(path):
    assert "sqli" in classify_path(path)


@pytest.mark.parametrize("path", [
    "/..%c0%af..%c0%afetc/passwd",     # UTF-8 mã hóa quá dài, giải mã thường không đọc được
    "/x?f=%c0%ae%c0%ae/secret",
    "/x?f=..%C1%9Csecret",
])
def test_overlong_utf8_traversal(path):
    assert "path_traversal" in classify_path(path)


def test_404_is_ignored_by_default_but_can_be_enabled():
    events = [web_event(0, status=404, path="/p?id=1 UNION SELECT 1")]
    assert detect(events, [WebAttackRule()]) == []
    assert len(detect(events, [WebAttackRule(ignore_404=False)])) == 1
