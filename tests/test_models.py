from datetime import datetime, timedelta, timezone

import pytest

from logy.models import (
    Action,
    Alert,
    AttackType,
    AuthMethod,
    Campaign,
    Event,
    LineLabel,
    Outcome,
    ParseIssue,
    Severity,
    Source,
)

TZ = timezone(timedelta(hours=7))
TS = datetime(2026, 11, 28, 10, 2, 11, tzinfo=TZ)


def ssh_event(**kw):
    base = dict(
        timestamp=TS, src_ip="203.0.113.7", source=Source.SSH,
        action=Action.SSH_LOGIN, outcome=Outcome.FAILED,
        auth_method=AuthMethod.PASSWORD,
    )
    base.update(kw)
    return Event(**base)


def web_event(**kw):
    base = dict(
        timestamp=TS, src_ip="198.51.100.5", source=Source.WEB,
        action=Action.HTTP_REQUEST, method="GET", path="/", status_code=200,
    )
    base.update(kw)
    return Event(**base)


def test_valid_events():
    assert ssh_event().outcome is Outcome.FAILED
    assert web_event().status_code == 200


def test_event_is_immutable():
    with pytest.raises(AttributeError):
        ssh_event().user = "x"


def test_naive_timestamp_rejected():
    with pytest.raises(ValueError):
        ssh_event(timestamp=datetime(2026, 1, 1))


@pytest.mark.parametrize(
    "kwargs",
    [
        dict(outcome=Outcome.UNKNOWN),   # ssh phải failed/success
        dict(status_code=404),           # ssh không có status_code
        dict(action=Action.HTTP_REQUEST),  # sai action
        dict(src_ip=""),
        dict(line_no=0),
        dict(auth_method=None),   # ssh bắt buộc có auth_method
        dict(repeat_count=0),
    ],
)
def test_invalid_ssh_events(kwargs):
    with pytest.raises(ValueError):
        ssh_event(**kwargs)


@pytest.mark.parametrize(
    "kwargs",
    [
        dict(status_code=None),
        dict(status_code=99),
        dict(status_code=600),
        dict(outcome=Outcome.FAILED),
        dict(action=Action.SSH_LOGIN),
        dict(method=None),
        dict(path=None),
        dict(auth_method=AuthMethod.PASSWORD),  # web không có auth_method
        dict(repeat_count=2),                   # web không có repeat_count
    ],
)
def test_invalid_web_events(kwargs):
    with pytest.raises(ValueError):
        web_event(**kwargs)


def test_ssh_repeat_count_and_method():
    ev = ssh_event(auth_method=AuthMethod.PUBLICKEY, repeat_count=3)
    assert ev.repeat_count == 3 and ev.auth_method is AuthMethod.PUBLICKEY


def test_parse_issue_validation():
    ok = ParseIssue(TS, "203.0.113.7", Source.WEB, "bad_request", raw="x", line_no=4)
    assert ok.reason == "bad_request"
    with pytest.raises(ValueError):
        ParseIssue(datetime(2026, 1, 1), "1.2.3.4", Source.WEB, "bad_request")
    with pytest.raises(ValueError):
        ParseIssue(TS, "", Source.WEB, "bad_request")
    with pytest.raises(ValueError):
        ParseIssue(TS, "1.2.3.4", Source.WEB, "")
    with pytest.raises(ValueError):
        ParseIssue(TS, "1.2.3.4", Source.WEB, "bad_request", line_no=0)


def test_alert_validation():
    ok = Alert(AttackType.BRUTE_FORCE, Severity.HIGH, "1.2.3.4", TS, TS, 5, (1, 2))
    assert ok.count == 5
    with pytest.raises(ValueError):
        Alert(AttackType.BRUTE_FORCE, Severity.HIGH, "1.2.3.4", TS, TS - timedelta(seconds=1))
    with pytest.raises(ValueError):
        Alert(AttackType.BRUTE_FORCE, Severity.HIGH, "1.2.3.4", TS, TS, count=0)
    with pytest.raises(ValueError):
        Alert(AttackType.BRUTE_FORCE, Severity.HIGH, "1.2.3.4", TS, TS, evidence_lines=(0,))
    with pytest.raises(ValueError):
        Alert(AttackType.BRUTE_FORCE, Severity.HIGH, "1.2.3.4", datetime(2026, 1, 1), TS)


def test_campaign_validation():
    Campaign("c1", AttackType.SCANNING, "1.2.3.4", TS, TS, "a.log", 1, 5)
    with pytest.raises(ValueError):
        Campaign("c1", AttackType.SCANNING, "1.2.3.4", TS, TS, "a.log", 5, 1)
    with pytest.raises(ValueError):
        Campaign("c1", AttackType.SCANNING, "1.2.3.4", TS, TS, "a.log", 0, 1)


def test_line_label_validation():
    LineLabel("a.log", 1, False)
    LineLabel("a.log", 2, True, "c1")
    with pytest.raises(ValueError):
        LineLabel("a.log", 3, True)
    with pytest.raises(ValueError):
        LineLabel("a.log", 4, False, "c1")
    with pytest.raises(ValueError):
        LineLabel("a.log", 0, False)
