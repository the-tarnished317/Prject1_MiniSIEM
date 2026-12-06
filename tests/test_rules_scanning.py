from logy.models import AttackType, Severity
from logy.rules import ScanningRule, detect
from tests.factories import web_event, web_issue, ssh_event


def run(items, **kw):
    return detect(items, [ScanningRule(**kw)])


def errors(n, status=404, ip="203.0.113.9"):
    return [web_event(i, ip=ip, status=status) for i in range(n)]


def test_19_errors_no_alert_20_alert():
    assert run(errors(19)) == []
    alerts = run(errors(20))
    assert len(alerts) == 1
    assert (alerts[0].rule, alerts[0].severity) == (AttackType.SCANNING, Severity.MEDIUM)
    assert alerts[0].count == 20


def test_only_404_counts():
    assert run(errors(40, status=200)) == []
    assert run(errors(40, status=500)) == []


def test_parse_issues_count_by_default():
    items = errors(10) + [web_issue(10 + i) for i in range(10)]
    assert len(run(items)) == 1


def test_parse_issues_can_be_ignored():
    items = errors(10) + [web_issue(10 + i) for i in range(10)]
    assert run(items, count_parse_issues=False) == []


def test_errors_must_fit_in_window():
    items = [web_event(i * 4, status=404) for i in range(20)]  # 76 giây
    assert run(items) == []
    assert len(run(items, window_seconds=90)) == 1


def test_ips_separate_and_ssh_ignored():
    items = errors(10, ip="203.0.113.1") + errors(10, ip="203.0.113.2")
    items += [ssh_event(i) for i in range(30)]
    assert run(items) == []


def test_evidence_lines_from_events_and_issues():
    items = [web_event(i, status=404, line=i + 1) for i in range(10)]
    items += [web_issue(10 + i, line=11 + i) for i in range(10)]
    alert = run(items)[0]
    assert alert.evidence_lines == tuple(range(1, 21))
