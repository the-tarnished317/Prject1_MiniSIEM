import pytest

from logy.models import AttackType, AuthMethod, Outcome, Severity
from logy.rules import BruteForceRule, detect
from tests.factories import T0, ssh_event, web_event


def run(events, **kw):
    return detect(events, [BruteForceRule(**kw)])


def fails(times, **kw):
    return [ssh_event(t, **kw) for t in times]


def test_below_threshold_no_alert():
    assert run(fails([0, 10, 20, 30])) == []


def test_threshold_reached_raises_one_alert():
    alerts = run(fails([0, 10, 20, 30, 40], ip="203.0.113.5"))
    assert len(alerts) == 1
    a = alerts[0]
    assert (a.rule, a.severity, a.src_ip) == (AttackType.BRUTE_FORCE, Severity.HIGH, "203.0.113.5")
    assert (a.start, a.end, a.count) == (T0, T0.replace(second=40), 5)


def test_window_boundary_is_inclusive():
    assert len(run(fails([0, 15, 30, 45, 60]))) == 1  # đúng 60 giây vẫn tính
    assert run(fails([0, 15, 30, 45, 61])) == []      # 61 giây thì hit đầu đã rơi ra


def test_repeat_count_is_summed():
    assert len(run([ssh_event(0, repeat=5)])) == 1
    assert run([ssh_event(0, repeat=2), ssh_event(5, repeat=2)]) == []


def test_ips_are_counted_independently():
    events = fails([0, 1, 2], ip="203.0.113.1") + fails([3, 4, 5], ip="203.0.113.2")
    assert run(events) == []


def test_long_attack_is_one_alert_with_total_count():
    alerts = run(fails(range(0, 90, 3)))  # 30 lần thất bại trong 87 giây
    assert len(alerts) == 1 and alerts[0].count == 30
    assert alerts[0].end == T0.replace(minute=1, second=27)


def test_two_attacks_separated_by_quiet_gap_are_two_alerts():
    alerts = run(fails([0, 1, 2, 3, 4]) + fails([200, 201, 202, 203, 204]))
    assert [a.count for a in alerts] == [5, 5]


def test_successes_and_web_events_are_ignored():
    events = [ssh_event(t, outcome=Outcome.SUCCESS) for t in range(10)]
    events += [web_event(t, status=404) for t in range(10)]
    assert run(events) == []


def test_evidence_lines_and_log_file():
    alerts = run([ssh_event(t, line=10 + t) for t in range(5)])
    assert alerts[0].evidence_lines == (10, 11, 12, 13, 14)
    assert alerts[0].log_file == "auth.log"


def test_evidence_is_capped_but_count_is_exact():
    alerts = run([ssh_event(0, line=n) for n in range(1, 121)])  # 120 lần cùng giây
    assert alerts[0].count == 120
    assert alerts[0].evidence_lines == tuple(range(1, 51))  # chỉ giữ 50 dòng đầu


def test_custom_threshold_and_window():
    assert len(run(fails([0, 50, 100]), threshold=3, window_seconds=120)) == 1
    assert run(fails([0, 50, 100]), threshold=3, window_seconds=60) == []


@pytest.mark.parametrize("kw", [{"threshold": 0}, {"window_seconds": -1}, {"threshold": True},
                                {"threshold": 2.5}])
def test_invalid_parameters_rejected(kw):
    with pytest.raises(ValueError):
        BruteForceRule(**kw)


def test_rule_is_reusable_after_finish():
    rule = BruteForceRule()
    assert len(detect(fails(range(5)), [rule])) == 1
    assert detect(fails(range(4)), [rule]) == []  # trạng thái cũ đã được xóa


def test_failed_publickey_is_not_counted():
    events = [ssh_event(t, method=AuthMethod.PUBLICKEY) for t in range(20)]
    assert run(events) == []


def test_keyboard_interactive_failures_are_counted():
    events = [ssh_event(t, method=AuthMethod.KEYBOARD_INTERACTIVE) for t in range(5)]
    assert len(run(events)) == 1


def test_idle_ips_are_pruned_but_active_ones_kept():
    rule = BruteForceRule()
    rule.prune_every = 10
    items = [ssh_event(0, ip=f"203.0.113.{i}") for i in range(1, 30)]       # 29 IP, mỗi IP 1 lần
    items += [ssh_event(1000 + i, ip="198.51.100.1") for i in range(12)]    # sau đó chỉ một IP hoạt động
    for item in items:
        rule.on_event(item)
    assert len(rule._states) <= 3          # các IP cũ đã bị dọn
    assert "198.51.100.1" in rule._states  # IP đang hoạt động vẫn còn


def test_prune_keeps_ip_with_open_episode():
    rule = BruteForceRule()
    rule.prune_every = 5
    for t in range(5):
        rule.on_event(ssh_event(t, ip="203.0.113.1"))                       # mở đợt
    for i in range(10):
        rule.on_event(ssh_event(5000 + i, ip=f"198.51.100.{i + 1}"))        # kích hoạt dọn dẹp
    alerts = rule.finish()
    assert any(a.src_ip == "203.0.113.1" and a.count == 5 for a in alerts)
