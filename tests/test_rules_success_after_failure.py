import pytest

from logy.models import AttackType, AuthMethod, Outcome, Severity
from logy.rules import SuccessAfterFailureRule, detect
from tests.factories import ssh_event


def run(events, **kw):
    return detect(events, [SuccessAfterFailureRule(**kw)])


def ok(sec, **kw):
    return ssh_event(sec, outcome=Outcome.SUCCESS, **kw)


def test_success_after_enough_failures_is_critical():
    alerts = run([ssh_event(0, line=1), ssh_event(5, line=2), ssh_event(10, line=3), ok(20, line=4)])
    assert len(alerts) == 1
    a = alerts[0]
    assert (a.rule, a.severity) == (AttackType.SUCCESS_AFTER_FAILURE, Severity.CRITICAL)
    assert a.count == 4 and a.evidence_lines == (1, 2, 3, 4)
    assert a.start < a.end


def test_too_few_failures_no_alert():
    assert run([ssh_event(0), ssh_event(5), ok(10)]) == []


def test_failures_outside_window_are_forgotten():
    events = [ssh_event(0), ssh_event(1), ssh_event(2), ok(400)]
    assert run(events) == []
    assert len(run(events, window_seconds=500)) == 1


def test_publickey_success_does_not_match_password_failures():
    events = [ssh_event(i) for i in range(5)] + [ok(10, method=AuthMethod.PUBLICKEY)]
    assert run(events) == []


def test_same_method_pairs_for_keyboard_interactive():
    kb = AuthMethod.KEYBOARD_INTERACTIVE
    events = [ssh_event(i, method=kb) for i in range(3)] + [ok(10, method=kb)]
    assert len(run(events)) == 1
    mixed = [ssh_event(i, method=kb) for i in range(3)] + [ok(10)]  # thành công bằng password
    assert run(mixed) == []


def test_other_ips_failures_do_not_count():
    events = [ssh_event(i, ip="203.0.113.1") for i in range(5)] + [ok(10, ip="203.0.113.2")]
    assert run(events) == []


def test_repeat_count_counts_toward_failures():
    assert len(run([ssh_event(0, repeat=3), ok(5)])) == 1


def test_failures_are_used_for_only_one_alert():
    events = [ssh_event(i) for i in range(3)] + [ok(10), ok(20)]
    assert len(run(events)) == 1


def test_success_resets_chain():
    events = [ssh_event(0), ssh_event(1), ok(2), ssh_event(3), ok(4)]
    assert run(events) == []  # 2 rồi 1 lần thất bại, không chuỗi nào đủ 3


@pytest.mark.parametrize("kw", [{"min_failures": 0}, {"window_seconds": 0}])
def test_invalid_parameters_rejected(kw):
    with pytest.raises(ValueError):
        SuccessAfterFailureRule(**kw)
