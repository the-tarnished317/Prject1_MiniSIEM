from pathlib import Path

import pytest

from logy.parsers import parse_access_log
from logy.rules import (BruteForceRule, Engine, ScanningRule, SuccessAfterFailureRule,
                        WebAttackRule, build_rules, detect, load_rules)
from tests.factories import ssh_event, web_event


def names(rules):
    return [type(r).__name__ for r in rules]


def test_engine_sorts_alerts_by_start_time_across_rules():
    # Luật brute_force đứng trước trong danh sách nhưng Alert web xảy ra sớm hơn.
    events = [web_event(0, path="/a?q=<script>")] + [ssh_event(100 + i) for i in range(5)]
    alerts = detect(events, build_rules())
    assert [a.rule.value for a in alerts] == ["web_attack", "brute_force"]


def test_engine_rejects_unknown_items():
    with pytest.raises(TypeError):
        Engine([]).feed("không phải Event")


def test_engine_with_parser_callback_feeds_garbage_lines_in_order():
    lines = [
        f'203.0.113.9 - - [28/Nov/2026:10:00:{i:02d} +0700] "-" 400 0 "-" "-"\n' for i in range(25)
    ]
    engine = Engine([ScanningRule()])
    for event in parse_access_log(lines, on_issue=engine.feed):
        engine.feed(event)
    alerts = engine.finish()
    assert len(alerts) == 1 and alerts[0].count == 25


def test_build_rules_defaults_all_four():
    assert names(build_rules()) == ["BruteForceRule", "ScanningRule", "WebAttackRule",
                                    "SuccessAfterFailureRule"]
    assert names(build_rules({})) == names(build_rules(None))


def test_build_rules_overrides_and_disable():
    rules = build_rules({"brute_force": {"threshold": 3, "window_seconds": 30},
                         "scanning": {"enabled": False}})
    assert "ScanningRule" not in names(rules)
    brute = next(r for r in rules if isinstance(r, BruteForceRule))
    assert (brute.threshold, brute.window_seconds) == (3, 30)


@pytest.mark.parametrize("config", [
    {"bruteforce": {}},                          # sai tên luật
    {"brute_force": {"treshold": 3}},            # sai tên tham số
    {"brute_force": {"threshold": 0}},           # giá trị không hợp lệ
    {"brute_force": [1, 2]},                     # không phải bảng
    {"web_attack": {"threshold": 2}},            # tham số không thuộc luật này
])
def test_build_rules_rejects_bad_config(config):
    with pytest.raises(ValueError):
        build_rules(config)


def test_shipped_config_matches_code_defaults():
    path = Path(__file__).resolve().parent.parent / "config" / "rules.yaml"
    loaded = {type(r): vars(r) for r in load_rules(path)}
    default = {type(r): vars(r) for r in build_rules()}
    for cls in (BruteForceRule, ScanningRule, WebAttackRule, SuccessAfterFailureRule):
        for key in ("threshold", "window_seconds", "min_failures", "count_parse_issues", "ignore_404"):
            assert loaded[cls].get(key) == default[cls].get(key)


def test_load_rules_from_yaml_and_empty_file(tmp_path):
    f = tmp_path / "r.yaml"
    f.write_text("brute_force:\n  threshold: 9\n", encoding="utf-8")
    brute = next(r for r in load_rules(f) if isinstance(r, BruteForceRule))
    assert brute.threshold == 9
    f.write_text("", encoding="utf-8")
    assert len(load_rules(f)) == 4
    f.write_text("- a\n- b\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_rules(f)
