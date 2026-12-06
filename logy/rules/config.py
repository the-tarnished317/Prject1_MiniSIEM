"""Dựng luật từ cấu hình (dict hoặc tệp YAML), kiểm tra chặt tên và giá trị."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .base import Rule
from .brute_force import BruteForceRule
from .scanning import ScanningRule
from .success_after_failure import SuccessAfterFailureRule
from .web_attack import WebAttackRule

# Tên luật trong cấu hình -> (lớp, các tham số cho phép).
RULE_CLASSES: dict[str, tuple[type[Rule], frozenset[str]]] = {
    "brute_force": (BruteForceRule, frozenset({"threshold", "window_seconds"})),
    "scanning": (ScanningRule, frozenset({"threshold", "window_seconds", "count_parse_issues"})),
    "web_attack": (WebAttackRule, frozenset({"window_seconds", "ignore_404"})),
    "success_after_failure": (SuccessAfterFailureRule, frozenset({"min_failures", "window_seconds"})),
}


def build_rules(config: dict[str, Any] | None = None) -> list[Rule]:
    """Tạo danh sách luật từ cấu hình.

    * Luật không được nhắc đến vẫn bật với giá trị mặc định.
    * Đặt `enabled: false` trong mục của luật để tắt nó.
    * Tên luật hoặc tham số lạ báo lỗi ngay (tránh gõ sai `treshold` mà không biết).
    """
    config = config or {}
    unknown = set(config) - set(RULE_CLASSES)
    if unknown:
        raise ValueError(f"Luật không tồn tại: {sorted(unknown)}; hợp lệ: {sorted(RULE_CLASSES)}")

    rules: list[Rule] = []
    for name, (cls, allowed) in RULE_CLASSES.items():
        section = config.get(name) or {}
        if not isinstance(section, dict):
            raise ValueError(f"Mục '{name}' phải là một bảng tham số")
        section = dict(section)
        if not section.pop("enabled", True):
            continue
        bad = set(section) - allowed
        if bad:
            raise ValueError(f"Tham số lạ trong '{name}': {sorted(bad)}; hợp lệ: {sorted(allowed)}")
        rules.append(cls(**section))
    return rules


def load_rules(path: str | Path) -> list[Rule]:
    """Đọc tệp YAML (ví dụ config/rules.yaml) rồi dựng luật."""
    import yaml  # nạp muộn để dùng luật bằng code không cần PyYAML

    with Path(path).open(encoding="utf-8") as stream:
        data = yaml.safe_load(stream)
    if data is not None and not isinstance(data, dict):
        raise ValueError("Tệp cấu hình luật phải là một bảng (mapping) ở cấp ngoài cùng")
    return build_rules(data)
