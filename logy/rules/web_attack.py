"""Luật tấn công web: tìm mẫu SQLi, XSS, path traversal trong đường dẫn yêu cầu.

Cách làm: giải mã URL (tối đa vài vòng, để bắt cả dạng mã hóa hai lần như `%252e%252e%252f`),
rồi so khớp với các mẫu regex. Mẫu viết đơn giản, không lồng lặp, để không bị ReDoS.
Chỉ xét `path` (kèm query string); chưa xét User-Agent hay nội dung POST (log không có).
Đây là phát hiện theo chữ ký nên sẽ bỏ sót payload lạ và có thể báo nhầm.
"""

from __future__ import annotations

import re
from urllib.parse import unquote_plus

from logy.models import AttackType, Event, Severity, Source

from .base import Episode, WindowRule

_FLAGS = re.IGNORECASE
SIGNATURES: dict[str, tuple[re.Pattern[str], ...]] = {
    "sqli": tuple(re.compile(p, _FLAGS) for p in (
        r"\bunion\s+(?:all\s+)?select\b",             # ... UNION SELECT ...
        r"\bor\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+",    # ... OR 1=1, OR '1'='1
        r"['\"]\s*or\s*['\"]",                        # ' or '
        r";\s*drop\s+table\b",                        # ; DROP TABLE
        r"\binformation_schema\b",
        r"\b(?:sleep|benchmark)\s*\(\s*\d",           # sleep(5), benchmark(...)
        r"@@version\b",
        r"\b(?:group_concat|concat_ws)\s*\(",
        r"\btable_schema\b",
        r"\bselect\s+(?:version|database)\s*\(\s*\)",
    )),
    "xss": tuple(re.compile(p, _FLAGS) for p in (
        r"<\s*script\b",                              # <script
        r"\bjavascript\s*:",                          # javascript:
        r"\bon(?:error|load|click|mouseover|focus)\s*=",  # onerror=...
    )),
    "path_traversal": tuple(re.compile(p, _FLAGS) for p in (
        r"\.\.[/\\]",                                 # ../ hoặc ..\
        r"/etc/(?:passwd|shadow)\b",
        r"\b(?:boot|win)\.ini\b",
    )),
}
# UTF-8 mã hóa quá dài của "/" và ".": thủ thuật né bộ lọc, giải mã URL thông thường không đọc được
# nên so khớp trực tiếp trên chuỗi gốc.
_OVERLONG_UTF8 = re.compile(r"%c0%a[fe]|%c1%9c|%e0%80%af", _FLAGS)
_DECODE_ROUNDS = 3


def decode_url(text: str) -> str:
    """Giải mã URL lặp lại (tối đa 3 vòng) cho đến khi không đổi nữa."""
    for _ in range(_DECODE_ROUNDS):
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text = decoded
    return text


def classify_path(path: str) -> tuple[str, ...]:
    """Trả về các loại tấn công khớp với đường dẫn (rỗng nếu bình thường)."""
    decoded = decode_url(path)
    found = {name for name, patterns in SIGNATURES.items()
             if any(p.search(decoded) for p in patterns)}
    if _OVERLONG_UTF8.search(path):
        found.add("path_traversal")
    return tuple(name for name in SIGNATURES if name in found)


class WebAttackRule(WindowRule):
    """Một yêu cầu khớp mẫu là đủ để báo; các yêu cầu cùng IP cách nhau không quá
    `window_seconds` được gộp thành một Alert."""

    attack_type = AttackType.WEB_ATTACK
    severity = Severity.HIGH

    def __init__(self, window_seconds: int = 60, ignore_404: bool = True) -> None:
        super().__init__(threshold=1, window_seconds=window_seconds)
        # Yêu cầu trả 404 không chạm tới nội dung thật; luật scanning đã lo các yêu cầu dò quét.
        self.ignore_404 = ignore_404

    def hit_from_event(self, event: Event):
        if self.ignore_404 and event.status_code == 404:
            return None
        if event.source is Source.WEB and event.path:
            kinds = classify_path(event.path)
            if kinds:
                return 1, kinds
        return None

    def describe(self, episode: Episode) -> str:
        kinds = ", ".join(sorted(episode.tags))
        return f"{episode.count} yêu cầu chứa mẫu tấn công ({kinds})"
