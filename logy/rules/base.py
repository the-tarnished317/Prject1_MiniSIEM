"""Nền tảng chung cho các luật phát hiện.

Ý tưởng chính (đọc phần này là hiểu cả thư mục `rules/`):

* Mỗi luật là một object nhận lần lượt từng Event (và ParseIssue) theo thứ tự thời gian,
  rồi cuối cùng trả về danh sách Alert qua `finish()`.
* Luật "đếm trong cửa sổ thời gian" (brute force, quét, tấn công web) dùng chung lớp
  `WindowRule`: mỗi IP có một hàng đợi `deque` giữ các lần xuất hiện trong cửa sổ N giây.
  Khi tổng đạt ngưỡng thì mở một "đợt" (episode) và gom mọi lần xuất hiện tiếp theo vào
  cùng đợt đó, để một cuộc tấn công dài chỉ sinh MỘT Alert thay vì hàng trăm.
* Giả định: log đầu vào theo thứ tự gần như thời gian (giống các parser).
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from logy.models import Alert, AttackType, AuthMethod, Event, ParseIssue, Severity

# Hai phương thức mà kẻ tấn công có thể "đoán". Lần thử publickey sai là chuyện bình thường
# (client thử lần lượt nhiều khóa), nên không tính là dấu hiệu brute force.
GUESSABLE_METHODS = frozenset({AuthMethod.PASSWORD, AuthMethod.KEYBOARD_INTERACTIVE})

# Một Alert chỉ lưu tối đa ngần này số dòng làm bằng chứng (Alert.count vẫn là số thật).
MAX_EVIDENCE_LINES = 50


def require_positive_int(name: str, value: object) -> int:
    """Kiểm tra tham số cấu hình là số nguyên dương (bool không được tính là số)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} phải là số nguyên dương, nhận được {value!r}")
    return value


class Rule:
    """Giao diện chung của mọi luật."""

    attack_type: AttackType
    severity: Severity

    def on_event(self, event: Event) -> None:
        """Nhận một Event. Mặc định bỏ qua."""

    def on_issue(self, issue: ParseIssue) -> None:
        """Nhận một ParseIssue (dòng rác biết IP và giờ). Mặc định bỏ qua."""

    def finish(self) -> list[Alert]:
        """Kết thúc đầu vào, đóng các đợt còn mở và trả về toàn bộ Alert (theo thời gian)."""
        raise NotImplementedError


# --- Luật đếm trong cửa sổ thời gian ---------------------------------------------------
@dataclass(slots=True)
class Hit:
    """Một lần xuất hiện của hành vi đáng ngờ."""

    timestamp: datetime
    weight: int                   # thường là 1; riêng SSH bằng repeat_count
    line_no: int | None = None
    log_file: str | None = None
    tags: tuple[str, ...] = ()    # nhãn phụ, ví dụ "sqli"


@dataclass(slots=True)
class Episode:
    """Một đợt tấn công liên tục từ một IP: từ lúc đạt ngưỡng đến khi im lặng quá cửa sổ."""

    start: datetime
    end: datetime
    count: int
    log_file: str | None
    lines: list[int] = field(default_factory=list)
    tags: set[str] = field(default_factory=set)

    @property
    def duration_seconds(self) -> int:
        return int((self.end - self.start).total_seconds())

    def add(self, hit: Hit) -> None:
        self.end = max(self.end, hit.timestamp)
        self.count += hit.weight
        self.tags.update(hit.tags)
        if hit.line_no is not None and len(self.lines) < MAX_EVIDENCE_LINES:
            self.lines.append(hit.line_no)


@dataclass(slots=True)
class _IpState:
    """Trạng thái đếm của một IP."""

    hits: deque[Hit] = field(default_factory=deque)  # các lần xuất hiện trong cửa sổ
    total: int = 0                                   # tổng weight của `hits`
    episode: Episode | None = None


class WindowRule(Rule):
    """Luật: "ít nhất `threshold` lần trong `window_seconds` giây từ cùng một IP".

    Lớp con chỉ cần quyết định ba việc:
      * `hit_from_event` / `hit_from_issue`: dòng nào được tính là một lần xuất hiện;
      * `describe`: câu mô tả đặt vào Alert.

    Cửa sổ tính cả mốc cuối: các lần cách nhau đúng `window_seconds` vẫn nằm chung cửa sổ.
    """

    prune_every = 1000  # cứ sau ngần này lần ghi nhận thì dọn các IP đã im lặng

    def __init__(self, threshold: int, window_seconds: int) -> None:
        self._records = 0
        self.threshold = require_positive_int("threshold", threshold)
        self.window_seconds = require_positive_int("window_seconds", window_seconds)
        self._window = timedelta(seconds=self.window_seconds)
        self._states: dict[str, _IpState] = {}
        self._alerts: list[Alert] = []

    # --- phần lớp con quyết định ---
    def hit_from_event(self, event: Event) -> tuple[int, tuple[str, ...]] | None:
        """Trả về (weight, tags) nếu Event là một lần xuất hiện, ngược lại None."""
        return None

    def hit_from_issue(self, issue: ParseIssue) -> tuple[int, tuple[str, ...]] | None:
        return None

    def describe(self, episode: Episode) -> str:
        raise NotImplementedError

    # --- phần chung ---
    def on_event(self, event: Event) -> None:
        found = self.hit_from_event(event)
        if found:
            weight, tags = found
            self._record(event.src_ip, Hit(event.timestamp, weight, event.line_no,
                                           event.log_file, tags))

    def on_issue(self, issue: ParseIssue) -> None:
        found = self.hit_from_issue(issue)
        if found:
            weight, tags = found
            self._record(issue.src_ip, Hit(issue.timestamp, weight, issue.line_no,
                                           issue.log_file, tags))

    def _prune(self, now: datetime) -> None:
        """Xóa trạng thái của IP không còn lần xuất hiện nào trong cửa sổ (tiết kiệm bộ nhớ)."""
        idle = [ip for ip, st in self._states.items()
                if st.episode is None and (not st.hits or now - st.hits[-1].timestamp > self._window)]
        for ip in idle:
            del self._states[ip]

    def _record(self, ip: str, hit: Hit) -> None:
        self._records += 1
        if self._records % self.prune_every == 0:
            self._prune(hit.timestamp)
        state = self._states.setdefault(ip, _IpState())

        # 1. Đợt cũ đã im lặng quá cửa sổ thì đóng lại, hit này sẽ bắt đầu đếm mới.
        if state.episode and hit.timestamp - state.episode.end > self._window:
            self._close(ip, state)

        # 2. Bỏ các lần xuất hiện đã rơi ra ngoài cửa sổ.
        while state.hits and hit.timestamp - state.hits[0].timestamp > self._window:
            state.total -= state.hits.popleft().weight

        # 3. Thêm lần xuất hiện mới.
        state.hits.append(hit)
        state.total += hit.weight

        # 4. Đang trong đợt thì gom vào; chưa có đợt mà đạt ngưỡng thì mở đợt mới.
        if state.episode:
            state.episode.add(hit)
        elif state.total >= self.threshold:
            episode = Episode(state.hits[0].timestamp, hit.timestamp, 0, state.hits[0].log_file)
            for earlier in state.hits:
                episode.add(earlier)
            state.episode = episode

    def _close(self, ip: str, state: _IpState) -> None:
        episode = state.episode
        if episode is None:
            return
        self._alerts.append(Alert(
            rule=self.attack_type,
            severity=self.severity,
            src_ip=ip,
            start=episode.start,
            end=episode.end,
            count=episode.count,
            evidence_lines=tuple(episode.lines),
            log_file=episode.log_file,
            description=self.describe(episode),
        ))
        state.episode = None

    def finish(self) -> list[Alert]:
        for ip, state in self._states.items():
            self._close(ip, state)
        alerts = sorted(self._alerts, key=lambda a: (a.start, a.src_ip))
        self._states.clear()
        self._alerts.clear()
        return alerts
