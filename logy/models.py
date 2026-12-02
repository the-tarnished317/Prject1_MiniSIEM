"""Shared normalized data models for the Logy mini-SIEM."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum


class Source(str, Enum):
    SSH = "ssh"
    WEB = "web"


class Action(str, Enum):
    SSH_LOGIN = "ssh_login"
    HTTP_REQUEST = "http_request"


class Outcome(str, Enum):
    FAILED = "failed"
    SUCCESS = "success"
    UNKNOWN = "unknown"


class AuthMethod(str, Enum):
    """SSH authentication method, so rules never need to re-parse `raw`."""

    PASSWORD = "password"
    PUBLICKEY = "publickey"
    KEYBOARD_INTERACTIVE = "keyboard_interactive"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AttackType(str, Enum):
    BRUTE_FORCE = "brute_force"
    SCANNING = "scanning"
    WEB_ATTACK = "web_attack"
    SUCCESS_AFTER_FAILURE = "success_after_failure"


def _require_aware(value: datetime, field_name: str) -> None:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must be timezone-aware")


@dataclass(frozen=True, slots=True)
class Event:
    """One normalized source-log event.

    SSH events use `outcome` and `auth_method` and have no HTTP status code. Web
    events use `status_code` and set `outcome=UNKNOWN`. `path` retains the query
    string. `line_no` is one-based when the parser is given a file stream.

    `repeat_count` is how many occurrences this event stands for. It is 1 for a
    normal line. For a syslog `message repeated N times: [ ... ]` summary line it
    is N (the extra occurrences rsyslog suppressed; the first occurrence has its
    own line), and `timestamp` is the time of the summary line, not of each
    occurrence. Rules that count failures should add `repeat_count`, not 1.
    """

    timestamp: datetime
    src_ip: str
    source: Source
    action: Action
    outcome: Outcome = Outcome.UNKNOWN
    user: str | None = None
    invalid_user: bool = False
    method: str | None = None
    path: str | None = None
    status_code: int | None = None
    user_agent: str | None = None
    raw: str = ""
    log_file: str | None = None
    line_no: int | None = None
    auth_method: AuthMethod | None = None
    repeat_count: int = 1

    def __post_init__(self) -> None:
        _require_aware(self.timestamp, "timestamp")
        if not self.src_ip:
            raise ValueError("src_ip must not be empty")
        if self.repeat_count < 1:
            raise ValueError("repeat_count must be at least 1")
        if self.source is Source.SSH:
            if self.action is not Action.SSH_LOGIN:
                raise ValueError("SSH events must use action=ssh_login")
            if self.outcome is Outcome.UNKNOWN:
                raise ValueError("SSH events require outcome=failed or success")
            if self.auth_method is None:
                raise ValueError("SSH events require auth_method")
            if self.status_code is not None:
                raise ValueError("SSH events cannot have status_code")
        elif self.source is Source.WEB:
            if self.auth_method is not None:
                raise ValueError("Web events cannot have auth_method")
            if self.repeat_count != 1:
                raise ValueError("Web events cannot have repeat_count other than 1")
            if self.action is not Action.HTTP_REQUEST:
                raise ValueError("Web events must use action=http_request")
            if self.outcome is not Outcome.UNKNOWN:
                raise ValueError("Web events must use outcome=unknown")
            if self.status_code is None or not 100 <= self.status_code <= 599:
                raise ValueError("Web events require an HTTP status code from 100 to 599")
            if not self.method or self.path is None:
                raise ValueError("Web events require method and path")
        else:
            raise ValueError(f"Unsupported source: {self.source!r}")
        if self.line_no is not None and self.line_no < 1:
            raise ValueError("line_no must be one-based")


@dataclass(frozen=True, slots=True)
class ParseIssue:
    """A line whose IP and time are known but which could not become an Event.

    Example: a web request line that is TLS handshake bytes or "-", or has an HTTP
    status outside 100-599. Such lines are often scanners, so rules may use them
    (per IP, per time window) even though they carry no method or path.
    """

    timestamp: datetime
    src_ip: str
    source: Source
    reason: str
    raw: str = ""
    log_file: str | None = None
    line_no: int | None = None

    def __post_init__(self) -> None:
        _require_aware(self.timestamp, "timestamp")
        if not self.src_ip:
            raise ValueError("src_ip must not be empty")
        if not self.reason:
            raise ValueError("reason must not be empty")
        if self.line_no is not None and self.line_no < 1:
            raise ValueError("line_no must be one-based")


@dataclass(frozen=True, slots=True)
class Alert:
    """A rule result covering one event or a correlated event window."""

    rule: AttackType
    severity: Severity
    src_ip: str
    start: datetime
    end: datetime
    count: int = 1
    evidence_lines: tuple[int, ...] = ()
    log_file: str | None = None
    description: str = ""

    def __post_init__(self) -> None:
        _require_aware(self.start, "start")
        _require_aware(self.end, "end")
        if self.end < self.start:
            raise ValueError("end must not be earlier than start")
        if self.count < 1:
            raise ValueError("count must be at least 1")
        if any(line < 1 for line in self.evidence_lines):
            raise ValueError("evidence line numbers must be one-based")


@dataclass(frozen=True, slots=True)
class Campaign:
    """Ground-truth attack campaign in generated data."""

    campaign_id: str
    attack_type: AttackType
    src_ip: str
    start: datetime
    end: datetime
    log_file: str
    first_line: int
    last_line: int

    def __post_init__(self) -> None:
        _require_aware(self.start, "start")
        _require_aware(self.end, "end")
        if self.end < self.start:
            raise ValueError("end must not be earlier than start")
        if self.first_line < 1 or self.last_line < self.first_line:
            raise ValueError("campaign line range must be positive and ordered")


@dataclass(frozen=True, slots=True)
class LineLabel:
    """Ground-truth label for one line in generated data."""

    log_file: str
    line_no: int
    is_attack: bool
    campaign_id: str | None = None

    def __post_init__(self) -> None:
        if self.line_no < 1:
            raise ValueError("line_no must be one-based")
        if self.is_attack and not self.campaign_id:
            raise ValueError("attack lines require a campaign_id")
        if not self.is_attack and self.campaign_id:
            raise ValueError("normal lines cannot have a campaign_id")
