"""Chạy các luật trên file log và in Alert.

Ví dụ:
    python -m tools.detect --ssh data/real/OpenSSH_2k.log --year 2015
    python -m tools.detect --web access.log --ssh auth.log --year 2026 --tz +07:00
    python -m tools.detect --ssh auth.log --config config/rules.yaml
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path

from logy.parsers import ParseStats, parse_access_log, parse_auth_log
from logy.rules import Engine, build_rules, load_rules


def parse_tz(text: str) -> timezone:
    """`+07:00`, `-0330` hoặc `Z` -> múi giờ."""
    if text.upper() == "Z":
        return timezone.utc
    sign = -1 if text.startswith("-") else 1
    digits = text.lstrip("+-").replace(":", "")
    if len(digits) != 4 or not digits.isdigit():
        raise argparse.ArgumentTypeError(f"múi giờ không hợp lệ: {text!r} (ví dụ +07:00)")
    return timezone(sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:])))


def run(ssh: Path | None, web: Path | None, year: int | None, tz: timezone,
        config: Path | None) -> tuple[list, dict[str, ParseStats]]:
    """Đọc log, chạy luật, trả về (danh sách Alert, thống kê parse theo file)."""
    engine = Engine(load_rules(config) if config else build_rules())
    stats: dict[str, ParseStats] = {}
    if ssh:
        stats[ssh.name] = ParseStats()
        with ssh.open(encoding="utf-8", errors="replace") as stream:
            for event in parse_auth_log(stream, default_year=year, assumed_timezone=tz,
                                        log_file=ssh.name, stats=stats[ssh.name]):
                engine.feed(event)
    if web:
        stats[web.name] = ParseStats()
        with web.open(encoding="utf-8", errors="replace") as stream:
            for event in parse_access_log(stream, log_file=web.name, stats=stats[web.name],
                                          on_issue=engine.feed):
                engine.feed(event)
    return engine.finish(), stats


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Chạy luật phát hiện trên file log.")
    ap.add_argument("--ssh", type=Path, help="file auth.log")
    ap.add_argument("--web", type=Path, help="file access log Nginx/Apache")
    ap.add_argument("--year", type=int, help="năm của dòng đầu tiên (log syslog)")
    ap.add_argument("--tz", type=parse_tz, default=timezone.utc,
                    help="múi giờ máy chủ cho log syslog, ví dụ +07:00 (mặc định UTC)")
    ap.add_argument("--config", type=Path, help="tệp YAML ngưỡng, mặc định dùng giá trị sẵn có")
    args = ap.parse_args(argv)
    if not (args.ssh or args.web):
        ap.error("cần ít nhất một trong --ssh, --web")

    alerts, stats = run(args.ssh, args.web, args.year, args.tz, args.config)
    for name, st in stats.items():
        print(f"{name}: {st.lines_read} dòng, {st.events_created} Event, "
              f"{st.lines_skipped} dòng bỏ qua {dict(st.skipped_reasons)}")
    print(f"\n{len(alerts)} cảnh báo:")
    for a in alerts:
        print(f"[{a.severity.value.upper():8}] {a.rule.value:22} {a.src_ip:16} "
              f"{a.start:%Y-%m-%d %H:%M:%S} -> {a.end:%H:%M:%S}  {a.description}")


if __name__ == "__main__":
    main()
