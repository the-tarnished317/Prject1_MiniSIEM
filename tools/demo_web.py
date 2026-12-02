"""Run the web parser against data/real/Weblog.log and print a short summary."""

from pathlib import Path

from logy.parsers import ParseStats, parse_access_log

LOG_PATH = Path("data/real/Weblog.log")
stats = ParseStats()
events_seen = 0
samples = []

with LOG_PATH.open(encoding="utf-8", errors="replace") as f:
    for event in parse_access_log(
        f, log_file=LOG_PATH.name, stats=stats
    ):
        events_seen += 1
        if len(samples) < 3:
            samples.append(event)

print(
    stats.lines_read,
    stats.events_created,
    stats.lines_skipped,
    stats.skipped_reasons,
)
print(f"Events processed: {events_seen}")
for event in samples:
    print(
        event.timestamp,
        event.src_ip,
        event.method,
        event.path,
        event.status_code,
    )
