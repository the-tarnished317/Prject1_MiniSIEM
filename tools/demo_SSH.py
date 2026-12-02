from logy.parsers import ParseStats, parse_auth_log
stats = ParseStats()
with open("data/real/OpenSSH_2k.log", encoding="utf-8", errors="replace") as f:
    events = list(parse_auth_log(f, default_year=2026, log_file="OpenSSH_2k.log", stats=stats))
print(stats.lines_read, stats.events_created, stats.lines_skipped, stats.skipped_reasons)