import pytest

from tools.detect import main, parse_tz


def test_parse_tz():
    assert parse_tz("+07:00").utcoffset(None).total_seconds() == 7 * 3600
    assert parse_tz("-0330").utcoffset(None).total_seconds() == -(3 * 3600 + 1800)
    with pytest.raises(Exception):
        parse_tz("abc")


def test_cli_end_to_end(tmp_path, capsys):
    ssh = tmp_path / "auth.log"
    ssh.write_text("".join(
        f"Nov 28 10:00:{i:02d} h sshd[1]: Failed password for root from 203.0.113.5 port 22 ssh2\n"
        for i in range(6)), encoding="utf-8")
    web = tmp_path / "access.log"
    web.write_text(
        '203.0.113.9 - - [28/Nov/2026:10:00:00 +0700] "GET /a?q=<script> HTTP/1.1" 200 5 "-" "ua"\n',
        encoding="utf-8")
    main(["--ssh", str(ssh), "--web", str(web), "--year", "2026", "--tz", "+07:00"])
    out = capsys.readouterr().out
    assert "2 cảnh báo" in out and "brute_force" in out and "web_attack" in out


def test_cli_requires_a_log(capsys):
    with pytest.raises(SystemExit):
        main([])
