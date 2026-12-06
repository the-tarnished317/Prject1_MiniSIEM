# Logy — mini SIEM

## Trạng thái hiện tại

- Đã xong: mô hình dữ liệu, parser SSH, parser Nginx/Apache, bốn luật phát hiện, lệnh chạy `tools/detect.py`, bộ test.
- Chưa làm: lưu Alert vào SQLite, giao diện web, công cụ sinh log có nhãn và đo precision/recall.

## Cài đặt và chạy test

Cần Python 3.10 trở lên.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
pytest
```

## Dùng thử parser

Mỗi parser đọc từng dòng và trả về Event, không nạp cả file vào bộ nhớ.

```python
from logy.parsers import ParseStats, parse_auth_log, parse_access_log

stats = ParseStats()
with open("data/real/auth.log", encoding="utf-8", errors="replace") as f:
    for event in parse_auth_log(f, default_year=2026, stats=stats):
        print(event.timestamp, event.src_ip, event.outcome.value)

print(stats.lines_read, stats.events_created, stats.lines_skipped)
print(stats.skipped_reasons)   # vì sao các dòng bị bỏ qua
```

Log web làm tương tự với `parse_access_log(f, stats=stats)`.

## Event là gì

Event là một dòng log đã được làm sạch, gồm: thời điểm (`timestamp`, luôn có múi giờ), IP nguồn (`src_ip`), loại (`source`: `ssh` hoặc `web`), và các trường riêng của từng loại.

| | SSH | Web |
| --- | --- | --- |
| Kết quả | `outcome` = `failed` hoặc `success` | `outcome` = `unknown` |
| Đặc trưng | `auth_method` (`password`, `publickey`, `keyboard_interactive`), `user` | `method`, `path` (kèm query), `status_code` (100–599), `user_agent` |
| Số lần | `repeat_count`: một dòng có thể đại diện nhiều lần | luôn bằng 1 |

Mọi Event giữ thêm `raw` (dòng gốc), `log_file` và `line_no` (số dòng, đếm từ 1) để truy ngược bằng chứng. Event tự kiểm tra tính hợp lệ khi tạo, nên dữ liệu sai (thiếu múi giờ, status ngoài 100–599, SSH không có `auth_method`...) bị chặn ngay.

Các kiểu khác trong `logy/models.py`: `Alert` (kết quả của luật), `ParseIssue` (dòng biết IP và giờ nhưng không thành Event), `Campaign` và `LineLabel` (đáp án đúng của log sinh ra, dùng để đo luật).

## Parser SSH (`parse_auth_log`)

- Đọc được hai kiểu giờ: syslog truyền thống (`Nov 28 10:02:11 ...`) và ISO 8601 (`2026-11-28T10:02:11+07:00 ...`).
- Chỉ dòng `Failed`/`Accepted` tạo Event. Các dòng phụ của sshd (`pam_unix`, `Received disconnect`...) bị bỏ qua và được đếm.
- Dòng `Invalid user ...` bị bỏ qua có chủ ý, vì sshd còn ghi `Failed password for invalid user ...` cho cùng lần thử; giữ cả hai sẽ đếm đôi.
- Dòng `message repeated N times: [ ... ]` tạo một Event có `repeat_count = N`. **Giả định chưa kiểm chứng với log thật:** dòng gốc đã có riêng, N là số lần lặp bị gộp thêm. Hãy đối chiếu trước khi dựa vào số đếm.

**Giờ của syslog truyền thống cần hai giá trị bạn phải cung cấp**, vì dòng không ghi năm và múi giờ:

- `default_year`: năm của dòng đầu tiên.
- `assumed_timezone`: múi giờ thật của máy chủ (chạy `date +%z` trên máy đó). Mặc định là UTC, chỉ hợp cho dữ liệu thử.

Parser tự tăng năm khi tháng giảm từ 6 tháng trở lên so với dòng hợp lệ trước đó (Dec rồi Jan), nên log phải theo thứ tự gần như thời gian. `stats.assumed_timestamps` cho biết bao nhiêu Event dùng hai giá trị suy đoán này. Nếu sai múi giờ, giờ SSH sẽ lệch so với log web. Giờ ISO đã có múi giờ nên không cần hai giá trị này.

## Parser Nginx/Apache (`parse_access_log`)

- Đọc định dạng combined, giữ nguyên múi giờ trong log, giữ `path` kèm query string.
- Payload có khoảng trắng như `GET /?id=1 UNION SELECT 1,2 HTTP/1.1` được giữ đầy đủ trong `path`.
- Tên tháng tra bằng bảng riêng, không phụ thuộc cài đặt ngôn ngữ của máy.
- Dòng có IP và giờ hợp lệ nhưng yêu cầu rác (`bad_request`, ví dụ bắt tay TLS hoặc `"-"`) hoặc status ngoài 100–599 (`bad_status`) không thành Event. Truyền `on_issue=issues.append` để nhận một `ParseIssue` cho từng dòng này; máy quét hay tạo ra loại dòng này nên luật quét có thể dùng sau.

## Thống kê và dòng bị bỏ qua

`ParseStats` đếm số dòng đã đọc (`lines_read`), số Event tạo ra (`events_created`) và số dòng bỏ qua (`lines_skipped`). Sau khi đọc hết, luôn có `lines_read == events_created + lines_skipped`. Nếu dừng lặp sớm, các bộ đếm chỉ phản ánh phần đã đọc.

`skipped_reasons` cho biết lý do từng dòng bị bỏ:

| Lý do | Ý nghĩa |
| --- | --- |
| `blank` | dòng trống |
| `malformed` | không đúng định dạng của parser |
| `bad_timestamp` | giờ sai (gồm cả múi giờ sai hoặc ngày không tồn tại) |
| `bad_ip` | IP không hợp lệ |
| `bad_status` | status HTTP ngoài 100–599 |
| `bad_request` | dòng yêu cầu rác (thường do máy quét) |
| `unsupported_message` | dòng sshd khác, không phải đăng nhập |
| `repeated_message` | dòng "repeated" không đọc được nội dung |
| `invalid_event` | dữ liệu không qua kiểm tra của Event |

Khi báo cáo kết quả, nên nêu số dòng bỏ qua cùng lý do, vì luật không nhìn thấy các dòng này (trừ `bad_request`/`bad_status` nếu dùng `on_issue`).

## Luật phát hiện

Mỗi luật nhận lần lượt Event (và `ParseIssue`) theo thứ tự thời gian, rồi `finish()` trả về `Alert`. Một cuộc tấn công kéo dài chỉ sinh **một** Alert (`count` là tổng số lần, `start`/`end` là khoảng thời gian).

| Luật | Điều kiện báo | Mức |
| --- | --- | --- |
| `brute_force` | ≥ 5 lần đoán mật khẩu SSH thất bại (`password`, `keyboard_interactive`; không tính `publickey`) trong 60 giây từ một IP, cộng cả `repeat_count` | high |
| `scanning` | ≥ 20 yêu cầu lỗi trong 60 giây từ một IP: mã 404 và dòng rác (`ParseIssue`) | medium |
| `web_attack` | đường dẫn chứa mẫu SQLi, XSS hoặc path traversal sau khi giải mã URL (kể cả mã hóa hai lần và UTF-8 quá dài); bỏ qua yêu cầu trả 404 (đổi bằng `ignore_404`) | high |
| `success_after_failure` | đăng nhập thành công bằng `password`/`keyboard_interactive` sau ≥ 3 lần thất bại cùng phương thức trong 300 giây | critical |

Ngưỡng nằm trong `config/rules.yaml`. **Đây là giá trị khởi đầu, chưa có nguồn chuẩn**; hãy chọn lại bằng thực nghiệm (xem log thật, đo trên log có nhãn). Tên luật hoặc tham số gõ sai sẽ báo lỗi ngay.

Chạy từ dòng lệnh:

```powershell
python -m tools.detect --ssh data/real/OpenSSH_2k.log --year 2015
python -m tools.detect --ssh auth.log --web access.log --year 2026 --tz +07:00
```

Dùng trong code (dòng rác của Nginx đi thẳng vào engine để luật quét đếm được):

```python
from logy.parsers import parse_access_log
from logy.rules import Engine, load_rules

engine = Engine(load_rules("config/rules.yaml"))
with open("access.log", encoding="utf-8", errors="replace") as f:
    for event in parse_access_log(f, on_issue=engine.feed):
        engine.feed(event)
alerts = engine.finish()
```

Cách hoạt động: các luật đếm dùng một hàng đợi `deque` cho mỗi IP, chứa các lần xuất hiện trong cửa sổ N giây. Khi tổng đạt ngưỡng thì mở một "đợt", các lần sau cách nhau không quá N giây được gom vào đợt đó. `Alert.evidence_lines` giữ tối đa 50 dòng bằng chứng.

Báo nhầm có thể gặp :
- `brute_force`: người dùng thật gõ sai mật khẩu nhiều lần, hoặc nhiều người dùng chung một IP (NAT).
- `scanning`: crawler gặp nhiều liên kết hỏng (404).
- `web_attack`: ô tìm kiếm của người dùng chứa từ như `union select`, hoặc máy quét lỗ hổng nội bộ.
- `success_after_failure`: người dùng thật quên mật khẩu rồi nhớ ra.

Giới hạn :
- `web_attack` phát hiện theo chữ ký nên bỏ sót payload lạ và có thể báo nhầm; chỉ xét đường dẫn và query, không xét User-Agent hay nội dung POST.
- Log phải theo thứ tự gần như thời gian; người tấn công dùng nhiều IP (phân tán) không bị gom lại.
- So sánh giờ giữa SSH và web chỉ đáng tin khi `assumed_timezone` đúng.

## Cấu trúc thư mục

- `logy/models.py`: các kiểu dữ liệu dùng chung.
- `logy/parsers/`: `ssh.py`, `nginx.py` và `common.py` (`ParseStats`, bảng tháng).
- `logy/rules/`: bốn luật, engine và nạp cấu hình (`base.py` là phần chung).
- `tests/`: kiểm thử cho mô hình và hai parser.
- `config/rules.yaml`: ngưỡng của các luật.
- `tools/detect.py`: chạy luật trên file log. Sau này thêm công cụ sinh log và đánh giá.
- `docs/`, `web/`: để dành cho giai đoạn sau (tài liệu, giao diện).
- `data/samples/`, `data/labeled/`, `data/real/`: log mẫu, log có nhãn, log tải về. Nội dung `data/real/` không đưa lên Git.


