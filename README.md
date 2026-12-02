# Logy — mini SIEM 

Logy đọc log SSH và log web, chuẩn hóa mỗi dòng thành một **Event**, rồi (ở giai đoạn sau) dùng các luật để phát hiện tấn công và lưu **Alert**.

## Trạng thái hiện tại

- Đã xong: mô hình dữ liệu, parser SSH, parser Nginx/Apache, bộ test (77 test).
- Chưa làm: luật phát hiện (`logy/rules/`), lưu Alert, giao diện web, công cụ sinh log có nhãn để đo kết quả.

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

**Giờ của syslog truyền thống cần hai giá trị phải tự cung cấp**, vì dòng không ghi năm và múi giờ:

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



## Cấu trúc thư mục

- `logy/models.py`: các kiểu dữ liệu dùng chung.
- `logy/parsers/`: `ssh.py`, `nginx.py` và `common.py` (`ParseStats`, bảng tháng).
- `logy/rules/`: luật phát hiện (chưa có).
- `tests/`: kiểm thử cho mô hình và hai parser.
- `config/`, `tools/`, `docs/`, `web/`: để dành cho giai đoạn sau (cấu hình luật, sinh log và đánh giá, tài liệu, giao diện).
- `data/samples/`, `data/labeled/`, `data/real/`: log mẫu, log có nhãn, log tải về. 


