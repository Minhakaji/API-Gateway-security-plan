# APIGuard-ML

Bản thử nghiệm (POC) hệ thống **phát hiện và ngăn chặn tấn công vào API và trang đăng nhập** bằng Machine Learning kết hợp phân tích hành vi.

Hệ thống làm ba việc:

| Việc | Thành phần |
| --- | --- |
| **Phát hiện** request API độc hại (SQLi, XSS, tham số lạ…) | `http_detector.py`: mô hình hồ sơ không giám sát và mô hình phân loại TF-IDF + Logistic Regression |
| **Phát hiện** tấn công đăng nhập (brute force, spraying, credential stuffing, chiếm tài khoản) | `login_features.py`, `login_detector.py`: đặc trưng hành vi theo luồng, luật và Isolation Forest |
| **Ngăn chặn** theo mức độ rủi ro | `risk.py`: điểm 0–100 → cho qua / theo dõi / CAPTCHA / chặn tạm / chặn |
| **Ghi nhận** quá trình tấn công | `incidents.py`: gom cảnh báo thành sự cố, phân loại, dòng thời gian, khuyến nghị |
| **Tích hợp** với API Gateway | `service.py`: REST API `/score/request`, `/score/login` |

## Kết quả chính

Các con số dưới đây lấy từ lần chạy pipeline gần nhất; nguồn là các file `reports/*.json`.

**Request API (bộ dữ liệu CSIC 2010, tập test 5.120 request, sau khi loại trùng)**

| Mô hình | Precision | Recall | Tỷ lệ báo nhầm |
| --- | --- | --- | --- |
| Không giám sát (chỉ học request bình thường) | 99,8% | 96,1% | 0,26% |
| Có giám sát (TF-IDF + Logistic Regression) | 99,4% | 94,0% | 0,88% |
| **Kết hợp** | **99,5%** | **99,3%** | 0,88% |

Dữ liệu được sắp xếp ổn định trước khi chia tập, nên tập test giống hệt nhau trên mọi máy. Mô hình không giám sát cho kết quả giống hệt nhau trên Windows và Linux; mô hình có giám sát có thể lệch khoảng ±0,5% do khác biệt tính toán số thực giữa các máy (đã kiểm chứng trên Windows 11, Python 3.11).

**Đăng nhập (dữ liệu mô phỏng, 14 ngày đánh giá)**

| Cách làm | Brute force | Spraying | Credential stuffing | Chiếm tài khoản |
| --- | --- | --- | --- | --- |
| Rate limit theo IP | 98% | 99% | **0%** | 0% |
| Khóa tài khoản sau 5 lần sai | 98% | 0% | 0% | 0% |
| **APIGuard (luật + ML)** | **100%** | **100%** | **99%** | **96%** |

Người dùng thật bị yêu cầu xác minh thêm khoảng 3,4 lượt/ngày (0,14%, tức 47/32.570 lượt). Tổng cộng 3.639 cảnh báo được gom thành 17 sự cố, trong đó 13 sự cố là tấn công thật; mỗi chiến dịch lớn nằm trọn trong một sự cố.

## Nguồn dữ liệu

| Dữ liệu | Nguồn | Ghi chú |
| --- | --- | --- |
| Request HTTP có nhãn | **HTTP DATASET CSIC 2010**, Spanish National Research Council (CSIC). Bản sao: `github.com/Monkey-D-Groot/Machine-Learning-on-CSIC-2010` | 36.000 request bình thường và 25.065 request bất thường. **73% request bình thường bị trùng lặp**, nên pipeline loại trùng trước khi chia tập để tránh kết quả đẹp giả tạo |
| Log đăng nhập | **Mô phỏng** theo cấu trúc cột của *Login Data Set for Risk-Based Authentication* (Wiefling et al., ACM TOPS 2022; `github.com/das-group/rba-dataset`) | Bộ RBA gốc nặng 1,1 GB và cũng là dữ liệu tổng hợp. Bộ sinh dữ liệu cài sẵn 5 chiến dịch tấn công có nhãn, cùng hành vi thật như dùng chung IP di động (CGNAT) và người dùng đi du lịch |

> **Lưu ý:** kết quả trên log đăng nhập mô phỏng chỉ chứng minh pipeline hoạt động đúng. Cần chạy lại trên log thật của công ty trước khi đưa vào sử dụng.

## Cài đặt và chạy

Yêu cầu Python 3.10 trở lên và Git (để tải dữ liệu).

**Windows (PowerShell, trong terminal của VS Code):**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1               # nếu bị chặn: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
pip install -r requirements.txt
python scripts/run_all.py                # tải dữ liệu, huấn luyện, đánh giá, demo, test (~1 phút)
```

**macOS / Linux:**

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python scripts/run_all.py                # hoặc: make data && make all
```

Chạy từng phần:

```bash
python scripts/run_http_pipeline.py      # huấn luyện + đánh giá mô-đun request (~15 giây)
python scripts/run_login_pipeline.py     # mô phỏng + huấn luyện + đánh giá mô-đun đăng nhập (~20 giây)
python scripts/demo_service.py           # demo chấm điểm (dùng được ngay, mô hình đã có sẵn trong artifacts/)
python -m pytest -q                      # chạy test
```

**Giám sát sự cố tự động:** `scripts/monitor_incidents.py` theo dõi `reports/incidents.csv` và cảnh báo
ngay khi có sự cố mới ở mức "Khẩn"/"Cao" (không báo lại sự cố đã thấy, nhờ `reports/monitor_state.json`).

```bash
python scripts/monitor_incidents.py            # kiểm tra một lần, phù hợp đặt lịch (Task Scheduler/cron)
python scripts/monitor_incidents.py --watch     # giám sát liên tục, chu kỳ cấu hình ở MonitorConfig
```

Đặt biến môi trường `APIGUARD_ALERT_WEBHOOK` để đẩy mỗi cảnh báo (JSON) tới Slack/Teams/SOC. Cảnh báo cũng
luôn được ghi vào `reports/alerts.log`.

**Dùng log đăng nhập thật:** xuất log ra CSV với các cột `login_timestamp, user_id, ip, country, asn, user_agent, rtt_ms, login_successful`, rồi chạy:

```bash
python scripts/run_login_pipeline.py --input path/to/login_log.csv
```

**Chạy dịch vụ chấm điểm:**

```bash
PYTHONPATH=src python -m apiguard.service    # macOS/Linux, http://127.0.0.1:8000
# Windows PowerShell:  $env:PYTHONPATH="src"; python -m apiguard.service
curl -X POST localhost:8000/score/request -H 'Content-Type: application/json' \
     -d '{"method":"GET","path":"/tienda1/publico/anadir.jsp","query":"id=2&cantidad=1%27+OR+1%3D1--"}'
```

Kết quả trả về:

```json
{"risk": 100, "action": "block", "action_vi": "Chặn và cảnh báo khẩn",
 "reasons": ["Tham số 'cantidad' chứa ký tự chưa từng thấy: ...", "..."]}
```

## Cấu trúc thư mục

```
apiguard/
├── src/apiguard/
│   ├── config.py            # cấu hình tập trung (đường dẫn, ngưỡng, tham số)
│   ├── risk.py              # điểm rủi ro -> hành động (Decision Engine)
│   ├── http_data.py         # đọc, giải mã, loại trùng, chia CSIC 2010
│   ├── http_detector.py     # mô hình hồ sơ (không giám sát) + TF-IDF/LogReg
│   ├── http_evasion.py      # kiểm thử né tránh (payload bị biến đổi)
│   ├── login_simulator.py   # sinh log đăng nhập + 5 chiến dịch tấn công
│   ├── login_features.py    # đặc trưng hành vi theo luồng, không nhìn trước tương lai
│   ├── login_detector.py    # luật hành vi + Isolation Forest
│   ├── incidents.py         # gom sự cố, phân loại, khuyến nghị
│   ├── evaluation.py        # chỉ số đánh giá (kèm số cảnh báo sai / 1 triệu request)
│   ├── plotting.py          # biểu đồ cho báo cáo
│   └── service.py           # REST API cho API Gateway
├── scripts/                 # các pipeline, demo và run_all.py (chạy tất cả)
├── tests/                   # kiểm thử tự động
├── artifacts/               # mô hình đã huấn luyện (.joblib)
└── reports/                 # chỉ số (.json), bảng sự cố (.csv), biểu đồ (figures/)
```

## Các nguyên tắc đã áp dụng

Các nguyên tắc này rút ra từ bài *Pitfalls in Machine Learning for Computer Security* (Arp et al., USENIX Security 2022):

- **Loại trùng trước khi chia dữ liệu**, để cùng một request không nằm ở cả tập train và test.
- **Chia log đăng nhập theo thời gian**: huấn luyện trên 14 ngày đầu, đánh giá trên 14 ngày sau. Đặc trưng chỉ dùng dữ liệu quá khứ.
- **Báo cáo số cảnh báo sai trên 1 triệu request**, không chỉ báo cáo phần trăm.
- **So sánh với cách làm truyền thống** (rate limit theo IP, khóa tài khoản), không chỉ so giữa các mô hình với nhau.
- **Kiểm thử né tránh**: chạy lại mô hình với payload SQLi/XSS đã bị biến đổi.
- **Mọi quyết định đều có lý do** giải thích được, để quản trị viên xử lý khiếu nại.

## Hạn chế và bước tiếp theo

1. CSIC 2010 là dữ liệu năm 2010 trên một ứng dụng mẫu. Cần thu thập log thật từ API Gateway của công ty.
2. Log đăng nhập là mô phỏng. Bước tiếp theo là chạy `--input` trên log thật và chỉnh lại ngưỡng trong `RuleThresholds`.
3. Trạng thái hành vi đang lưu trong bộ nhớ. Khi triển khai nhiều máy chủ cần chuyển sang Redis.
4. Chưa có chức năng cho quản trị viên gán nhãn "đúng / chặn nhầm" để huấn luyện lại mô hình.
5. Chưa phát hiện BOLA/IDOR, vì cần log truy cập kèm thông tin chủ sở hữu dữ liệu.

## Tài liệu tham khảo

- C. T. Giménez, A. P. Villegas, G. Á. Marañón. *HTTP DATASET CSIC 2010*. CSIC, 2010.
- S. Wiefling et al. *Pump Up Password Security! Evaluating and Enhancing Risk-Based Authentication on a Real-World Large-Scale Online Service*. ACM TOPS, 2022.
- C. Kruegel, G. Vigna. *Anomaly Detection of Web-based Attacks*. ACM CCS, 2003.
- F. T. Liu, K. M. Ting, Z.-H. Zhou. *Isolation Forest*. IEEE ICDM, 2008.
- D. Arp et al. *Dos and Don'ts of Machine Learning in Computer Security*. USENIX Security, 2022.
- OWASP. *Credential Stuffing Prevention Cheat Sheet*.
