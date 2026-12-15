# APIGuard-ML: hướng dẫn cho Claude Code

Bản thử nghiệm (POC) phát hiện và ngăn chặn tấn công vào API và trang đăng nhập bằng Machine Learning và phân tích hành vi. Đọc `README.md` để biết kết quả, nguồn dữ liệu và hạn chế.

## Lệnh thường dùng

- Chạy toàn bộ (tải dữ liệu, huấn luyện, đánh giá, demo, test): `python scripts/run_all.py`
- Chỉ mô-đun request API: `python scripts/run_http_pipeline.py`
- Chỉ mô-đun đăng nhập: `python scripts/run_login_pipeline.py` (thêm `--input file.csv` để dùng log thật)
- Demo dịch vụ chấm điểm: `python scripts/demo_service.py`
- Giám sát sự cố mới (đọc `reports/incidents.csv`, cảnh báo khi có sự cố "Khẩn"/"Cao"): `python scripts/monitor_incidents.py` (một lần) hoặc `--watch` (liên tục); đặt `APIGUARD_ALERT_WEBHOOK` để đẩy cảnh báo ra ngoài
- Test: `python -m pytest -q`
- Chạy dịch vụ REST: đặt `PYTHONPATH=src` rồi `python -m apiguard.service` (cổng 8000)

## Cấu trúc

- `src/apiguard/`: thư viện chính. `config.py` chứa mọi ngưỡng và tham số; `risk.py` quy đổi điểm thành hành động; `http_*` là mô-đun request; `login_*` là mô-đun đăng nhập; `incidents.py` gom cảnh báo thành sự cố; `service.py` là REST API (Flask).
- `scripts/`: các pipeline chạy từ đầu đến cuối.
- `artifacts/`: mô hình đã huấn luyện (`.joblib`), được tạo lại khi chạy pipeline.
- `reports/`: chỉ số (`*.json`), bảng sự cố (`incidents.csv`), biểu đồ (`figures/`).
- `data/raw/`: dữ liệu CSIC 2010 (không đi kèm, `run_all.py` tự tải).

## Quy ước khi sửa code

- Chú thích và docstring viết bằng tiếng Việt; tên biến, hàm bằng tiếng Anh.
- Đặc trưng đăng nhập chỉ được dùng dữ liệu CÓ TRƯỚC thời điểm đăng nhập (xem `login_features.py`). Không thêm đặc trưng nhìn trước tương lai.
- Chia dữ liệu: CSIC loại trùng trước khi chia; log đăng nhập chia theo thời gian (`split_day` trong `config.py`).
- Mọi quyết định chặn phải kèm lý do đọc được (`reasons`).
- Ghi file văn bản luôn dùng `encoding="utf-8"` (CSV mở bằng Excel dùng `utf-8-sig`) để chạy đúng trên Windows.
- Sau khi sửa, chạy `python -m pytest -q` và chạy lại pipeline liên quan; cập nhật số liệu trong `README.md` nếu kết quả thay đổi.
