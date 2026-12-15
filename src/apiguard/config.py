"""
Cấu hình tập trung của dự án.

Mọi đường dẫn, ngưỡng và tham số mô hình được đặt ở đây để:
* không phải sửa code khi đổi môi trường (máy cá nhân, server, CI);
* người review thấy ngay các "con số ma thuật" đang được dùng.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

# Thư mục gốc của dự án (thư mục chứa README.md).
PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _env_path(name: str, default: Path) -> Path:
    """Cho phép ghi đè đường dẫn bằng biến môi trường (tiện khi chạy trên server)."""
    value = os.environ.get(name)
    return Path(value) if value else default


@dataclass(frozen=True)
class Paths:
    """Các đường dẫn dữ liệu và kết quả."""

    raw_dir: Path = _env_path("APIGUARD_RAW_DIR", PROJECT_ROOT / "data" / "raw")
    processed_dir: Path = _env_path("APIGUARD_PROCESSED_DIR", PROJECT_ROOT / "data" / "processed")
    artifacts_dir: Path = _env_path("APIGUARD_ARTIFACTS_DIR", PROJECT_ROOT / "artifacts")
    reports_dir: Path = _env_path("APIGUARD_REPORTS_DIR", PROJECT_ROOT / "reports")

    @property
    def figures_dir(self) -> Path:
        return self.reports_dir / "figures"

    def ensure(self) -> None:
        """Tạo các thư mục đầu ra nếu chưa có."""
        for p in (self.processed_dir, self.artifacts_dir, self.reports_dir, self.figures_dir):
            p.mkdir(parents=True, exist_ok=True)


@dataclass(frozen=True)
class HttpConfig:
    """Tham số cho mô-đun phát hiện request độc hại."""

    # Tên file của bộ dữ liệu HTTP CSIC 2010 (định dạng gốc dạng text).
    normal_file: str = "normalTrafficTraining.txt"
    anomalous_file: str = "anomalousTrafficTest.txt"

    # Tỷ lệ chia dữ liệu train / validation / test (phần còn lại là test).
    train_ratio: float = 0.6
    val_ratio: float = 0.2

    # Mô hình có giám sát: TF-IDF trên n-gram ký tự + Logistic Regression.
    ngram_range: tuple[int, int] = (2, 5)
    max_features: int = 60_000
    logreg_c: float = 4.0

    # Mô hình không giám sát: ngưỡng được chọn sao cho tỷ lệ báo động sai
    # trên request bình thường (tập validation) không vượt quá giá trị này.
    target_fpr: float = 0.01


@dataclass(frozen=True)
class LoginConfig:
    """Tham số cho mô-đun bảo vệ đăng nhập."""

    # Bộ sinh dữ liệu mô phỏng.
    n_users: int = 4_000
    n_days: int = 28
    start_date: str = "2026-11-01"

    # Chia theo thời gian: dữ liệu trước ngày này dùng để huấn luyện,
    # sau ngày này dùng để đánh giá (tránh "nhìn trước tương lai").
    split_day: int = 14

    # Isolation Forest.
    if_n_estimators: int = 300
    if_contamination: str | float = "auto"

    # Các cửa sổ thời gian (giây) để tính đặc trưng hành vi.
    short_window_s: int = 15 * 60       # 15 phút
    long_window_s: int = 24 * 60 * 60   # 24 giờ


@dataclass(frozen=True)
class RiskConfig:
    """Bảng quy đổi điểm rủi ro -> hành động (dùng chung cho cả hai mô-đun)."""

    # Mỗi phần tử: (ngưỡng dưới, tên hành động). Danh sách sắp xếp tăng dần.
    levels: tuple[tuple[int, str], ...] = (
        (0, "allow"),         # cho qua, chỉ ghi log
        (30, "monitor"),      # theo dõi thêm, làm chậm phản hồi
        (60, "challenge"),    # yêu cầu CAPTCHA / OTP
        (80, "block_temp"),   # chặn tạm thời
        (95, "block"),        # chặn và cảnh báo khẩn
    )


@dataclass(frozen=True)
class MonitorConfig:
    """Tham số cho agent giám sát sự cố (scripts/monitor_incidents.py)."""

    # Chỉ cảnh báo các sự cố có mức độ nằm trong danh sách này.
    alert_severities: tuple[str, ...] = ("Khẩn", "Cao")

    # Webhook nhận cảnh báo (JSON POST). Để trống nếu chỉ cần ghi log.
    webhook_url: str | None = field(default_factory=lambda: os.environ.get("APIGUARD_ALERT_WEBHOOK") or None)

    # Khoảng cách giữa hai lần kiểm tra khi chạy ở chế độ --watch (giây).
    poll_interval_s: int = 300


@dataclass(frozen=True)
class Settings:
    """Gói toàn bộ cấu hình để truyền đi một lần."""

    paths: Paths = field(default_factory=Paths)
    http: HttpConfig = field(default_factory=HttpConfig)
    login: LoginConfig = field(default_factory=LoginConfig)
    risk: RiskConfig = field(default_factory=RiskConfig)
    monitor: MonitorConfig = field(default_factory=MonitorConfig)
    random_seed: int = 42


SETTINGS = Settings()
