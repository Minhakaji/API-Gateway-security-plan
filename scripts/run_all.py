"""
Chạy lại toàn bộ dự án bằng một lệnh, dùng được trên cả Windows, macOS, Linux
(thay cho "make all", vì Windows thường không có lệnh make).

Các bước:
  1. Tải bộ dữ liệu CSIC 2010 nếu chưa có (cần cài Git).
  2. Huấn luyện + đánh giá mô-đun request API.
  3. Mô phỏng + huấn luyện + đánh giá mô-đun đăng nhập.
  4. Chạy demo dịch vụ chấm điểm.
  5. Chạy test.

Chạy:  python scripts/run_all.py
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw"
CSIC_REPO = "https://github.com/Monkey-D-Groot/Machine-Learning-on-CSIC-2010.git"
CSIC_FILES = ("normalTrafficTraining.txt", "anomalousTrafficTest.txt")


def download_csic() -> None:
    """Tải CSIC 2010 vào data/raw/ nếu chưa có."""
    if all((RAW / f).exists() for f in CSIC_FILES):
        print("Dữ liệu CSIC 2010 đã có, bỏ qua bước tải.", flush=True)
        return
    if shutil.which("git") is None:
        sys.exit("Cần cài Git (https://git-scm.com/downloads/win) để tải dữ liệu, rồi chạy lại.")
    RAW.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["git", "clone", "--depth", "1", CSIC_REPO, tmp + "/csic"], check=True)
        for f in CSIC_FILES:
            shutil.copy(Path(tmp) / "csic" / f, RAW / f)
    print(f"Đã tải CSIC 2010 vào {RAW}", flush=True)


def run(*args: str) -> None:
    """Chạy một lệnh Python con; dừng ngay nếu lỗi."""
    print(f"\n>>> python {' '.join(args)}", flush=True)
    subprocess.run([sys.executable, *args], cwd=ROOT, check=True)


def main() -> None:
    download_csic()
    run("scripts/run_http_pipeline.py")
    run("scripts/run_login_pipeline.py")
    run("scripts/demo_service.py")
    run("-m", "pytest", "-q")
    print("\nHoàn tất. Kết quả nằm trong thư mục reports/.")


if __name__ == "__main__":
    main()
