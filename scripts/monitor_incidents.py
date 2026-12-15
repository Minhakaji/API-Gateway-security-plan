"""
Agent giám sát sự cố: theo dõi reports/incidents.csv và báo cáo ngay khi có
sự cố mới ở mức độ nghiêm trọng (mặc định: "Khẩn", "Cao").

incidents.csv được ghi lại mỗi lần chạy scripts/run_login_pipeline.py (hoặc
run_all.py). Script này không tự chạy lại pipeline — nó chỉ đọc kết quả mới
nhất, so với các sự cố đã từng cảnh báo (lưu trong reports/monitor_state.json)
và báo cáo phần chênh lệch. Có hai cách dùng:

  * --once (mặc định): kiểm tra một lần rồi thoát — phù hợp để đặt lịch bằng
    Windows Task Scheduler / cron, chạy sau mỗi lần pipeline cập nhật dữ liệu.
  * --watch: lặp lại kiểm tra mỗi ``poll_interval_s`` giây (xem config.py) —
    phù hợp để chạy liên tục trong một terminal/service khi phát triển.

Khi có sự cố mới đáng cảnh báo: ghi vào reports/alerts.log và POST JSON tới
``APIGUARD_ALERT_WEBHOOK`` (nếu được đặt) để tích hợp với Slack/Teams/SOC.

Chạy:
    python scripts/monitor_incidents.py            # kiểm tra một lần
    python scripts/monitor_incidents.py --watch     # giám sát liên tục
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from apiguard.config import SETTINGS  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("monitor_incidents")

STATE_FILE = "monitor_state.json"
ALERT_LOG_FILE = "alerts.log"


def load_seen_ids(state_path: Path) -> set[str]:
    """Tập mã sự cố đã từng được xét (để không báo lại sự cố cũ)."""
    if not state_path.exists():
        return set()
    return set(json.loads(state_path.read_text(encoding="utf-8")).get("seen_ids", []))


def save_seen_ids(state_path: Path, seen_ids: set[str]) -> None:
    state_path.write_text(json.dumps({"seen_ids": sorted(seen_ids)}, ensure_ascii=False), encoding="utf-8")


def format_alert(row: pd.Series) -> str:
    return (
        f"[{row.severity}] {row.incident_id} · {row.predicted_type} "
        f"({row.n_events} lượt, {row.n_ips} IP, {row.n_target_accounts} tài khoản, "
        f"{row.n_suspicious_success} lượt thành công đáng ngờ) "
        f"| Lý do nổi bật: {row.top_reason} "
        f"| Khuyến nghị: {row.recommendation}"
    )


def send_webhook(url: str, row: pd.Series) -> None:
    payload = json.dumps(row.to_dict(), ensure_ascii=False, default=str).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    try:
        urllib.request.urlopen(req, timeout=10)
    except (urllib.error.URLError, OSError) as exc:
        log.warning("Gửi webhook thất bại cho %s: %s", row.incident_id, exc)


def check_once(cfg=SETTINGS.monitor, paths=SETTINGS.paths) -> int:
    """Kiểm tra một lần. Trả về số sự cố mới đáng cảnh báo."""
    incidents_path = paths.reports_dir / "incidents.csv"
    if not incidents_path.exists():
        log.warning("Chưa có %s — hãy chạy scripts/run_login_pipeline.py trước.", incidents_path)
        return 0

    incidents = pd.read_csv(incidents_path)
    state_path = paths.reports_dir / STATE_FILE
    seen_ids = load_seen_ids(state_path)

    new_rows = incidents[~incidents.incident_id.isin(seen_ids)]
    alerts = new_rows[new_rows.severity.isin(cfg.alert_severities)]

    alert_log_path = paths.reports_dir / ALERT_LOG_FILE
    with alert_log_path.open("a", encoding="utf-8") as fh:
        for _, row in alerts.iterrows():
            message = format_alert(row)
            log.warning("Sự cố mới: %s", message)
            fh.write(f"{pd.Timestamp.now(tz='Asia/Ho_Chi_Minh').isoformat()}\t{message}\n")
            if cfg.webhook_url:
                send_webhook(cfg.webhook_url, row)

    if len(new_rows) and not len(alerts):
        log.info("Có %d sự cố mới nhưng dưới ngưỡng cảnh báo (%s).", len(new_rows), ", ".join(cfg.alert_severities))
    if not len(new_rows):
        log.info("Không có sự cố mới.")

    save_seen_ids(state_path, seen_ids | set(incidents.incident_id))
    return len(alerts)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--watch", action="store_true", help="Lặp lại kiểm tra theo chu kỳ thay vì chạy một lần")
    args = parser.parse_args()

    if not args.watch:
        check_once()
        return

    log.info("Bắt đầu giám sát liên tục, chu kỳ %ds. Ctrl+C để dừng.", SETTINGS.monitor.poll_interval_s)
    while True:
        check_once()
        time.sleep(SETTINGS.monitor.poll_interval_s)


if __name__ == "__main__":
    main()
