"""
Pipeline đầy đủ cho mô-đun bảo vệ đăng nhập.

Các bước:
  1. Sinh (hoặc đọc) log đăng nhập.
  2. Tính đặc trưng hành vi theo luồng thời gian (không nhìn trước tương lai).
  3. Huấn luyện Isolation Forest trên 14 ngày đầu (dữ liệu chưa gán nhãn).
  4. Chấm điểm 14 ngày sau, quy đổi thành hành động.
  5. So sánh với hai cách làm truyền thống:
       - rate limit theo IP (chặn IP sai ≥ 5 lần / 15 phút);
       - khóa tài khoản sau 5 lần sai.
  6. Gom các lượt bị gắn cờ thành sự cố, dựng dòng thời gian.
  7. Lưu mô hình, chỉ số, bảng sự cố và biểu đồ.

Chạy:
    python scripts/run_login_pipeline.py                  # dùng dữ liệu mô phỏng
    python scripts/run_login_pipeline.py --input log.csv  # dùng log thật (cùng cấu trúc cột)
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from collections import Counter
from pathlib import Path

import joblib
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from apiguard import plotting  # noqa: E402
from apiguard.config import SETTINGS  # noqa: E402
from apiguard.incidents import group_incidents, hourly_timeline, summarize  # noqa: E402
from apiguard.login_detector import LoginAnomalyModel, LoginRules, combine  # noqa: E402
from apiguard.login_features import LoginFeatureExtractor  # noqa: E402
from apiguard.login_simulator import LoginSimulator  # noqa: E402
from apiguard.risk import action_for, clamp_score  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("login_pipeline")

ATTACK_NAMES_VI = {
    "brute_force": "Brute force",
    "spraying": "Password spraying",
    "stuffing": "Credential stuffing",
    "ato_targeted": "Chiếm tài khoản",
}
FLAG_RISK = 60  # từ mức "challenge" trở lên được coi là phát hiện


def load_events(input_path: str | None) -> pd.DataFrame:
    """Đọc log thật nếu có, nếu không thì sinh dữ liệu mô phỏng."""
    cfg = SETTINGS.login
    if input_path:
        df = pd.read_csv(input_path)
        # format="ISO8601": chấp nhận cả thời gian có và không có phần giây lẻ trong cùng một file.
        df["login_timestamp"] = pd.to_datetime(df["login_timestamp"], utc=True, format="ISO8601").dt.tz_convert("Asia/Ho_Chi_Minh")
        for col, default in (("attack_type", "none"), ("campaign_id", None), ("rtt_ms", 0)):
            if col not in df:
                df[col] = default
        return df.sort_values("login_timestamp").reset_index(drop=True)
    return LoginSimulator(cfg.n_users, cfg.n_days, cfg.start_date, SETTINGS.random_seed).generate()


def detection_by_type(test: pd.DataFrame, flag_col: str) -> dict:
    """Tỷ lệ phát hiện theo từng loại tấn công + tỷ lệ báo nhầm trên người dùng thật."""
    out = {}
    for kind, name in ATTACK_NAMES_VI.items():
        part = test[test.attack_type == kind]
        if len(part):
            out[name] = float(part[flag_col].mean())
    normal = test[test.attack_type == "none"]
    out["Báo nhầm (người dùng thật)"] = float(normal[flag_col].mean())
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--input", help="File CSV log đăng nhập thật (tùy chọn)")
    args = parser.parse_args()

    cfg, paths = SETTINGS.login, SETTINGS.paths
    paths.ensure()
    t0 = time.time()

    # ---- 1. Dữ liệu ---------------------------------------------------------
    events = load_events(args.input)
    events.to_csv(paths.processed_dir / "login_events.csv", index=False)
    log.info("Số lượt đăng nhập: %d | theo loại: %s", len(events), events.attack_type.value_counts().to_dict())

    # ---- 2. Đặc trưng -------------------------------------------------------
    extractor = LoginFeatureExtractor(cfg.short_window_s, cfg.long_window_s)
    feats = extractor.transform(events)

    # ---- 3. Chia theo thời gian và huấn luyện -------------------------------
    day = (events.login_timestamp - events.login_timestamp.min()).dt.days
    is_train = day < cfg.split_day
    model = LoginAnomalyModel(cfg.if_n_estimators, cfg.if_contamination, SETTINGS.random_seed).fit(feats[is_train])
    rules = LoginRules()

    # ---- 4. Chấm điểm giai đoạn đánh giá ------------------------------------
    test = events[~is_train].join(feats[~is_train]).join(combine(feats[~is_train], rules, model))
    test["action"] = test.risk.map(action_for)
    # Làm tròn điểm giống hệt action_for, để "bị gắn cờ" luôn trùng với
    # "bị challenge/chặn" (tránh lệch ở các điểm 59.5–59.9).
    test["flag_ours"] = test.risk.map(clamp_score) >= FLAG_RISK
    test["flag_rules_only"] = test.rule_risk.map(clamp_score) >= FLAG_RISK
    test["flag_ml_only"] = test.ml_risk.map(clamp_score) >= FLAG_RISK
    # Hai cách làm truyền thống để so sánh
    test["flag_ip_rate_limit"] = test.ip_fails_15m >= 5
    test["flag_account_lockout"] = test.user_fails_15m >= 5
    n_test_days = int(day[~is_train].nunique())

    methods = {
        "APIGuard (luật + ML)": "flag_ours",
        "Chỉ luật hành vi": "flag_rules_only",
        "Chỉ Isolation Forest": "flag_ml_only",
        "Rate limit theo IP": "flag_ip_rate_limit",
        "Khóa tài khoản sau 5 lần sai": "flag_account_lockout",
    }
    comparison = {name: detection_by_type(test, col) for name, col in methods.items()}
    for name, r in comparison.items():
        log.info("%-30s %s", name, {k: f"{v:.1%}" for k, v in r.items()})

    normal = test[test.attack_type == "none"]
    ato = test[test.is_account_takeover]
    # Số tài khoản người dùng thật sẽ bị khóa oan nếu dùng chính sách "khóa sau 5 lần sai":
    # nạn nhân của brute force bị khóa dù họ không làm gì sai.
    locked_victims = test[test.flag_account_lockout & (test.attack_type != "none")].user_id.nunique()
    user_impact = {
        "normal_logins": len(normal),
        "normal_challenged_or_blocked": int(normal.flag_ours.sum()),
        "normal_challenged_per_day": round(float(normal.flag_ours.sum()) / n_test_days, 1),
        "normal_action_counts": normal.action.value_counts().to_dict(),
        "ato_successful_logins": len(ato),
        "ato_caught": int(ato.flag_ours.sum()),
        "accounts_locked_by_lockout_policy": int(locked_victims),
    }
    log.info("Ảnh hưởng tới người dùng thật: %s", user_impact)

    # ---- 6. Gom sự cố -------------------------------------------------------
    flagged = test[test.flag_ours].copy()
    flagged["incident_id"] = group_incidents(flagged)
    incidents = summarize(flagged)

    # Đánh giá chất lượng gom nhóm bằng nhãn chiến dịch (chỉ có trên dữ liệu mô phỏng).
    grouping = {}
    for camp, g in flagged[flagged.campaign_id.notna()].groupby("campaign_id"):
        main_inc, n_main = Counter(g.incident_id).most_common(1)[0]
        inc_events = flagged[flagged.incident_id == main_inc]
        grouping[camp] = {
            "n_flagged_events": len(g),
            "n_incidents": g.incident_id.nunique(),
            "share_in_main_incident": round(n_main / len(g), 3),
            "main_incident": main_inc,
            "main_incident_purity": round(float((inc_events.campaign_id == camp).mean()), 3),
        }
    # Sự cố "thật" = đa số lượt trong sự cố là tấn công (theo nhãn mô phỏng).
    majority = flagged.groupby("incident_id").attack_type.agg(lambda s: s.value_counts().index[0])
    n_true_incidents = int((majority != "none").sum())
    log.info("Gom sự cố: %d sự cố (%d là tấn công thật) từ %d lượt bị gắn cờ | %s",
             len(incidents), n_true_incidents, len(flagged), grouping)

    # ---- 7. Lưu kết quả -----------------------------------------------------
    joblib.dump({"model": model, "rules": rules.t}, paths.artifacts_dir / "login_model.joblib")
    incidents.to_csv(paths.reports_dir / "incidents.csv", index=False, encoding="utf-8-sig")  # utf-8-sig: Excel trên Windows hiển thị đúng tiếng Việt
    flagged[["incident_id", "login_timestamp", "user_id", "ip", "country", "asn", "user_agent",
             "login_successful", "risk", "action", "reasons", "attack_type", "campaign_id"]].to_csv(
        paths.reports_dir / "flagged_events.csv", index=False, encoding="utf-8-sig")

    metrics = {
        "data": {
            "n_events": len(events),
            "n_users": int(events.user_id.nunique()),
            "train_days": int(cfg.split_day),
            "test_days": n_test_days,
            "by_type": events.attack_type.value_counts().to_dict(),
            "source": args.input or "simulated",
        },
        "comparison": comparison,
        "user_impact": user_impact,
        "incidents": {
            "n_flagged": len(flagged),
            "n_incidents": len(incidents),
            "n_true_attack_incidents": n_true_incidents,
            "by_severity": incidents.severity.value_counts().to_dict(),
            "grouping_quality": grouping,
            "top": incidents.head(8).astype(str).to_dict("records"),
        },
        "runtime_s": round(time.time() - t0, 1),
    }
    (paths.reports_dir / "login_metrics.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False, default=str), encoding="utf-8")

    # Biểu đồ 1: so sánh tỷ lệ phát hiện theo loại tấn công.
    shown = ["APIGuard (luật + ML)", "Rate limit theo IP", "Khóa tài khoản sau 5 lần sai"]
    cats = list(ATTACK_NAMES_VI.values())
    plotting.grouped_bars(
        cats,
        {m: [comparison[m].get(c, 0.0) for c in cats] for m in shown},
        "Tỷ lệ phát hiện theo loại tấn công (14 ngày đánh giá)",
        "Tỷ lệ lượt tấn công bị phát hiện",
        paths.figures_dir / "login_detection_by_type.png",
        value_fmt="{:.0%}",
        ylim=(0, 1.12),
    )
    # Biểu đồ 2: dòng thời gian các sự cố lớn nhất.
    top_ids = incidents.sort_values("n_events", ascending=False).incident_id.head(4).tolist()
    labels = {r.incident_id: f"{r.incident_id} · {r.predicted_type}" for r in incidents.itertuples()}
    timeline = {labels[i]: pts for i, pts in hourly_timeline(flagged, top_ids).items()}
    plotting.timeline(timeline, "Dòng thời gian các sự cố lớn nhất", paths.figures_dir / "login_incident_timeline.png")

    log.info("Hoàn tất sau %.1fs. Kết quả lưu tại %s", time.time() - t0, paths.reports_dir)


if __name__ == "__main__":
    main()
