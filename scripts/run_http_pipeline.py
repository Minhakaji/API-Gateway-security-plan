"""
Pipeline đầy đủ cho mô-đun phát hiện request độc hại.

Các bước:
  1. Đọc CSIC 2010, loại trùng, chia train/val/test.
  2. Huấn luyện mô hình không giám sát (chỉ request bình thường).
  3. Huấn luyện mô hình có giám sát (cả hai nhãn).
  4. Chọn ngưỡng trên tập validation (giới hạn báo nhầm ~1%).
  5. Đánh giá trên tập test: từng mô hình và mô hình kết hợp.
  6. Kiểm thử né tránh (payload SQLi/XSS bị biến đổi).
  7. Lưu mô hình, chỉ số (JSON) và biểu đồ.

Chạy:  python scripts/run_http_pipeline.py
"""

from __future__ import annotations

import json
import logging
import sys
import time
from pathlib import Path

import joblib
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from apiguard import plotting  # noqa: E402
from apiguard.config import SETTINGS  # noqa: E402
from apiguard.evaluation import binary_report, format_report  # noqa: E402
from apiguard.http_data import HttpRequest, load_csic, split_dataset  # noqa: E402
from apiguard.http_detector import (  # noqa: E402
    ProfileAnomalyDetector,
    SupervisedHttpDetector,
)
from apiguard.http_evasion import is_injection_like, obfuscate_request  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("http_pipeline")


def to_requests(df) -> list[HttpRequest]:
    """Chuyển DataFrame thành danh sách HttpRequest."""
    return [HttpRequest(*row) for row in df[["method", "path", "query", "body"]].itertuples(index=False)]


def main() -> None:
    cfg, paths = SETTINGS.http, SETTINGS.paths
    paths.ensure()
    t0 = time.time()

    # ---- 1. Dữ liệu ---------------------------------------------------------
    df, raw_counts = load_csic(paths.raw_dir, cfg.normal_file, cfg.anomalous_file, return_counts=True)
    split = split_dataset(df, cfg.train_ratio, cfg.val_ratio, SETTINGS.random_seed)
    train, val, test = split["train"], split["val"], split["test"]
    data_summary = {
        **raw_counts,
        "normal_unique": int((df.label == 0).sum()),
        "attack_unique": int((df.label == 1).sum()),
        "n_endpoints": int(df.path.nunique()),
        **{f"{k}_size": len(v) for k, v in split.items()},
    }
    log.info("Dữ liệu: %s", data_summary)

    # ---- 2. Mô hình không giám sát -----------------------------------------
    profile = ProfileAnomalyDetector().fit(to_requests(train[train.label == 0]))
    profile.calibrate(to_requests(val[val.label == 0]), cfg.target_fpr)
    log.info("Ngưỡng mô hình hồ sơ: %.3f", profile.threshold)

    # ---- 3. Mô hình có giám sát --------------------------------------------
    supervised = SupervisedHttpDetector(cfg.ngram_range, cfg.max_features, cfg.logreg_c, SETTINGS.random_seed)
    supervised.fit(train.text.tolist(), train.label.tolist())
    supervised.calibrate(val[val.label == 0].text.tolist(), cfg.target_fpr)
    log.info("Ngưỡng mô hình phân loại: %.3f", supervised.threshold)

    # ---- 4-5. Đánh giá trên tập test ---------------------------------------
    test_reqs = to_requests(test)
    y = test.label.to_numpy()
    prof_scores = profile.scores(test_reqs)
    prof_pred = (prof_scores > profile.threshold).astype(int)
    sup_proba = supervised.predict_proba(test.text.tolist())
    sup_pred = (sup_proba > supervised.threshold).astype(int)
    # Kết hợp: gắn cờ nếu MỘT trong hai mô hình gắn cờ (ưu tiên không bỏ sót).
    combo_pred = np.maximum(prof_pred, sup_pred)

    results = {
        "profile_unsupervised": binary_report(y, prof_pred, prof_scores),
        "supervised_tfidf_logreg": binary_report(y, sup_pred, sup_proba),
        "combined": binary_report(y, combo_pred),
    }
    for name, r in results.items():
        log.info(format_report(name, r))

    # Ví dụ request bị bỏ sót để phân tích lỗi.
    missed = test[(y == 1) & (combo_pred == 0)].text.head(10).tolist()

    # ---- 6. Kiểm thử né tránh ----------------------------------------------
    inj_attacks = [r for r, lbl in zip(test_reqs, y) if lbl == 1 and is_injection_like(r)]
    evaded = [obfuscate_request(r, seed=i) for i, r in enumerate(inj_attacks)]
    evasion = {"n_injection_attacks": len(inj_attacks)}
    for name, before, after in (
        ("profile_unsupervised", profile.predict(inj_attacks), profile.predict(evaded)),
        (
            "supervised_tfidf_logreg",
            supervised.predict([r.to_text() for r in inj_attacks]),
            supervised.predict([r.to_text() for r in evaded]),
        ),
    ):
        evasion[name] = {"recall_before": float(before.mean()), "recall_after": float(after.mean())}
    log.info("Kiểm thử né tránh: %s", evasion)

    # ---- 7. Lưu kết quả -----------------------------------------------------
    joblib.dump(profile, paths.artifacts_dir / "http_profile.joblib")
    joblib.dump(supervised, paths.artifacts_dir / "http_supervised.joblib")

    example_text = next(t for t, lbl in zip(test.text, y) if lbl == 1 and "'" in t)
    examples = {
        "request": example_text,
        "profile_reasons": profile.raw_score(next(r for r in test_reqs if r.to_text() == example_text))[1],
        "supervised_top_ngrams": supervised.explain(example_text),
    }

    metrics = {
        "data": data_summary,
        "thresholds": {"profile": profile.threshold, "supervised": supervised.threshold},
        "test": results,
        "evasion": evasion,
        "missed_examples": missed,
        "explanation_example": examples,
        "runtime_s": round(time.time() - t0, 1),
    }
    (paths.reports_dir / "http_metrics.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")

    # Biểu đồ 1: so sánh các mô hình.
    names = {"profile_unsupervised": "Không giám sát", "supervised_tfidf_logreg": "Có giám sát", "combined": "Kết hợp"}
    plotting.grouped_bars(
        ["Precision", "Recall", "F1"],
        {names[k]: [results[k]["precision"], results[k]["recall"], results[k]["f1"]] for k in names},
        "Hiệu quả phát hiện request độc hại trên tập test (CSIC 2010)",
        "Tỷ lệ",
        paths.figures_dir / "http_model_comparison.png",
        ylim=(0.8, 1.02),
    )
    # Biểu đồ 2: phân bố điểm của mô hình không giám sát.
    plotting.score_histogram(
        prof_scores[y == 0], prof_scores[y == 1], profile.threshold,
        "Phân bố điểm bất thường: request bình thường và tấn công",
        "Điểm bất thường (mô hình hồ sơ)",
        paths.figures_dir / "http_score_distribution.png",
    )
    # Biểu đồ 3: kiểm thử né tránh.
    plotting.grouped_bars(
        ["Không giám sát", "Có giám sát"],
        {
            "Payload gốc": [evasion["profile_unsupervised"]["recall_before"], evasion["supervised_tfidf_logreg"]["recall_before"]],
            "Payload bị biến đổi": [evasion["profile_unsupervised"]["recall_after"], evasion["supervised_tfidf_logreg"]["recall_after"]],
        },
        f"Tỷ lệ phát hiện SQLi/XSS trước và sau khi biến đổi payload (n={len(inj_attacks)})",
        "Recall",
        paths.figures_dir / "http_evasion.png",
        ylim=(0, 1.1),
    )
    log.info("Hoàn tất sau %.1fs. Kết quả lưu tại %s", time.time() - t0, paths.reports_dir)


if __name__ == "__main__":
    main()
