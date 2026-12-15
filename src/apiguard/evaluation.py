"""
Các hàm đánh giá dùng chung.

Ngoài các chỉ số quen thuộc (precision, recall, F1, ROC-AUC), mô-đun này
luôn báo cáo thêm **số cảnh báo sai trên 1 triệu request bình thường**.
Lý do: tấn công chỉ chiếm phần rất nhỏ trong lưu lượng thật, nên một tỷ lệ
báo nhầm nghe có vẻ thấp (1%) vẫn có thể tạo ra hàng chục nghìn cảnh báo sai
mỗi ngày (lỗi "base rate fallacy" - Arp et al., 2022).
"""

from __future__ import annotations

import numpy as np
from sklearn.metrics import (
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)


def binary_report(y_true, y_pred, y_score=None) -> dict:
    """Tính bộ chỉ số cho bài toán nhị phân (1 = tấn công)."""
    y_true = np.asarray(y_true).astype(int)
    y_pred = np.asarray(y_pred).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    report = {
        "n_normal": int(tn + fp),
        "n_attack": int(tp + fn),
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "fpr": float(fpr),
        # Ước lượng số cảnh báo sai nếu hệ thống nhận 1 triệu request bình thường.
        "false_alarms_per_million": int(round(fpr * 1_000_000)),
    }
    if y_score is not None and len(set(y_true)) == 2:
        report["roc_auc"] = float(roc_auc_score(y_true, y_score))
    return report


def format_report(name: str, r: dict) -> str:
    """In gọn một báo cáo ra màn hình."""
    auc = f", AUC={r['roc_auc']:.3f}" if "roc_auc" in r else ""
    return (
        f"{name:<28} precision={r['precision']:.3f} recall={r['recall']:.3f} "
        f"F1={r['f1']:.3f} FPR={r['fpr']:.4f}{auc} "
        f"(~{r['false_alarms_per_million']:,} cảnh báo sai / 1 triệu request)"
    )
