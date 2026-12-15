"""
Chấm điểm rủi ro cho từng lượt đăng nhập.

Điểm cuối cùng = max(điểm luật, điểm mô hình):

1. Luật hành vi (``LoginRules``): ngưỡng rõ ràng, dễ giải thích với người
   dùng và quản trị viên, bắt tốt các kiểu đã biết (brute force, spraying,
   di chuyển bất khả thi). Các ngưỡng tính theo TÀI KHOẢN và theo DẢI IP,
   không chỉ theo một IP, để tránh chặn nhầm người dùng chung IP di động.

2. Isolation Forest (``LoginAnomalyModel``): học không giám sát trên dữ liệu
   chưa gán nhãn, bắt các tổ hợp bất thường mà luật không mô tả hết (ví dụ:
   thiết bị lạ + nhà mạng hosting + RTT cao + tỷ lệ sai toàn hệ thống tăng).
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from .http_detector import score_to_risk
from .login_features import FEATURE_COLUMNS

# ---------------------------------------------------------------------------
# 1. Luật hành vi
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RuleThresholds:
    """Ngưỡng của các luật. Là giá trị khởi điểm, cần chỉnh theo dữ liệu thật."""

    user_fails_15m: int = 8          # brute force vào một tài khoản (từ bất kỳ IP nào)
    ip_fail_users_15m: int = 5       # một IP nhập sai vào nhiều tài khoản trong 15 phút
    ip_fail_users_24h: int = 15      # một IP nhập sai vào nhiều tài khoản trong 1 ngày (chậm)
    subnet_fail_users_24h: int = 40  # một dải /24 nhập sai vào nhiều tài khoản (xoay IP trong dải)
    subnet_fail_ratio: float = 0.5   # ... và phần lớn tài khoản từ dải đó đều bị nhập sai
    ua_asn_users_1h: int = 15        # cùng UA + nhà mạng hosting xuất hiện ở nhiều tài khoản
    global_fail_rate: float = 0.25   # tỷ lệ sai toàn hệ thống (bình thường khoảng 6-8%)


_FLOAT_FEATURES = {"global_fail_rate_1h", "log_rtt", "subnet_fail_ratio_24h"}


class LoginRules:
    """Bộ luật hành vi, trả về (điểm, danh sách lý do)."""

    def __init__(self, t: RuleThresholds | None = None) -> None:
        self.t = t or RuleThresholds()

    def evaluate(self, f: dict) -> tuple[float, list[str]]:
        t = self.t
        # Ép các đặc trưng đếm về số nguyên để lý do hiển thị gọn ("12" thay vì "12.0").
        f = {k: (v if isinstance(v, float) and k in _FLOAT_FEATURES else int(v)) for k, v in f.items()}
        hits: list[tuple[float, str]] = []

        if f["user_fails_15m"] >= t.user_fails_15m:
            hits.append((85, f"Tài khoản bị nhập sai {f['user_fails_15m']} lần trong 15 phút (brute force)"))
        if f["ip_fail_users_15m"] >= t.ip_fail_users_15m:
            hits.append((85, f"IP đã nhập sai vào {f['ip_fail_users_15m']} tài khoản khác nhau trong 15 phút"))
        if f["ip_fail_users_24h"] >= t.ip_fail_users_24h:
            hits.append((80, f"IP đã nhập sai vào {f['ip_fail_users_24h']} tài khoản khác nhau trong 24 giờ"))
        if f["subnet_fail_users_24h"] >= t.subnet_fail_users_24h and f["subnet_fail_ratio_24h"] >= t.subnet_fail_ratio:
            hits.append((80, f"Dải IP /24 đã nhập sai vào {f['subnet_fail_users_24h']} tài khoản trong 24 giờ (password spraying)"))
        if f["impossible_travel"]:
            hits.append((80, "Di chuyển bất khả thi: vừa đăng nhập ở quốc gia khác cách đây dưới 3 giờ"))
        if f["is_hosting_asn"] and f["ua_asn_users_1h"] >= t.ua_asn_users_1h:
            hits.append((75, f"Cùng User-Agent từ mạng hosting xuất hiện ở {f['ua_asn_users_1h']} tài khoản/giờ (bot)"))
        if f["new_device"] and f["new_country"]:
            s = 70 if f["is_hosting_asn"] else 62
            hits.append((s, "Thiết bị mới và quốc gia mới so với lịch sử tài khoản"))
        if f["global_fail_rate_1h"] >= t.global_fail_rate and (f["is_hosting_asn"] or f["new_country"] or f["no_history"]):
            hits.append((65, f"Tỷ lệ đăng nhập sai toàn hệ thống {f['global_fail_rate_1h']:.0%}/giờ (nghi chiến dịch credential stuffing)"))
        if f["is_hosting_asn"] and not hits:
            hits.append((40, "Đăng nhập từ mạng datacenter/hosting"))

        if not hits:
            return 0.0, []
        hits.sort(key=lambda h: h[0], reverse=True)
        # Nhiều dấu hiệu cùng lúc thì cộng thêm, tối đa 100.
        score = min(100.0, hits[0][0] + 5 * (len(hits) - 1))
        return score, [msg for _, msg in hits]


# ---------------------------------------------------------------------------
# 2. Mô hình bất thường không giám sát
# ---------------------------------------------------------------------------


class LoginAnomalyModel:
    """Isolation Forest trên vector đặc trưng đăng nhập."""

    def __init__(self, n_estimators: int = 300, contamination="auto", seed: int = 42, quantile: float = 0.995):
        self.model = IsolationForest(
            n_estimators=n_estimators,
            contamination=contamination,
            random_state=seed,
            n_jobs=-1,
        )
        self.quantile = quantile          # phân vị dùng làm ngưỡng "bất thường"
        self.threshold: float = 0.0
        self.baseline_median: float = 0.0

    @staticmethod
    def _matrix(features: pd.DataFrame) -> np.ndarray:
        x = features[FEATURE_COLUMNS].astype(float).to_numpy()
        # Nén các đặc trưng đếm bằng log để giá trị rất lớn không lấn át.
        return np.log1p(np.clip(x, 0, None))

    def fit(self, features: pd.DataFrame) -> "LoginAnomalyModel":
        """Huấn luyện trên dữ liệu CHƯA gán nhãn của giai đoạn đầu."""
        x = self._matrix(features)
        self.model.fit(x)
        s = -self.model.score_samples(x)            # càng lớn càng bất thường
        self.baseline_median = float(np.median(s))
        self.threshold = float(np.quantile(s, self.quantile))
        return self

    def raw_scores(self, features: pd.DataFrame) -> np.ndarray:
        return -self.model.score_samples(self._matrix(features))

    def risk(self, features: pd.DataFrame) -> np.ndarray:
        """Điểm rủi ro 0-100: đúng ngưỡng -> 60 điểm."""
        s = self.raw_scores(features) - self.baseline_median
        thr = self.threshold - self.baseline_median
        return np.array([score_to_risk(max(v, 0.0), thr) for v in s])


# ---------------------------------------------------------------------------
# 3. Kết hợp
# ---------------------------------------------------------------------------


def combine(features: pd.DataFrame, rules: LoginRules, model: LoginAnomalyModel) -> pd.DataFrame:
    """Chấm điểm cả một DataFrame đặc trưng; trả về risk, rule_risk, ml_risk, reasons."""
    ml = model.risk(features)
    out = []
    for (_, f), ml_risk in zip(features.iterrows(), ml):
        rule_risk, reasons = rules.evaluate(f.to_dict())
        if ml_risk >= 60:
            reasons = reasons + [f"Mô hình Isolation Forest đánh giá bất thường (điểm {ml_risk:.0f})"]
        out.append(
            {
                "rule_risk": rule_risk,
                "ml_risk": float(ml_risk),
                "risk": max(rule_risk, float(ml_risk)),
                "reasons": reasons,
            }
        )
    return pd.DataFrame(out, index=features.index)
