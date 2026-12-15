"""
Mô hình phát hiện request HTTP/API độc hại.

Có hai mô hình bổ trợ nhau:

1. ``ProfileAnomalyDetector`` - KHÔNG GIÁM SÁT (chỉ học request bình thường).
   Dùng khi công ty chưa có dữ liệu tấn công được gán nhãn. Mô hình xây
   "hồ sơ" cho từng API: tham số nào hợp lệ, ký tự nào thường xuất hiện,
   độ dài bao nhiêu, các cụm 3 ký tự quen thuộc. Request lệch khỏi hồ sơ
   thì bị chấm điểm cao. Cách tiếp cận này kế thừa ý tưởng
   "anomaly detection of web-based attacks" (Kruegel & Vigna, 2003).

2. ``SupervisedHttpDetector`` - CÓ GIÁM SÁT.
   TF-IDF trên n-gram ký tự (2-5 ký tự) + Logistic Regression. Mô hình
   tuyến tính nên giải thích được: biết chính xác cụm ký tự nào (ví dụ
   "' or", "<scr") đã đẩy điểm lên.

Cả hai đều trả về điểm rủi ro 0-100 và danh sách lý do, để đưa vào
``risk.decide``.
"""

from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass, field

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

from .http_data import HttpRequest

# ---------------------------------------------------------------------------
# Hàm tiện ích
# ---------------------------------------------------------------------------


def _trigrams(value: str) -> set[str]:
    """Tập các cụm 3 ký tự liên tiếp của một chuỗi (chuỗi ngắn trả về chính nó)."""
    if len(value) < 3:
        return {value} if value else set()
    return {value[i : i + 3] for i in range(len(value) - 2)}


def _char_class(ch: str) -> str:
    """Gom ký tự thành nhóm để hồ sơ không quá chi tiết.

    Chữ cái và chữ số được gom chung (giá trị bình thường như tên, mã sản phẩm
    rất đa dạng); ký tự đặc biệt được giữ nguyên vì đó chính là dấu hiệu tấn
    công (' " < > ; -- ( ) ...).
    """
    if ch.isalpha():
        return "a"
    if ch.isdigit():
        return "9"
    if ch.isspace():
        return " "
    return ch


# Tên hiển thị cho các nhóm ký tự (dùng trong lý do giải thích).
_CLASS_NAMES = {"a": "[chữ cái]", "9": "[chữ số]", " ": "[khoảng trắng]"}


def score_to_risk(score: float, threshold: float) -> float:
    """Quy đổi điểm thô của mô hình về thang 0-100.

    Quy ước: đúng ngưỡng phát hiện -> 60 điểm (mức "yêu cầu CAPTCHA").
    Dưới ngưỡng tăng tuyến tính từ 0 tới 60; trên ngưỡng tăng tiếp tới 100
    khi điểm thô gấp đôi ngưỡng.
    """
    if threshold <= 0:
        return 100.0 if score > 0 else 0.0
    if score <= threshold:
        return 60.0 * score / threshold
    return min(100.0, 60.0 + 40.0 * (score - threshold) / threshold)


# ---------------------------------------------------------------------------
# 1. Mô hình không giám sát: hồ sơ tham số theo từng API
# ---------------------------------------------------------------------------


@dataclass
class _ParamProfile:
    """Hồ sơ của một tham số trên một API."""

    max_len: int = 0
    char_classes: set[str] = field(default_factory=set)
    trigrams: set[str] = field(default_factory=set)
    n_seen: int = 0

    def update(self, value: str) -> None:
        self.n_seen += 1
        self.max_len = max(self.max_len, len(value))
        self.char_classes.update(_char_class(c) for c in value)
        self.trigrams.update(_trigrams(value.lower()))


class ProfileAnomalyDetector:
    """Phát hiện request lệch khỏi hồ sơ hành vi bình thường của từng API.

    Điểm thô của một request = điểm lớn nhất trong các thành phần:
      * API (path) chưa từng thấy                       -> 1.0
      * tham số chưa từng thấy trên API đó               -> 1.0
      * giá trị chứa ký tự đặc biệt chưa từng thấy       -> 0.6 + 0.1 * số ký tự lạ
      * tỷ lệ cụm 3 ký tự mới trong giá trị (0..1)        -> nhân 0.5
      * giá trị dài hơn 1.5 lần độ dài lớn nhất đã thấy   -> 0.5
    """

    def __init__(self) -> None:
        self.paths: set[str] = set()
        self.profiles: dict[tuple[str, str], _ParamProfile] = defaultdict(_ParamProfile)
        self.threshold: float = 1.0

    # ---- huấn luyện -------------------------------------------------------
    def fit(self, requests: list[HttpRequest]) -> "ProfileAnomalyDetector":
        """Học hồ sơ từ các request BÌNH THƯỜNG."""
        for req in requests:
            self.paths.add(req.path)
            for name, value in req.params:
                self.profiles[(req.path, name)].update(value)
        # Chuyển về dict thường để không vô tình tạo hồ sơ mới khi chấm điểm.
        self.profiles = dict(self.profiles)
        return self

    def calibrate(self, normal_requests: list[HttpRequest], target_fpr: float) -> float:
        """Chọn ngưỡng trên tập request bình thường (validation).

        Ngưỡng = phân vị (1 - target_fpr) của điểm request bình thường, nghĩa
        là chấp nhận khoảng ``target_fpr`` request bình thường bị báo nhầm.
        """
        scores = np.array([self.raw_score(r)[0] for r in normal_requests])
        self.threshold = float(np.quantile(scores, 1 - target_fpr))
        # Tránh ngưỡng bằng 0 khi hầu hết request bình thường có điểm 0.
        self.threshold = max(self.threshold, 0.05)
        return self.threshold

    # ---- chấm điểm --------------------------------------------------------
    def raw_score(self, req: HttpRequest) -> tuple[float, list[str]]:
        """Trả về (điểm thô, danh sách lý do)."""
        findings: list[tuple[float, str]] = []

        if req.path not in self.paths:
            findings.append((1.0, f"API chưa từng thấy: {req.path}"))

        for name, value in req.params:
            prof = self.profiles.get((req.path, name))
            if prof is None:
                findings.append((1.0, f"Tham số lạ '{name}' trên {req.path}"))
                continue

            unseen = sorted({_char_class(c) for c in value} - prof.char_classes)
            if unseen:
                s = 0.6 + 0.1 * len(unseen)
                shown = " ".join(_CLASS_NAMES.get(c, c) for c in unseen)
                findings.append((s, f"Tham số '{name}' chứa ký tự chưa từng thấy: {shown}"))

            grams = _trigrams(value.lower())
            if grams:
                novel = len(grams - prof.trigrams) / len(grams)
                if novel > 0:
                    findings.append((0.5 * novel, f"Tham số '{name}' có {novel:.0%} cụm ký tự mới"))

            if prof.max_len and len(value) > 1.5 * prof.max_len:
                findings.append((0.5, f"Tham số '{name}' dài bất thường ({len(value)} ký tự, tối đa từng thấy {prof.max_len})"))

        if not findings:
            return 0.0, []
        findings.sort(key=lambda x: x[0], reverse=True)
        return findings[0][0], [msg for _, msg in findings[:3]]

    def score(self, req: HttpRequest) -> tuple[float, list[str]]:
        """Trả về (điểm rủi ro 0-100, lý do)."""
        raw, reasons = self.raw_score(req)
        return score_to_risk(raw, self.threshold), reasons

    def predict(self, requests: list[HttpRequest]) -> np.ndarray:
        """1 = nghi tấn công, 0 = bình thường."""
        return np.array([int(self.raw_score(r)[0] > self.threshold) for r in requests])

    def scores(self, requests: list[HttpRequest]) -> np.ndarray:
        """Điểm thô cho một loạt request (dùng để vẽ ROC)."""
        return np.array([self.raw_score(r)[0] for r in requests])


# ---------------------------------------------------------------------------
# 2. Mô hình có giám sát: TF-IDF n-gram ký tự + Logistic Regression
# ---------------------------------------------------------------------------


class SupervisedHttpDetector:
    """Phân loại request bình thường / tấn công từ nội dung văn bản."""

    def __init__(self, ngram_range=(2, 5), max_features=60_000, C=4.0, seed=42) -> None:
        self.pipeline = Pipeline(
            [
                (
                    "tfidf",
                    TfidfVectorizer(
                        analyzer="char",          # n-gram theo ký tự, bắt được ' or, <scr, ../
                        ngram_range=ngram_range,
                        max_features=max_features,
                        lowercase=True,
                        sublinear_tf=True,
                        min_df=2,                  # bỏ cụm chỉ xuất hiện 1 lần (nhiễu)
                        dtype=np.float32,
                    ),
                ),
                (
                    "clf",
                    LogisticRegression(
                        C=C,
                        max_iter=2000,
                        class_weight="balanced",  # cân bằng khi số mẫu hai lớp lệch nhau
                        random_state=seed,
                    ),
                ),
            ]
        )
        self.threshold: float = 0.5

    def fit(self, texts: list[str], labels: list[int]) -> "SupervisedHttpDetector":
        self.pipeline.fit(texts, labels)
        return self

    def calibrate(self, normal_texts: list[str], target_fpr: float) -> float:
        """Chọn ngưỡng xác suất sao cho tỷ lệ báo nhầm trên request bình thường ≤ target_fpr."""
        p = self.predict_proba(normal_texts)
        self.threshold = float(max(0.5, np.quantile(p, 1 - target_fpr)))
        return self.threshold

    def predict_proba(self, texts: list[str]) -> np.ndarray:
        """Xác suất là tấn công cho từng request."""
        return self.pipeline.predict_proba(texts)[:, 1]

    def predict(self, texts: list[str]) -> np.ndarray:
        return (self.predict_proba(texts) > self.threshold).astype(int)

    def explain(self, text: str, top_k: int = 5) -> list[tuple[str, float]]:
        """Liệt kê các cụm ký tự đóng góp nhiều nhất vào điểm "tấn công".

        Với mô hình tuyến tính: đóng góp = trọng số của cụm × giá trị TF-IDF.
        """
        tfidf: TfidfVectorizer = self.pipeline.named_steps["tfidf"]
        clf: LogisticRegression = self.pipeline.named_steps["clf"]
        x = tfidf.transform([text]).tocoo()
        names = tfidf.get_feature_names_out()
        contrib = [(names[j], float(v * clf.coef_[0, j])) for j, v in zip(x.col, x.data)]
        contrib = [c for c in contrib if c[1] > 0]
        contrib.sort(key=lambda c: c[1], reverse=True)

        # Bỏ các cụm con bị lặp (ví dụ đã có "' or" thì bỏ "' o").
        picked: list[tuple[str, float]] = []
        for gram, w in contrib:
            if any(gram in g for g, _ in picked):
                continue
            picked.append((gram, w))
            if len(picked) >= top_k:
                break
        return picked

    def score(self, text: str) -> tuple[float, list[str]]:
        """Trả về (điểm rủi ro 0-100, lý do)."""
        p = float(self.predict_proba([text])[0])
        # Dùng log-odds để quy đổi: đúng ngưỡng -> 60 điểm.
        logit = lambda q: math.log(max(q, 1e-6) / max(1 - q, 1e-6))
        raw, thr = logit(p) - logit(0.01), logit(self.threshold) - logit(0.01)
        risk = score_to_risk(max(raw, 0.0), thr)
        reasons = []
        if p > self.threshold:
            grams = ", ".join(f"'{g}'" for g, _ in self.explain(text, top_k=4))
            reasons.append(f"Mô hình phân loại: xác suất tấn công {p:.0%}; cụm ký tự đáng ngờ: {grams}")
        return risk, reasons
