"""
Dịch vụ chấm điểm rủi ro (Risk Engine) dạng REST API.

API Gateway (Kong, APISIX, Nginx...) gọi dịch vụ này trước khi chuyển request
vào backend, nhận lại điểm rủi ro + hành động + lý do, rồi thực thi hành động.

Các endpoint:
  GET  /health          kiểm tra dịch vụ còn sống
  POST /score/request   chấm điểm một request API
  POST /score/login     chấm điểm một lượt đăng nhập (có trạng thái theo thời gian)

Chạy thử:
  python -m apiguard.service            (cổng 8000)

Ví dụ:
  curl -X POST localhost:8000/score/request -H 'Content-Type: application/json' \\
       -d '{"method":"GET","path":"/tienda1/publico/anadir.jsp","query":"id=2&cantidad=1%27+OR+1%3D1--"}'
"""

from __future__ import annotations

import logging
import threading
from pathlib import Path

import joblib
import pandas as pd
from flask import Flask, jsonify, request

from .config import SETTINGS
from .http_data import HttpRequest
from .login_detector import LoginAnomalyModel, LoginRules
from .login_features import LoginFeatureExtractor
from .risk import decide

log = logging.getLogger(__name__)

REQUIRED_LOGIN_FIELDS = ("user_id", "ip", "country", "asn", "user_agent", "login_successful")


class RiskEngine:
    """Nạp mô hình đã huấn luyện và chấm điểm. Dùng chung cho Flask và cho test."""

    def __init__(self, artifacts_dir: Path) -> None:
        self.profile = joblib.load(artifacts_dir / "http_profile.joblib")
        self.supervised = joblib.load(artifacts_dir / "http_supervised.joblib")
        login_bundle = joblib.load(artifacts_dir / "login_model.joblib")
        self.login_model: LoginAnomalyModel = login_bundle["model"]
        self.login_rules = LoginRules(login_bundle["rules"])
        # Trạng thái hành vi đăng nhập được giữ trong bộ nhớ.
        # Khi chạy thật nên chuyển sang Redis để nhiều tiến trình dùng chung.
        self.extractor = LoginFeatureExtractor(SETTINGS.login.short_window_s, SETTINGS.login.long_window_s)
        self._lock = threading.Lock()

    # ---- request API --------------------------------------------------------
    def score_request(self, payload: dict) -> dict:
        req = HttpRequest(
            method=str(payload.get("method", "GET")).upper(),
            path=str(payload.get("path", "/")),
            query=str(payload.get("query", "")),
            body=str(payload.get("body", "")),
        )
        r1, why1 = self.profile.score(req)
        r2, why2 = self.supervised.score(req.to_text())
        decision = decide(max(r1, r2), why1 + why2)
        out = decision.to_dict()
        out["detail"] = {"profile_risk": round(r1, 1), "classifier_risk": round(r2, 1)}
        return out

    # ---- đăng nhập ----------------------------------------------------------
    def score_login(self, payload: dict) -> dict:
        missing = [f for f in REQUIRED_LOGIN_FIELDS if f not in payload]
        if missing:
            raise ValueError(f"Thiếu trường: {', '.join(missing)}")
        event = dict(payload)
        ts = payload.get("login_timestamp")
        event["login_timestamp"] = pd.Timestamp(ts) if ts else pd.Timestamp.now(tz="Asia/Ho_Chi_Minh")
        event["asn"] = int(event["asn"])
        event["user_id"] = int(event["user_id"])
        event.setdefault("rtt_ms", 0)

        with self._lock:
            feats = self.extractor.features(event)
            rule_risk, reasons = self.login_rules.evaluate(feats)
            ml_risk = float(self.login_model.risk(pd.DataFrame([feats]))[0])
            if ml_risk >= 60:
                reasons.append(f"Mô hình Isolation Forest đánh giá bất thường (điểm {ml_risk:.0f})")
            decision = decide(max(rule_risk, ml_risk), reasons)
            # Lượt bị chặn không được dùng để cập nhật hồ sơ thiết bị quen.
            event["_blocked"] = decision.action in ("block_temp", "block")
            self.extractor.update(event)

        out = decision.to_dict()
        out["detail"] = {"rule_risk": round(rule_risk, 1), "ml_risk": round(ml_risk, 1), "features": feats}
        return out


def create_app(artifacts_dir: Path | None = None) -> Flask:
    """Tạo ứng dụng Flask (dùng factory để dễ viết test)."""
    app = Flask(__name__)
    app.json.ensure_ascii = False  # trả tiếng Việt dễ đọc
    engine = RiskEngine(artifacts_dir or SETTINGS.paths.artifacts_dir)

    @app.get("/health")
    def health():
        return jsonify({"status": "ok"})

    @app.post("/score/request")
    def score_request():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or "path" not in payload:
            return jsonify({"error": "Cần JSON có trường 'path'"}), 400
        return jsonify(engine.score_request(payload))

    @app.post("/score/login")
    def score_login():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "Cần JSON"}), 400
        try:
            return jsonify(engine.score_login(payload))
        except (ValueError, TypeError) as exc:
            return jsonify({"error": str(exc)}), 400

    return app


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    # Chỉ lắng nghe localhost; khi triển khai thật đặt sau API Gateway và dùng WSGI server (gunicorn).
    create_app().run(host="127.0.0.1", port=8000)
