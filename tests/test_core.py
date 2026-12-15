"""
Kiểm thử tự động cho các thành phần cốt lõi.

Chạy:  python -m pytest -q
Các test dùng dữ liệu nhỏ tự tạo nên chạy nhanh và không cần bộ CSIC.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from apiguard.http_data import HttpRequest, parse_raw_request  # noqa: E402
from apiguard.http_detector import ProfileAnomalyDetector, SupervisedHttpDetector  # noqa: E402
from apiguard.incidents import group_incidents  # noqa: E402
from apiguard.login_detector import LoginRules  # noqa: E402
from apiguard.login_features import LoginFeatureExtractor  # noqa: E402
from apiguard.login_simulator import LoginSimulator  # noqa: E402
from apiguard.risk import action_for, decide  # noqa: E402

# ---------------------------------------------------------------------------
# risk.py
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "risk,action",
    [(0, "allow"), (29, "allow"), (30, "monitor"), (60, "challenge"), (80, "block_temp"), (95, "block"), (150, "block")],
)
def test_action_mapping(risk, action):
    assert action_for(risk) == action


def test_decide_clamps_and_keeps_reasons():
    d = decide(-5, ["x"])
    assert d.risk == 0 and d.action == "allow" and d.reasons == ["x"]


# ---------------------------------------------------------------------------
# http_data.py / http_detector.py
# ---------------------------------------------------------------------------

RAW_POST = """POST http://localhost:8080/shop/login.jsp HTTP/1.1
User-Agent: Mozilla/5.0
Content-Type: application/x-www-form-urlencoded
Content-Length: 30

user=an&pwd=%27+OR+1%3D1--
"""


def test_parse_raw_request_extracts_body_and_decodes():
    req = parse_raw_request(RAW_POST)
    assert req.method == "POST" and req.path == "/shop/login.jsp"
    assert ("pwd", "' OR 1=1--") in req.params
    assert "' OR 1=1--" in req.to_text()


def _normal_requests() -> list[HttpRequest]:
    return [HttpRequest("GET", "/shop/item.jsp", f"id={i}&qty={i % 5 + 1}", "") for i in range(200)]


def test_profile_detector_flags_injection_but_not_normal():
    det = ProfileAnomalyDetector().fit(_normal_requests())
    det.calibrate(_normal_requests()[:50], target_fpr=0.01)
    ok = HttpRequest("GET", "/shop/item.jsp", "id=7&qty=2", "")
    bad = HttpRequest("GET", "/shop/item.jsp", "id=7&qty=2%27+OR+%271%27%3D%271", "")
    unknown_param = HttpRequest("GET", "/shop/item.jsp", "id=7&debug=1", "")
    assert det.predict([ok])[0] == 0
    assert det.predict([bad])[0] == 1
    risk, reasons = det.score(unknown_param)
    assert risk >= 60 and any("Tham số lạ" in r for r in reasons)


def test_supervised_detector_learns_and_explains():
    normal = [f"GET /shop/item.jsp id={i}&qty={i % 5}" for i in range(100)]
    attack = [f"GET /shop/item.jsp id={i}&qty=' or 1=1--" for i in range(100)]
    det = SupervisedHttpDetector(max_features=2000).fit(normal + attack, [0] * 100 + [1] * 100)
    assert det.predict(["GET /shop/item.jsp id=5&qty=' or 1=1--"])[0] == 1
    assert det.predict(["GET /shop/item.jsp id=5&qty=3"])[0] == 0
    assert det.explain("GET /shop/item.jsp id=5&qty=' or 1=1--")  # có cụm ký tự giải thích


# ---------------------------------------------------------------------------
# login_features.py: không được nhìn trước tương lai
# ---------------------------------------------------------------------------


def _event(ts, user, ip, ok, ua="UA1", country="VN", asn=7552):
    return {
        "login_timestamp": pd.Timestamp(ts, tz="Asia/Ho_Chi_Minh"),
        "user_id": user, "ip": ip, "user_agent": ua, "country": country,
        "asn": asn, "login_successful": ok, "rtt_ms": 40,
    }


def test_features_use_only_past_events():
    ext = LoginFeatureExtractor()
    e1 = _event("2026-11-01 10:00", 1, "1.1.1.1", False)
    f1 = ext.features(e1)
    assert f1["ip_fails_15m"] == 0 and f1["user_fails_15m"] == 0  # chưa có lịch sử
    ext.update(e1)
    f2 = ext.features(_event("2026-11-01 10:01", 1, "1.1.1.1", True))
    assert f2["ip_fails_15m"] == 1 and f2["user_fails_15m"] == 1


def test_new_device_and_impossible_travel():
    ext = LoginFeatureExtractor()
    ext.update(_event("2026-11-01 10:00", 7, "1.1.1.1", True))
    f = ext.features(_event("2026-11-01 11:00", 7, "9.9.9.9", True, ua="UA-NEW", country="DE", asn=3320))
    assert f["new_device"] == 1 and f["new_country"] == 1 and f["impossible_travel"] == 1


def test_shared_mobile_ip_is_not_spraying():
    """Nhiều người dùng thật chung một dải IP, phần lớn đăng nhập thành công -> không bị coi là spraying."""
    ext = LoginFeatureExtractor()
    for u in range(100):
        ext.update(_event("2026-11-01 09:00", u, f"113.160.0.{u % 50}", ok=(u % 10 != 0)))
    f = ext.features(_event("2026-11-01 09:30", 999, "113.160.0.1", True))
    score, _ = LoginRules().evaluate(f)
    assert score < 60


def test_spraying_is_flagged():
    ext = LoginFeatureExtractor()
    for u in range(60):
        ext.update(_event("2026-11-01 01:00", u, f"167.99.5.{u % 4}", False, ua="bot", asn=14061))
    f = ext.features(_event("2026-11-01 01:30", 500, "167.99.5.1", False, ua="bot", asn=14061))
    score, reasons = LoginRules().evaluate(f)
    assert score >= 80 and any("spraying" in r for r in reasons)


# ---------------------------------------------------------------------------
# login_simulator.py & incidents.py
# ---------------------------------------------------------------------------


def test_simulator_is_deterministic_and_labeled():
    a = LoginSimulator(200, 20, "2026-11-01", seed=1).generate()
    b = LoginSimulator(200, 20, "2026-11-01", seed=1).generate()
    pd.testing.assert_frame_equal(a, b)
    assert {"brute_force", "spraying", "stuffing", "ato_targeted"} <= set(a.attack_type)
    assert a.login_timestamp.is_monotonic_increasing


def test_incident_grouping_links_same_ip():
    df = pd.DataFrame(
        [_event("2026-11-01 01:00", 1, "5.5.5.5", False), _event("2026-11-01 01:05", 2, "5.5.5.5", False),
         _event("2026-11-05 01:00", 3, "8.8.4.4", False, ua="other", asn=1)]
    )
    ids = group_incidents(df)
    assert ids.iloc[0] == ids.iloc[1] != ids.iloc[2]


# ---------------------------------------------------------------------------
# service.py (chỉ chạy khi đã có mô hình huấn luyện)
# ---------------------------------------------------------------------------

ARTIFACTS = ROOT / "artifacts"


@pytest.mark.skipif(not (ARTIFACTS / "login_model.joblib").exists(), reason="Chưa chạy pipeline huấn luyện")
def test_service_endpoints():
    from apiguard.service import create_app

    client = create_app(ARTIFACTS).test_client()
    assert client.get("/health").get_json()["status"] == "ok"

    bad = client.post("/score/request", json={"method": "GET", "path": "/tienda1/publico/anadir.jsp",
                                               "query": "id=2&cantidad=1%27+OR+1%3D1--"}).get_json()
    assert bad["action"] in ("challenge", "block_temp", "block") and bad["reasons"]

    assert client.post("/score/request", json={}).status_code == 400
    assert client.post("/score/login", json={"user_id": 1}).status_code == 400

    login = {"user_id": 1, "ip": "1.2.3.4", "country": "VN", "asn": 7552, "user_agent": "UA", "login_successful": False}
    for _ in range(10):
        r = client.post("/score/login", json=login).get_json()
    assert r["action"] in ("block_temp", "block")  # brute force bị chặn


def test_read_csic_file_crlf(tmp_path):
    """File CSIC gốc dùng xuống dòng kiểu Windows (CRLF): body vẫn phải đọc đúng."""
    from apiguard.http_data import read_csic_file

    f = tmp_path / "crlf.txt"
    f.write_bytes((RAW_POST + "\n" + RAW_POST).replace("\n", "\r\n").encode("latin-1"))
    df = read_csic_file(f, 1)
    assert len(df) == 2 and "' OR 1=1--" in df.text.iloc[0]


def test_load_csic_order_is_deterministic(tmp_path):
    """Thứ tự sau khi loại trùng không phụ thuộc thứ tự đọc file (tái lập giữa các máy)."""
    from apiguard.http_data import load_csic

    reqs = [RAW_POST.replace("user=an", f"user=u{i}") for i in range(5)]
    (tmp_path / "n.txt").write_text("\n".join(reqs), encoding="latin-1")
    (tmp_path / "a.txt").write_text("\n".join(reversed(reqs[:2])), encoding="latin-1")
    df1 = load_csic(tmp_path, "n.txt", "a.txt")
    (tmp_path / "n.txt").write_text("\n".join(reversed(reqs)), encoding="latin-1")
    df2 = load_csic(tmp_path, "n.txt", "a.txt")
    assert df1.text.tolist() == df2.text.tolist()


# ---------------------------------------------------------------------------
# scripts/monitor_incidents.py
# ---------------------------------------------------------------------------

INCIDENT_COLUMNS = [
    "incident_id", "severity", "predicted_type", "n_events", "n_ips", "n_target_accounts",
    "n_suspicious_success", "top_reason", "recommendation",
]


def _incident_row(incident_id: str, severity: str) -> dict:
    return {
        "incident_id": incident_id, "severity": severity, "predicted_type": "Brute force",
        "n_events": 10, "n_ips": 1, "n_target_accounts": 1, "n_suspicious_success": 0,
        "top_reason": "lý do", "recommendation": "khuyến nghị",
    }


def test_monitor_only_alerts_new_incidents_above_threshold(tmp_path, monkeypatch):
    import monitor_incidents as mon
    from apiguard.config import MonitorConfig, Paths

    paths = Paths(reports_dir=tmp_path)
    cfg = MonitorConfig(alert_severities=("Khẩn",), webhook_url=None)

    incidents = pd.DataFrame([
        _incident_row("INC-0001", "Khẩn"),
        _incident_row("INC-0002", "Trung bình"),
    ], columns=INCIDENT_COLUMNS)
    incidents.to_csv(tmp_path / "incidents.csv", index=False)

    n_alerts = mon.check_once(cfg, paths)
    assert n_alerts == 1  # chỉ sự cố "Khẩn" mới được cảnh báo
    log_text = (tmp_path / mon.ALERT_LOG_FILE).read_text(encoding="utf-8")
    assert "INC-0001" in log_text and "INC-0002" not in log_text

    # Chạy lại với cùng file: cả hai sự cố đã được xét ở lần trước nên không báo lại.
    n_alerts_again = mon.check_once(cfg, paths)
    assert n_alerts_again == 0
    assert mon.load_seen_ids(tmp_path / mon.STATE_FILE) == {"INC-0001", "INC-0002"}


def test_monitor_handles_missing_incidents_file(tmp_path):
    import monitor_incidents as mon
    from apiguard.config import MonitorConfig, Paths

    assert mon.check_once(MonitorConfig(), Paths(reports_dir=tmp_path)) == 0
