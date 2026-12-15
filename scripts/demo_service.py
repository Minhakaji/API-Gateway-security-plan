"""
Demo dịch vụ chấm điểm: gửi vài request mẫu và in kết quả.

Không cần mở cổng mạng: dùng test client của Flask gọi thẳng vào ứng dụng.
Chạy:  python scripts/demo_service.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from apiguard.service import create_app  # noqa: E402

DEMO_REQUESTS = [
    ("Request bình thường",
     {"method": "GET", "path": "/tienda1/publico/anadir.jsp",
      "query": "id=2&nombre=Jam%F3n+Ib%E9rico&precio=85&cantidad=3&B1=A%F1adir+al+carrito"}),
    ("SQL Injection",
     {"method": "GET", "path": "/tienda1/publico/anadir.jsp",
      "query": "id=2&nombre=Jam%F3n&precio=85&cantidad=%27+OR+%271%27%3D%271&B1=A%F1adir"}),
    ("XSS",
     {"method": "POST", "path": "/tienda1/publico/registro.jsp",
      "body": "modo=registro&login=an&nombre=%3Cscript%3Ealert(1)%3C%2Fscript%3E"}),
    ("Tham số lạ (mass assignment)",
     {"method": "POST", "path": "/tienda1/publico/registro.jsp",
      "body": "modo=registro&login=an&role=admin"}),
]


def main() -> None:
    client = create_app(ROOT / "artifacts").test_client()
    results = []

    print("=== /score/request ===")
    for name, payload in DEMO_REQUESTS:
        r = client.post("/score/request", json=payload).get_json()
        results.append({"case": name, **{k: r[k] for k in ("risk", "action_vi", "reasons")}})
        print(f"\n[{name}] rủi ro={r['risk']} -> {r['action_vi']}")
        for reason in r["reasons"]:
            print("   -", reason)

    print("\n=== /score/login: brute force vào tài khoản 42 ===")
    login = {"user_id": 42, "ip": "167.99.10.20", "country": "US", "asn": 14061,
             "user_agent": "python-requests/2.31.0", "login_successful": False,
             "login_timestamp": "2026-12-01T02:00:00+07:00"}
    for i in range(1, 11):
        login["login_timestamp"] = f"2026-12-01T02:{i:02d}:00+07:00"
        r = client.post("/score/login", json=login).get_json()
        print(f"  lần thử {i:>2}: rủi ro={r['risk']:>3} -> {r['action_vi']}")
    results.append({"case": "Brute force (lần thử thứ 10)", "risk": r["risk"], "action_vi": r["action_vi"], "reasons": r["reasons"]})
    for reason in r["reasons"]:
        print("   -", reason)

    out = ROOT / "reports" / "demo_service_output.json"
    out.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nĐã lưu kết quả demo: {out}")


if __name__ == "__main__":
    main()
