"""
Gom các lượt đăng nhập bị gắn cờ thành SỰ CỐ và dựng dòng thời gian tấn công.

Vấn đề: một chiến dịch credential stuffing có thể tạo ra hàng nghìn cảnh báo
rời rạc. Quản trị viên không thể xem từng cảnh báo, nên cần gom chúng lại.

Cách làm: coi mỗi lượt bị gắn cờ là một đỉnh đồ thị. Hai lượt được nối với
nhau nếu chúng chung một "dấu vết" trong khoảng thời gian gần nhau:
  * cùng địa chỉ IP;
  * cùng dải IP /24;
  * cùng User-Agent + cùng nhà mạng (ASN);
  * cùng xảy ra trong một đợt tăng đột biến tỷ lệ đăng nhập sai toàn hệ
    thống. Đây là cách duy nhất nối được credential stuffing phân tán, vì
    mỗi IP proxy chỉ xuất hiện vài lần và không chung dấu vết nào khác.
Mỗi thành phần liên thông của đồ thị là một sự cố. Thuật toán dùng cấu trúc
Union-Find nên chạy gần tuyến tính theo số cảnh báo.

Với mỗi sự cố, hệ thống tổng hợp: thời gian bắt đầu/kết thúc, số IP, số tài
khoản bị nhắm, số lượt thành công (tài khoản có thể đã bị chiếm), loại tấn
công dự đoán, mức độ nghiêm trọng và hành động khuyến nghị.
"""

from __future__ import annotations

from collections import Counter

import pandas as pd

from .login_features import LoginFeatureExtractor


class _UnionFind:
    def __init__(self, n: int) -> None:
        self.parent = list(range(n))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]  # nén đường đi
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


def group_incidents(
    flagged: pd.DataFrame, max_gap_hours: float = 6.0, spike_rate: float = 0.25
) -> pd.Series:
    """Gán mã sự cố cho từng lượt bị gắn cờ.

    ``flagged`` cần các cột: login_timestamp, ip, user_agent, asn và (tùy chọn)
    global_fail_rate_1h. Lượt có tỷ lệ sai toàn hệ thống ≥ ``spike_rate`` được
    coi là thuộc cùng một đợt tấn công diện rộng.
    Hai lượt chung dấu vết chỉ được nối nếu cách nhau không quá ``max_gap_hours``
    (tránh nối hai chiến dịch khác nhau chỉ vì tình cờ chung UA phổ biến).
    """
    df = flagged.sort_values("login_timestamp")
    n = len(df)
    uf = _UnionFind(n)
    times = df["login_timestamp"].to_numpy()
    gap = pd.Timedelta(hours=max_gap_hours).to_timedelta64()

    keys = {
        "ip": df["ip"].to_numpy(),
        "subnet": df["ip"].map(LoginFeatureExtractor.subnet_of).to_numpy(),
        "ua_asn": (df["user_agent"] + "|" + df["asn"].astype(str)).to_numpy(),
    }
    if "global_fail_rate_1h" in df:
        # Khóa chung "spike" cho mọi lượt nằm trong đợt tăng đột biến; None = không nối.
        keys["spike"] = df["global_fail_rate_1h"].ge(spike_rate).map({True: "spike", False: None}).to_numpy()
    for values in keys.values():
        last_seen: dict[str, int] = {}
        for i in range(n):
            k = values[i]
            if k is None:
                continue
            j = last_seen.get(k)
            if j is not None and times[i] - times[j] <= gap:
                uf.union(i, j)
            last_seen[k] = i

    roots = [uf.find(i) for i in range(n)]
    # Đánh số sự cố theo thứ tự thời gian xuất hiện.
    order: dict[int, str] = {}
    for r in roots:
        if r not in order:
            order[r] = f"INC-{len(order) + 1:04d}"
    return pd.Series([order[r] for r in roots], index=df.index, name="incident_id").reindex(flagged.index)


def classify(group: pd.DataFrame) -> str:
    """Dự đoán loại tấn công từ hình dạng của sự cố (heuristic, giải thích được)."""
    n_events = len(group)
    n_users = group["user_id"].nunique()
    n_ips = group["ip"].nunique()
    # Tỷ trọng của dải /24 xuất hiện nhiều nhất (spraying tập trung vào một dải).
    top_subnet_share = group["ip"].map(LoginFeatureExtractor.subnet_of).value_counts(normalize=True).iloc[0]
    if n_users <= 2 and n_events >= 20:
        return "Brute force"
    if n_users >= 20 and top_subnet_share >= 0.8:
        return "Password spraying"
    if n_users >= 20 and n_ips >= 20:
        return "Credential stuffing phân tán"
    if suspicious_successes(group).any():
        return "Nghi chiếm tài khoản"
    return "Hành vi bất thường"


def suspicious_successes(group: pd.DataFrame) -> pd.Series:
    """Các lượt đăng nhập THÀNH CÔNG có dấu hiệu là của kẻ tấn công.

    Một lượt thành công trong sự cố chưa chắc là tài khoản bị chiếm: ví dụ chủ
    tài khoản bị brute force vẫn đăng nhập bình thường từ máy của mình. Chỉ
    tính là đáng ngờ khi:
      * IP đó cũng có lượt nhập sai trong cùng sự cố (nguồn tấn công); hoặc
      * đăng nhập từ thiết bị mới VÀ quốc gia mới so với lịch sử tài khoản.
    """
    ok = group["login_successful"].astype(bool)
    attacker_ips = set(group.loc[~ok, "ip"])
    from_attacker_ip = group["ip"].isin(attacker_ips)
    new_footprint = (
        group["new_device"].astype(bool) & group["new_country"].astype(bool)
        if {"new_device", "new_country"} <= set(group.columns)
        else pd.Series(False, index=group.index)
    )
    return ok & (from_attacker_ip | new_footprint)


def severity(group: pd.DataFrame) -> str:
    """Mức độ: Khẩn nếu nghi có tài khoản đã bị chiếm, Cao nếu quy mô lớn."""
    if suspicious_successes(group).any():
        return "Khẩn"
    if group["user_id"].nunique() >= 20 or len(group) >= 100:
        return "Cao"
    return "Trung bình"


RECOMMENDATION = {
    "Brute force": "Chặn tạm IP nguồn; bật CAPTCHA cho tài khoản bị nhắm; thông báo chủ tài khoản.",
    "Password spraying": "Chặn tạm dải IP; yêu cầu CAPTCHA cho dải mạng hosting; rà soát chính sách mật khẩu yếu.",
    "Credential stuffing phân tán": "Bật CAPTCHA toàn trang đăng nhập; buộc đổi mật khẩu các tài khoản đăng nhập thành công; kiểm tra mật khẩu bị lộ.",
    "Nghi chiếm tài khoản": "Thu hồi phiên đăng nhập; yêu cầu xác thực OTP; liên hệ chủ tài khoản qua kênh đã xác minh.",
    "Hành vi bất thường": "Theo dõi thêm; xác minh với người dùng nếu lặp lại.",
}


def summarize(events: pd.DataFrame) -> pd.DataFrame:
    """Bảng tóm tắt sự cố. ``events`` là các lượt bị gắn cờ, đã có cột incident_id."""
    rows = []
    for inc_id, g in events.groupby("incident_id"):
        kind = classify(g)
        rows.append(
            {
                "incident_id": inc_id,
                "start": g["login_timestamp"].min(),
                "end": g["login_timestamp"].max(),
                "duration_h": round((g["login_timestamp"].max() - g["login_timestamp"].min()).total_seconds() / 3600, 1),
                "n_events": len(g),
                "n_ips": g["ip"].nunique(),
                "n_target_accounts": g["user_id"].nunique(),
                "n_success": int(g["login_successful"].sum()),
                "n_suspicious_success": int(suspicious_successes(g).sum()),
                "countries": ", ".join(c for c, _ in Counter(g["country"]).most_common(3)),
                "top_reason": Counter(r for rs in g["reasons"] for r in rs[:1]).most_common(1)[0][0] if len(g) else "",
                "predicted_type": kind,
                "severity": severity(g),
                "recommendation": RECOMMENDATION[kind],
                "max_risk": int(g["risk"].max()),
            }
        )
    out = pd.DataFrame(rows)
    if out.empty:
        return out
    rank = {"Khẩn": 0, "Cao": 1, "Trung bình": 2}
    return out.sort_values(["severity", "n_events"], key=lambda s: s.map(rank) if s.name == "severity" else -s).reset_index(drop=True)


def hourly_timeline(events: pd.DataFrame, incident_ids: list[str]) -> dict[str, list[tuple]]:
    """Số lượt bị gắn cờ theo từng giờ cho các sự cố được chọn (để vẽ dòng thời gian)."""
    out = {}
    for inc in incident_ids:
        g = events[events["incident_id"] == inc]
        counts = g.set_index("login_timestamp").resample("1h").size()
        out[inc] = list(zip(counts.index.tz_localize(None), counts.values))
    return out
