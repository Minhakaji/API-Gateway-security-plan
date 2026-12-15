"""
Tính đặc trưng hành vi cho từng lượt đăng nhập, theo kiểu luồng (streaming).

NGUYÊN TẮC QUAN TRỌNG: mỗi đặc trưng chỉ dùng thông tin CÓ TRƯỚC thời điểm
đăng nhập. Không dùng kết quả của chính lượt đó, không dùng dữ liệu tương
lai. Nhờ vậy:
  * kết quả đánh giá phản ánh đúng khi chạy thật (tránh "data snooping");
  * cùng một class này được dùng cả khi huấn luyện lẫn trong dịch vụ chấm
    điểm thời gian thực (``service.py``), không có sai lệch giữa hai nơi.

Các nhóm đặc trưng:
  * Hồ sơ tài khoản : thiết bị / quốc gia / nhà mạng đã quen chưa, di chuyển
                       bất khả thi, số lần đăng nhập thành công trước đó.
  * Theo IP         : số lần thử, số lần sai, số tài khoản khác nhau bị nhập sai.
  * Theo dải /24    : số tài khoản bị nhập sai (bắt spraying xoay IP trong dải).
  * Theo tài khoản  : số lần sai gần đây (bắt brute force xoay IP).
  * Theo User-Agent : số tài khoản khác nhau dùng cùng UA + ASN (bắt bot).
  * Toàn hệ thống   : tỷ lệ đăng nhập sai trong 1 giờ (bắt stuffing phân tán).
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

from .login_simulator import HOSTING_ASNS

# Thứ tự cột đặc trưng đưa vào mô hình (cố định để mô hình không bị lệch cột).
FEATURE_COLUMNS = [
    "new_device",
    "new_country",
    "new_asn",
    "no_history",
    "impossible_travel",
    "is_hosting_asn",
    "log_rtt",
    "ip_attempts_15m",
    "ip_fails_15m",
    "ip_fail_users_15m",
    "ip_fail_users_24h",
    "subnet_fail_users_24h",
    "subnet_fail_ratio_24h",
    "user_fails_15m",
    "ua_asn_users_1h",
    "global_fail_rate_1h",
]


class _Window:
    """Cửa sổ trượt theo thời gian cho một khóa (một IP, một tài khoản...)."""

    __slots__ = ("events",)

    def __init__(self) -> None:
        self.events: deque[tuple[float, int, bool]] = deque()  # (thời điểm, user_id, thành công?)

    def prune(self, now: float, width: float) -> None:
        while self.events and self.events[0][0] < now - width:
            self.events.popleft()

    def count(self, now: float, width: float) -> int:
        return sum(1 for t, _, _ in self.events if t >= now - width)

    def fails(self, now: float, width: float) -> int:
        return sum(1 for t, _, ok in self.events if t >= now - width and not ok)

    def distinct_users(self, now: float, width: float) -> int:
        return len({u for t, u, _ in self.events if t >= now - width})

    def distinct_fail_users(self, now: float, width: float) -> int:
        """Số tài khoản KHÁC NHAU bị nhập sai trong cửa sổ.

        Đếm tài khoản bị nhập sai thay vì mọi tài khoản: người dùng thật dùng
        chung IP di động (CGNAT) phần lớn đăng nhập thành công, còn kẻ tấn
        công thử nhiều tài khoản thì phần lớn thất bại.
        """
        return len({u for t, u, ok in self.events if t >= now - width and not ok})


@dataclass
class _UserProfile:
    devices: set[str] = field(default_factory=set)
    countries: set[str] = field(default_factory=set)
    asns: set[int] = field(default_factory=set)
    n_success: int = 0
    last_success_ts: float | None = None
    last_success_country: str | None = None


class LoginFeatureExtractor:
    """Tính đặc trưng cho từng lượt đăng nhập và cập nhật trạng thái sau đó."""

    def __init__(self, short_window_s: int = 900, long_window_s: int = 86_400) -> None:
        self.short = short_window_s
        self.long = long_window_s
        self.profiles: dict[int, _UserProfile] = defaultdict(_UserProfile)
        self.by_ip: dict[str, _Window] = defaultdict(_Window)
        self.by_subnet: dict[str, _Window] = defaultdict(_Window)
        self.by_user: dict[int, _Window] = defaultdict(_Window)
        self.by_ua_asn: dict[tuple[str, int], _Window] = defaultdict(_Window)
        self.global_window = _Window()

    @staticmethod
    def subnet_of(ip: str) -> str:
        return ".".join(ip.split(".")[:3])

    # ---- tính đặc trưng (KHÔNG thay đổi trạng thái) -------------------------
    def features(self, event: dict) -> dict:
        now = event["login_timestamp"].timestamp()
        uid, ip, ua, asn, country = event["user_id"], event["ip"], event["user_agent"], event["asn"], event["country"]
        prof = self.profiles.get(uid) or _UserProfile()
        has_history = prof.n_success > 0

        # Di chuyển bất khả thi: lần thành công gần nhất ở nước khác, cách đây < 3 giờ.
        impossible = (
            has_history
            and prof.last_success_country is not None
            and prof.last_success_country != country
            and now - (prof.last_success_ts or 0) < 3 * 3600
        )

        ip_w, sub_w = self.by_ip.get(ip), self.by_subnet.get(self.subnet_of(ip))
        usr_w, ua_w = self.by_user.get(uid), self.by_ua_asn.get((ua, asn))
        gw = self.global_window
        g_count = gw.count(now, 3600)

        return {
            "new_device": int(has_history and ua not in prof.devices),
            "new_country": int(has_history and country not in prof.countries),
            "new_asn": int(has_history and asn not in prof.asns),
            "no_history": int(not has_history),
            "impossible_travel": int(impossible),
            "is_hosting_asn": int(asn in HOSTING_ASNS),
            "log_rtt": float(np.log1p(event.get("rtt_ms", 0))),
            "ip_attempts_15m": ip_w.count(now, self.short) if ip_w else 0,
            "ip_fails_15m": ip_w.fails(now, self.short) if ip_w else 0,
            "ip_fail_users_15m": ip_w.distinct_fail_users(now, self.short) if ip_w else 0,
            "ip_fail_users_24h": ip_w.distinct_fail_users(now, self.long) if ip_w else 0,
            "subnet_fail_users_24h": sub_w.distinct_fail_users(now, self.long) if sub_w else 0,
            # Tỷ lệ tài khoản bị nhập sai trên tổng số tài khoản của dải IP.
            # Dải IP di động dùng chung: tỷ lệ thấp (~5-10%, chỉ là gõ nhầm);
            # dải IP của kẻ spraying: gần 100%.
            "subnet_fail_ratio_24h": (
                sub_w.distinct_fail_users(now, self.long) / max(1, sub_w.distinct_users(now, self.long))
                if sub_w else 0.0
            ),
            "user_fails_15m": usr_w.fails(now, self.short) if usr_w else 0,
            "ua_asn_users_1h": ua_w.distinct_users(now, 3600) if ua_w else 0,
            "global_fail_rate_1h": (gw.fails(now, 3600) / g_count) if g_count >= 20 else 0.0,
        }

    # ---- cập nhật trạng thái SAU khi biết kết quả đăng nhập ----------------
    def update(self, event: dict) -> None:
        now = event["login_timestamp"].timestamp()
        uid, ip, ok = event["user_id"], event["ip"], bool(event["login_successful"])
        record = (now, uid, ok)
        for window, width in (
            (self.by_ip[ip], self.long),
            (self.by_subnet[self.subnet_of(ip)], self.long),
            (self.by_user[uid], self.short),
            (self.by_ua_asn[(event["user_agent"], event["asn"])], 3600),
            (self.global_window, 3600),
        ):
            window.events.append(record)
            window.prune(now, width)

        # Hồ sơ tài khoản chỉ học từ lượt THÀNH CÔNG và KHÔNG bị hệ thống chặn,
        # để kẻ tấn công không "dạy" được hệ thống rằng thiết bị của chúng là quen.
        if ok and not event.get("_blocked", False):
            prof = self.profiles[uid]
            prof.devices.add(event["user_agent"])
            prof.countries.add(event["country"])
            prof.asns.add(event["asn"])
            prof.n_success += 1
            prof.last_success_ts = now
            prof.last_success_country = event["country"]

    def transform(self, df: pd.DataFrame) -> pd.DataFrame:
        """Tính đặc trưng cho cả DataFrame (đã sắp xếp theo thời gian)."""
        rows = []
        for event in df.to_dict("records"):
            rows.append(self.features(event))
            self.update(event)
        return pd.DataFrame(rows, columns=FEATURE_COLUMNS, index=df.index)
