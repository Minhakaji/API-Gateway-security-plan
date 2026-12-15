"""
Bộ sinh log đăng nhập mô phỏng, có cài sẵn các kịch bản tấn công.

VÌ SAO CẦN MÔ PHỎNG?
  Bộ dữ liệu công khai phù hợp nhất là "Login Data Set for Risk-Based
  Authentication" (Wiefling et al., ACM TOPS 2022; 33 triệu lượt đăng nhập,
  github.com/das-group/rba-dataset). Bản tải về nặng 1,1 GB và chính nhóm
  tác giả lưu ý dữ liệu là tổng hợp. Mô-đun này sinh dữ liệu CÙNG CẤU TRÚC
  CỘT với bộ RBA (ip, country, asn, user_agent, user_id, login_timestamp,
  rtt_ms, login_successful, is_attack_ip, is_account_takeover) để:
    * chạy thử toàn bộ pipeline ngay mà không cần dữ liệu thật;
    * có NHÃN CHÍNH XÁC cho từng kịch bản tấn công để đo hiệu quả;
    * khi có log thật của công ty (hoặc bộ RBA), chỉ cần đổi nguồn dữ liệu.

HÀNH VI BÌNH THƯỜNG được mô phỏng:
  * người dùng chủ yếu ở Việt Nam, dùng 1-2 thiết bị quen thuộc;
  * giờ đăng nhập tập trung buổi sáng và buổi tối;
  * thỉnh thoảng gõ sai mật khẩu rồi đăng nhập lại thành công;
  * mạng di động dùng chung IP (CGNAT): nhiều người dùng thật cùng một IP.
    Đây là nguyên nhân chính khiến rate limit theo IP chặn nhầm;
  * một số người dùng đi du lịch nước ngoài (đăng nhập hợp lệ từ nước lạ).

KỊCH BẢN TẤN CÔNG (cột ``attack_type``, ``campaign_id`` chỉ dùng để đánh giá,
KHÔNG được đưa vào mô hình):
  * brute_force   : một IP thử hàng trăm mật khẩu vào một tài khoản.
  * spraying      : một dải IP thử 1 mật khẩu phổ biến trên rất nhiều tài khoản.
  * stuffing      : hàng trăm IP proxy, mỗi IP chỉ thử vài lần, dùng mật khẩu
                    bị lộ. Đây là kiểu khó phát hiện nhất.
  * ato_targeted  : kẻ tấn công đã có mật khẩu đúng, đăng nhập từ nước ngoài
                    bằng thiết bị lạ (chiếm tài khoản).
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd

# ---------------------------------------------------------------------------
# Danh mục mạng (ASN) và thiết bị dùng để mô phỏng
# ---------------------------------------------------------------------------

# Nhà mạng dân dụng trong nước: (ASN, tiền tố IP mô phỏng, có phải di động/CGNAT)
RESIDENTIAL_VN = [
    (7552, "113.160", True),
    (45899, "14.161", False),
    (18403, "42.112", False),
]
# Nhà mạng dân dụng nước ngoài (người đi du lịch, hoặc proxy dân dụng của kẻ tấn công)
RESIDENTIAL_FOREIGN = [
    ("SG", 9506, "116.14"),
    ("JP", 2516, "106.73"),
    ("US", 7922, "73.15"),
    ("DE", 3320, "91.64"),
    ("KR", 4766, "121.134"),
]
# Nhà cung cấp hosting/datacenter (người dùng thật hiếm khi đăng nhập từ đây)
HOSTING = [
    ("US", 16509, "3.120"),
    ("US", 14061, "167.99"),
    ("DE", 24940, "95.216"),
    ("NL", 60781, "185.107"),
    ("RU", 49505, "193.38"),
]
HOSTING_ASNS = {asn for _, asn, _ in HOSTING}

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) Mobile/15E148",
    "Mozilla/5.0 (Linux; Android 14; SM-A546E) Chrome/131.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 13; Redmi Note 12) Chrome/130.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/133.0",
    "AppVN/5.2.1 (iOS 18.1; iPhone15,2)",
    "AppVN/5.2.1 (Android 14; SM-S918B)",
]
# User-Agent mà công cụ tấn công tự động hay dùng (giả trình duyệt cũ hoặc thư viện HTTP)
BOT_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/109.0 Safari/537.36",
    "python-requests/2.31.0",
    "Mozilla/5.0 (X11; Linux x86_64) Chrome/114.0 Safari/537.36",
]


@dataclass
class _User:
    user_id: int
    country: str
    asn: int
    prefix: str
    mobile: bool
    devices: list[str]
    rate: float          # số lần đăng nhập trung bình mỗi ngày
    travel_day: int      # ngày bắt đầu đi nước ngoài (-1 nếu không đi)


class LoginSimulator:
    """Sinh DataFrame log đăng nhập theo cấu trúc của bộ RBA dataset."""

    def __init__(self, n_users: int, n_days: int, start_date: str, seed: int = 42) -> None:
        self.n_users = n_users
        self.n_days = n_days
        self.start = pd.Timestamp(start_date, tz="Asia/Ho_Chi_Minh")
        self.rng = np.random.default_rng(seed)
        self.rows: list[dict] = []
        self.users = self._make_users()
        # Kho IP dùng chung của mạng di động (CGNAT): ít IP, nhiều người dùng.
        self.cgnat_pool = [f"113.160.{i // 250}.{i % 250 + 1}" for i in range(400)]

    # ---- tiện ích ngẫu nhiên ----------------------------------------------
    def _ip(self, prefix: str) -> str:
        a, b = self.rng.integers(0, 256, size=2)
        return f"{prefix}.{a}.{b}"

    def _ts(self, day: float, hour: float) -> pd.Timestamp:
        return self.start + pd.Timedelta(days=day, hours=hour)

    def _add(self, ts, user, ip, country, asn, ua, success, rtt, attack_type="none", campaign=None, ato=False):
        self.rows.append(
            {
                "login_timestamp": ts,
                "user_id": int(user),
                "ip": ip,
                "country": country,
                "asn": int(asn),
                "user_agent": ua,
                "rtt_ms": int(max(1, rtt)),
                "login_successful": bool(success),
                # Hai cột nhãn giống bộ RBA dataset
                "is_attack_ip": attack_type != "none",
                "is_account_takeover": bool(ato),
                # Cột chỉ dùng để đánh giá
                "attack_type": attack_type,
                "campaign_id": campaign,
            }
        )

    # ---- người dùng bình thường -------------------------------------------
    def _make_users(self) -> list[_User]:
        users = []
        for uid in range(1, self.n_users + 1):
            asn, prefix, mobile = RESIDENTIAL_VN[self.rng.choice(3, p=[0.5, 0.3, 0.2])]
            n_dev = 1 if self.rng.random() < 0.6 else 2
            devices = list(self.rng.choice(USER_AGENTS, size=n_dev, replace=False))
            rate = float(self.rng.lognormal(mean=-0.9, sigma=0.7))  # trung bình ~0,5 lần/ngày
            travel = int(self.rng.integers(0, self.n_days - 3)) if self.rng.random() < 0.03 else -1
            users.append(_User(uid, "VN", asn, prefix, mobile, devices, rate, travel))
        return users

    def _normal_traffic(self) -> None:
        """Lưu lượng đăng nhập của người dùng thật."""
        # Phân bố giờ trong ngày: đỉnh 8-11h và 19-23h.
        hour_w = np.array([1, 0.5, 0.3, 0.2, 0.2, 0.5, 1.5, 3, 5, 5, 4.5, 4, 3.5, 3, 3, 3, 3, 3.5, 4, 5, 6, 6, 5, 2.5])
        hour_p = hour_w / hour_w.sum()
        for u in self.users:
            for day in range(self.n_days):
                for _ in range(self.rng.poisson(u.rate)):
                    hour = self.rng.choice(24, p=hour_p) + self.rng.random()
                    traveling = u.travel_day >= 0 and u.travel_day <= day < u.travel_day + 4
                    if traveling:
                        country, asn, prefix = RESIDENTIAL_FOREIGN[u.user_id % len(RESIDENTIAL_FOREIGN)]
                        ip, rtt = self._ip(prefix), self.rng.normal(220, 40)
                    else:
                        country, asn, prefix = u.country, u.asn, u.prefix
                        ip = self.rng.choice(self.cgnat_pool) if u.mobile else self._ip(prefix)
                        rtt = self.rng.normal(45, 15)
                    ua = self.rng.choice(u.devices)
                    # Thỉnh thoảng thiết bị mới hợp lệ (mua điện thoại mới...)
                    if self.rng.random() < 0.01:
                        ua = self.rng.choice(USER_AGENTS)
                    ts = self._ts(day, hour)
                    # Gõ sai 1-2 lần rồi đăng nhập lại thành công
                    if self.rng.random() < 0.07:
                        for k in range(int(self.rng.integers(1, 3))):
                            self._add(ts, u.user_id, ip, country, asn, ua, False, rtt)
                            ts += pd.Timedelta(seconds=float(self.rng.integers(10, 90)))
                    self._add(ts, u.user_id, ip, country, asn, ua, True, rtt)

    # ---- các kịch bản tấn công ----------------------------------------------
    def _brute_force(self, campaign: str, day: float, hour: float, n_attempts: int, minutes: float) -> None:
        """Một IP thử liên tục nhiều mật khẩu vào một tài khoản."""
        victim = int(self.rng.integers(1, self.n_users + 1))
        country, asn, prefix = HOSTING[int(self.rng.integers(len(HOSTING)))]
        ip, ua = self._ip(prefix), BOT_USER_AGENTS[0]
        for i in range(n_attempts):
            ts = self._ts(day, hour) + pd.Timedelta(minutes=minutes * i / n_attempts)
            self._add(ts, victim, ip, country, asn, ua, False, self.rng.normal(60, 20), "brute_force", campaign)

    def _spraying(self, campaign: str, day: float, hour: float, n_targets: int, hours: float) -> None:
        """Vài IP trong cùng một dải /24 thử 1 mật khẩu phổ biến trên nhiều tài khoản."""
        country, asn, prefix = HOSTING[1]
        subnet = f"{prefix}.{int(self.rng.integers(0, 256))}"
        ips = [f"{subnet}.{i}" for i in self.rng.choice(254, size=4, replace=False) + 1]
        targets = self.rng.choice(np.arange(1, self.n_users + 1), size=n_targets, replace=False)
        for i, victim in enumerate(targets):
            ts = self._ts(day, hour) + pd.Timedelta(hours=hours * i / n_targets)
            ok = self.rng.random() < 0.004  # rất ít người dùng đặt đúng mật khẩu phổ biến đó
            self._add(ts, victim, ips[i % 4], country, asn, BOT_USER_AGENTS[2], ok,
                      self.rng.normal(90, 30), "spraying", campaign, ato=ok)

    def _stuffing(self, campaign: str, day: float, hours: float, n_ips: int) -> None:
        """Credential stuffing phân tán: nhiều IP proxy, mỗi IP chỉ vài lần thử."""
        start = self._ts(day, 0)
        for _ in range(n_ips):
            # Trộn hai loại proxy:
            #  * proxy datacenter + UA của công cụ tự động (dễ phát hiện hơn);
            #  * proxy dân dụng + UA của trình duyệt thật (khó phát hiện: giống
            #    hệt người dùng đi du lịch đăng nhập từ nước ngoài).
            if self.rng.random() < 0.5:
                country, asn, prefix = HOSTING[int(self.rng.integers(len(HOSTING)))]
                ua = BOT_USER_AGENTS[int(self.rng.integers(len(BOT_USER_AGENTS)))]
            else:
                country, asn, prefix = RESIDENTIAL_FOREIGN[int(self.rng.integers(len(RESIDENTIAL_FOREIGN)))]
                ua = str(self.rng.choice(USER_AGENTS))
            ip = self._ip(prefix)
            t = start + pd.Timedelta(hours=float(self.rng.uniform(0, hours)))
            for _ in range(int(self.rng.integers(2, 5))):
                victim = int(self.rng.integers(1, self.n_users + 1))
                ok = self.rng.random() < 0.015  # khoảng 1,5% cặp email/mật khẩu bị lộ còn dùng được
                self._add(t, victim, ip, country, asn, ua, ok, self.rng.normal(180, 60), "stuffing", campaign, ato=ok)
                t += pd.Timedelta(seconds=float(self.rng.integers(20, 240)))

    def _targeted_ato(self, campaign: str, day_from: int, day_to: int, n_victims: int) -> None:
        """Chiếm tài khoản có chủ đích: đã có mật khẩu, đăng nhập từ nước ngoài."""
        for v in self.rng.choice(np.arange(1, self.n_users + 1), size=n_victims, replace=False):
            country, asn, prefix = (HOSTING + RESIDENTIAL_FOREIGN[2:])[int(self.rng.integers(len(HOSTING) + 3))][:3]
            ip = self._ip(prefix)
            ua = self.rng.choice(USER_AGENTS)
            ts = self._ts(float(self.rng.integers(day_from, day_to)), float(self.rng.uniform(0, 24)))
            if self.rng.random() < 0.5:  # đôi khi gõ sai một lần trước
                self._add(ts, int(v), ip, country, asn, ua, False, self.rng.normal(200, 50), "ato_targeted", campaign)
                ts += pd.Timedelta(seconds=40)
            self._add(ts, int(v), ip, country, asn, ua, True, self.rng.normal(200, 50), "ato_targeted", campaign, ato=True)

    # ---- hàm chính ----------------------------------------------------------
    def generate(self) -> pd.DataFrame:
        """Sinh toàn bộ log, sắp xếp theo thời gian."""
        self._normal_traffic()
        # Lịch tấn công được thiết kế cho 28 ngày và tự co giãn theo n_days / n_users
        # (để test có thể chạy nhanh trên dữ liệu nhỏ).
        d = lambda x: int(x * self.n_days / 28)  # noqa: E731
        # Một chiến dịch nhỏ trong giai đoạn huấn luyện: dữ liệu thật luôn lẫn tấn công
        # chưa được phát hiện, mô hình không giám sát phải chịu được điều này.
        self._brute_force("C0-brute-force", day=d(5), hour=2.0, n_attempts=120, minutes=30)
        # Các chiến dịch trong giai đoạn đánh giá
        self._brute_force("C1-brute-force", day=d(16), hour=1.5, n_attempts=300, minutes=40)
        self._spraying("C2-spraying", day=d(18), hour=22.0, n_targets=min(1500, int(0.375 * self.n_users)), hours=10)
        self._stuffing("C3-stuffing", day=d(21), hours=48, n_ips=600)
        self._targeted_ato("C4-ato", day_from=d(15), day_to=self.n_days, n_victims=min(20, self.n_users // 10))

        df = pd.DataFrame(self.rows).sort_values("login_timestamp", kind="stable").reset_index(drop=True)
        df.insert(0, "event_id", np.arange(len(df)))
        return df
