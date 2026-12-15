"""
Kiểm thử khả năng chống né tránh (evasion) của mô hình.

Kẻ tấn công thường biến đổi payload để qua mặt bộ lọc mà vẫn giữ nguyên tác
dụng, ví dụ với SQL Injection:
    ' OR 1=1 --              ->   ' oR/**/1=1/**/--
    <script>alert(1)</script> ->  <ScRiPt>aLeRt(1)</sCrIpT>
Mô-đun này áp dụng vài biến đổi phổ biến lên request tấn công trong tập
test, rồi đo xem tỷ lệ phát hiện giảm bao nhiêu. Đây là bước kiểm thử mà
nhiều nghiên cứu bỏ qua (NIST AI 100-2 E2025; ModSec-AdvLearn, 2025).

Lưu ý: các biến đổi ở đây chỉ dùng để kiểm thử mô hình phòng thủ trên dữ
liệu công khai, không nhằm tấn công hệ thống thật.
"""

from __future__ import annotations

import random
import re
from dataclasses import replace

from .http_data import HttpRequest

# Từ khóa SQL thường gặp trong payload tấn công.
_SQL_WORDS = re.compile(r"\b(select|union|from|where|or|and|drop|table|insert|like)\b", re.IGNORECASE)
# Từ khóa thường gặp trong payload XSS.
_XSS_WORDS = re.compile(r"(script|alert|onerror|onload|img|iframe|javascript)", re.IGNORECASE)


def _random_case(word: str, rng: random.Random) -> str:
    """Đổi hoa/thường ngẫu nhiên từng ký tự: SELECT -> sElEcT."""
    return "".join(c.upper() if rng.random() < 0.5 else c.lower() for c in word)


def obfuscate_value(value: str, rng: random.Random) -> str:
    """Biến đổi một giá trị tham số nhưng giữ nguyên ý nghĩa với cơ sở dữ liệu."""
    out = value
    if _SQL_WORDS.search(out) and "'" in out:
        out = _SQL_WORDS.sub(lambda m: _random_case(m.group(0), rng), out)
        out = out.replace(" ", "/**/")      # chú thích SQL thay cho khoảng trắng
    if _XSS_WORDS.search(out) and "<" in out:
        out = _XSS_WORDS.sub(lambda m: _random_case(m.group(0), rng), out)  # <ScRiPt>
    return out


def obfuscate_request(req: HttpRequest, seed: int = 0) -> HttpRequest:
    """Áp dụng biến đổi lên phần query và body của request (giữ nguyên path)."""
    from urllib.parse import parse_qsl, urlencode

    rng = random.Random(seed)

    def transform(part: str) -> str:
        if not part:
            return part
        pairs = parse_qsl(part, keep_blank_values=True, encoding="latin-1")
        return urlencode([(k, obfuscate_value(v, rng)) for k, v in pairs], encoding="latin-1")

    return replace(req, query=transform(req.query), body=transform(req.body))


def is_injection_like(req: HttpRequest) -> bool:
    """Request có dấu hiệu SQLi hoặc XSS (chỉ biến đổi những request này)."""
    text = req.to_text()
    sql = bool(_SQL_WORDS.search(text)) and "'" in text
    xss = bool(_XSS_WORDS.search(text)) and "<" in text
    return sql or xss
