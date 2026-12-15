"""
Đọc và chuẩn bị bộ dữ liệu HTTP CSIC 2010.

Nguồn: Spanish National Research Council (CSIC). Bộ dữ liệu gồm các request
HTTP gửi tới một ứng dụng thương mại điện tử, được gán nhãn bình thường /
bất thường (SQL Injection, XSS, CRLF injection, tràn bộ đệm, tham số lạ...).

File gốc là text thuần: mỗi request gồm dòng đầu (METHOD URL HTTP/1.1),
các dòng header, một dòng trống, rồi body (với POST/PUT).

Các bước xử lý quan trọng:
1. Tách từng request và lấy method, path, query, body.
2. Giải mã URL (%27 -> ') để mô hình thấy được payload thật.
3. **Loại trùng lặp**: CSIC có rất nhiều request giống hệt nhau. Nếu không
   loại trùng, cùng một request có thể nằm ở cả tập train và test, làm kết
   quả đẹp giả tạo (lỗi "data snooping" - Arp et al., 2022).
4. Bỏ header: cookie JSESSIONID là ngẫu nhiên, Host luôn giống nhau, nên
   header không mang thông tin về tấn công mà chỉ gây nhiễu.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, unquote_plus, urlsplit

import numpy as np
import pandas as pd

log = logging.getLogger(__name__)

# Một request mới bắt đầu bằng METHOD + khoảng trắng + "http".
_REQUEST_START = re.compile(r"\n(?=(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) http)")

LABEL_NORMAL = 0
LABEL_ATTACK = 1


@dataclass
class HttpRequest:
    """Một request HTTP đã được tách các thành phần."""

    method: str
    path: str
    query: str
    body: str

    @property
    def params(self) -> list[tuple[str, str]]:
        """Danh sách (tên tham số, giá trị) đã giải mã, từ cả query và body."""
        out: list[tuple[str, str]] = []
        for part in (self.query, self.body):
            if part:
                out.extend(parse_qsl(part, keep_blank_values=True, encoding="latin-1"))
        return out

    def to_text(self) -> str:
        """Chuỗi đại diện cho request, dùng làm đầu vào cho mô hình văn bản.

        Ví dụ: ``GET /tienda1/publico/anadir.jsp id=2&cantidad=' OR 1=1``
        """
        payload = "&".join(p for p in (self.query, self.body) if p)
        decoded = unquote_plus(payload, encoding="latin-1")
        return f"{self.method} {self.path} {decoded}".strip()


def parse_raw_request(block: str) -> HttpRequest | None:
    """Tách một khối text thành ``HttpRequest``. Trả về None nếu khối hỏng."""
    lines = block.strip("\n").split("\n")
    if not lines or not lines[0].strip():
        return None
    first = lines[0].split()
    if len(first) < 2:
        return None
    method, url = first[0], first[1]
    parts = urlsplit(url)

    # Body nằm sau dòng trống đầu tiên (nếu có).
    body = ""
    if "" in lines:
        idx = lines.index("")
        body = "\n".join(l for l in lines[idx + 1 :] if l.strip()).strip()

    return HttpRequest(method=method.upper(), path=parts.path, query=parts.query, body=body)


def read_csic_file(path: Path, label: int) -> pd.DataFrame:
    """Đọc một file CSIC gốc thành DataFrame.

    Cột trả về: method, path, query, body, text, label.
    """
    raw = Path(path).read_text(encoding="latin-1")
    blocks = [b for b in _REQUEST_START.split(raw) if b.strip()]
    rows = []
    for block in blocks:
        req = parse_raw_request(block)
        if req is None:
            continue
        rows.append(
            {
                "method": req.method,
                "path": req.path,
                "query": req.query,
                "body": req.body,
                "text": req.to_text(),
                "label": label,
            }
        )
    df = pd.DataFrame(rows)
    log.info("Đọc %s: %d request", Path(path).name, len(df))
    return df


def load_csic(raw_dir: Path, normal_file: str, anomalous_file: str, return_counts: bool = False):
    """Đọc cả hai file, gộp lại và loại trùng.

    Nếu cùng một nội dung request xuất hiện với cả hai nhãn (hiếm), giữ nhãn
    "tấn công" để không bỏ sót.
    """
    normal = read_csic_file(raw_dir / normal_file, LABEL_NORMAL)
    attack = read_csic_file(raw_dir / anomalous_file, LABEL_ATTACK)
    df = pd.concat([normal, attack], ignore_index=True)

    before = len(df)
    # Sắp xếp ỔN ĐỊNH theo (nhãn, nội dung) trước khi loại trùng và chia tập.
    # Nếu dùng thuật toán sắp xếp mặc định (không ổn định), thứ tự các dòng có thể
    # khác nhau giữa các phiên bản numpy/pandas, làm tập test khác nhau giữa các máy
    # và kết quả không tái lập được.
    df = (
        df.sort_values(["label", "text"], ascending=[False, True], kind="stable")  # nhãn tấn công trước
        .drop_duplicates(subset=["text"], keep="first")
        .reset_index(drop=True)
    )
    log.info("Loại trùng: %d -> %d request duy nhất", before, len(df))
    if return_counts:
        return df, {"normal_raw": len(normal), "attack_raw": len(attack)}
    return df


def split_dataset(
    df: pd.DataFrame, train_ratio: float, val_ratio: float, seed: int
) -> dict[str, pd.DataFrame]:
    """Chia train / val / test, giữ nguyên tỷ lệ nhãn trong từng tập (stratified).

    Vì đã loại trùng ở bước trước nên không có request nào xuất hiện ở hai tập.
    """
    rng = np.random.default_rng(seed)
    parts: dict[str, list[pd.DataFrame]] = {"train": [], "val": [], "test": []}
    for _, group in df.groupby("label"):
        idx = rng.permutation(len(group))
        n_train = int(len(group) * train_ratio)
        n_val = int(len(group) * val_ratio)
        parts["train"].append(group.iloc[idx[:n_train]])
        parts["val"].append(group.iloc[idx[n_train : n_train + n_val]])
        parts["test"].append(group.iloc[idx[n_train + n_val :]])
    return {k: pd.concat(v).sample(frac=1, random_state=seed).reset_index(drop=True) for k, v in parts.items()}
