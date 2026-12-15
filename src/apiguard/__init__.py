"""
APIGuard-ML: bộ công cụ thử nghiệm (POC) phát hiện và ngăn chặn tấn công
vào API và trang đăng nhập bằng Machine Learning và phân tích hành vi.

Gồm hai mô-đun chính:

* ``http_*``  : phát hiện request API/HTTP độc hại (SQLi, XSS, tham số lạ...).
* ``login_*`` : chấm điểm rủi ro cho từng lượt đăng nhập (brute force,
  password spraying, credential stuffing, chiếm tài khoản).

Kết quả của hai mô-đun được quy về cùng một thang điểm rủi ro 0-100 và một
bảng hành động chung (xem ``risk.py``), sau đó được gom thành sự cố
(xem ``incidents.py``) để quản trị viên theo dõi quá trình tấn công.
"""

__version__ = "0.1.0"
