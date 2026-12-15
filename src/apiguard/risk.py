"""
Quy đổi điểm rủi ro (0-100) thành hành động.

Đây là "Decision Engine" trong kiến trúc: mô hình chỉ chấm điểm, còn việc
cho qua / thử thách / chặn được quyết định ở một chỗ duy nhất, để:
* đổi chính sách mà không phải huấn luyện lại mô hình;
* mọi quyết định đều nhất quán giữa mô-đun HTTP và mô-đun đăng nhập.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .config import SETTINGS, RiskConfig

# Mô tả tiếng Việt cho từng hành động (hiển thị trên dashboard / báo cáo).
ACTION_LABELS_VI = {
    "allow": "Cho qua",
    "monitor": "Theo dõi, làm chậm",
    "challenge": "Yêu cầu CAPTCHA/OTP",
    "block_temp": "Chặn tạm thời",
    "block": "Chặn và cảnh báo khẩn",
}


@dataclass
class Decision:
    """Kết quả cuối cùng trả về cho API Gateway."""

    risk: int                          # điểm rủi ro 0-100
    action: str                        # một trong các khóa của ACTION_LABELS_VI
    reasons: list[str] = field(default_factory=list)  # lý do (giải thích được)

    @property
    def action_vi(self) -> str:
        return ACTION_LABELS_VI.get(self.action, self.action)

    def to_dict(self) -> dict:
        return {
            "risk": self.risk,
            "action": self.action,
            "action_vi": self.action_vi,
            "reasons": self.reasons,
        }


def clamp_score(value: float) -> int:
    """Ép điểm về khoảng [0, 100] và làm tròn."""
    return int(round(min(100.0, max(0.0, float(value)))))


def action_for(risk: float, cfg: RiskConfig = SETTINGS.risk) -> str:
    """Trả về hành động tương ứng với điểm rủi ro.

    Duyệt bảng ngưỡng từ cao xuống thấp, gặp ngưỡng đầu tiên mà điểm
    vượt qua thì dừng.
    """
    score = clamp_score(risk)
    for threshold, action in reversed(cfg.levels):
        if score >= threshold:
            return action
    return cfg.levels[0][1]


def decide(risk: float, reasons: list[str] | None = None) -> Decision:
    """Tạo đối tượng ``Decision`` từ điểm rủi ro và danh sách lý do."""
    score = clamp_score(risk)
    return Decision(risk=score, action=action_for(score), reasons=list(reasons or []))
