# risk_tebc.py
from pydantic import BaseModel


class TEBCEvaluateRequest(BaseModel):
    factor_t: int
    factor_e: int
    factor_b: int
    factor_c: int


class TEBCEvaluateResponse(BaseModel):
    index: int          # T+E+B+C 的總和
    level: str          # 「高風險 / 中風險 / 低風險」
    badge_class: str    # 前端使用的 badge class（badge-critical / badge-high / badge-success）
    box_class: str      # 右側卡片要套用的 class（risk-high / risk-medium / risk-low）
    text: str           # 建議文字說明


def evaluate_tebc(
    factor_t: int,
    factor_e: int,
    factor_b: int,
    factor_c: int,
) -> TEBCEvaluateResponse:
    """共用的 TEBC 評分邏輯：可以給 API、報告、其它模組重用。"""

    # 保險一點，強制 1~3
    t = max(1, min(3, factor_t))
    e = max(1, min(3, factor_e))
    b = max(1, min(3, factor_b))
    c = max(1, min(3, factor_c))

    index = t + e + b + c

    # 等級與文案，完全照你現在 risk.html 的規則
    if index >= 10:
        level = "高風險"
        badge_class = "badge-critical"
        text = "屬於需優先處理的高風險項目，建議儘速完成修補與風險控管。"
        box_class = "risk-high"
    elif index >= 7:
        level = "中風險"
        badge_class = "badge-high"
        text = "屬於建議修正的中風險，可排入近期維運或專案進行處理。"
        box_class = "risk-medium"
    else:
        level = "低風險"
        badge_class = "badge-success"
        text = "屬於可接受或延後處理的低風險，建議維持監控與定期檢視。"
        box_class = "risk-low"

    return TEBCEvaluateResponse(
        index=index,
        level=level,
        badge_class=badge_class,
        box_class=box_class,
        text=text,
    )
