from typing import List, Dict, Tuple


def compute_risk(
    device_criticality: str,
    vulns: List[Dict],
) -> Tuple[float, str, Dict[str, int]]:
    """
    根據弱點清單 + 設備重要度，計算風險分數與等級。

    device_criticality: "high" / "medium" / "low"
    vulns: 每一筆至少要有 "severity" 欄位:
           "critical" / "high" / "medium" / "low"
    回傳: (risk_score, risk_level, severity_counts)

    評分邏輯說明（可以放進專題報告裡）：
    1. 每一個弱點先依嚴重度給 base 分數：
       critical = 40, high = 25, medium = 10, low = 3
    2. 將所有弱點分數加總，得到 base_score
    3. 依設備重要度加權：
       high: 1.5 倍, medium: 1.0 倍, low: 0.7 倍
    4. 最後分數上限為 100 分。
    5. 依照分數區間決定風險等級：
       80 以上: high
       50–79:   medium
       20–49:   low
       0–19:    none（或視為風險很低）
    """

    severity_weight = {
        "critical": 40,
        "high": 25,
        "medium": 10,
        "low": 3,
    }

    crit_weight = {
        "high": 1.5,
        "medium": 1.0,
        "low": 0.7,
    }
    weight = crit_weight.get(device_criticality, 1.0)

    base_score = 0.0
    counts: Dict[str, int] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }

    for v in vulns:
        sev = (v.get("severity") or "medium").lower()
        if sev not in counts:
            sev = "medium"

        counts[sev] += 1
        base_score += severity_weight.get(sev, 0)

    score = min(base_score * weight, 100.0)

    if score >= 80:
        level = "high"
    elif score >= 50:
        level = "medium"
    elif score >= 20:
        level = "low"
    else:
        level = "none"

    return score, level, counts
