# risk/scoring.py
"""
IoT 裝置風險評分模型（新版）

設計重點：
- 解決「只看設備重要程度，高=80 / 中=60 / 低=40」這種過度離散的情況。
- 讓分數同時反映：
  1) 弱點的「平均嚴重度」與「最嚴重弱點」，
  2) 弱點「數量」，
  3) 設備「重要程度」，
  4) 目前「控制強度」（strong / good / normal / weak）。
- 仍然保留 Likelihood × Impact 的概念，但允許 L、I 為浮點數，
  讓 1~25 的風險值更平滑，再正規化為 0~100 分。

核心流程：
    1) 統計弱點嚴重度分布（critical / high / medium / low）
    2) 由弱點計算 Likelihood L  (1.0 ~ 5.0)
       - 考慮「平均嚴重度」、「最嚴重弱點」與「弱點數量」
       - 控制強度越弱，L 越高
    3) 由設備重要度 + 最嚴重弱點計算 Impact I (1.0 ~ 5.0)
    4) R = L × I   (1 ~ 25)
       risk_score = round(R / 25 * 100, 1)

risk_level 對應：
    score == 0        → "none"
    0   ~ <25         → "low"
    25  ~ <50         → "medium"
    50  ~ <75         → "high"
    75  ~ 100         → "critical"

這支模組主要提供三個函式：
    - compute_risk(device_criticality, vulns)
    - compute_device_risk_score(device_criticality, vulns, control_strength="weak")
    - compute_device_risk_score_legacy(...)   # 舊名稱相容
"""

from typing import List, Dict, Any, Optional, Tuple

import math

# 嚴重度順序與權重設定（1 ~ 4）
SEVERITY_ORDER = ["low", "medium", "high", "critical"]
SEVERITY_WEIGHT: Dict[str, float] = {
    "low": 1.0,
    "medium": 2.0,
    "high": 3.0,
    "critical": 4.0,
}

# 設備重要程度對應的「基礎 Impact」(1.5 ~ 4.5)
CRITICALITY_IMPACT: Dict[str, float] = {
    "low": 1.5,
    "medium": 2.5,
    "high": 3.5,
    "critical": 4.5,
}

# 控制強度對 Likelihood 的影響
CONTROL_OFFSET: Dict[str, float] = {
    "strong": -1.0,
    "good": -0.5,
    "normal": 0.0,
    "weak": 0.5,
    "none": 0.5,   # 當前沒有明確控制時，視為偏弱
}


# ---------------------------------------------------------------------------
# 小工具函式
# ---------------------------------------------------------------------------

def _clamp(value: float, minimum: float, maximum: float) -> float:
    """限制數值在指定範圍內。"""
    return max(minimum, min(maximum, value))


def _extract_severity(vuln: Any) -> str:
    """
    從 Vulnerability / Finding 物件中抽出嚴重度字串，並標準化為
    "critical" / "high" / "medium" / "low" 其中之一。

    - 若物件有 .severity 欄位，優先使用
    - 若無，且有 .cvss_base_score，依 CVSS 分數估一個 severity
    - 其他情況一律視為 "low"
    """
    sev = getattr(vuln, "severity", None) or ""
    sev = str(sev).lower().strip()
    if sev in SEVERITY_WEIGHT:
        return sev

    # 若 severity 欄位沒填，但有 CVSS 分數，就用 CVSS 來推估
    score = getattr(vuln, "cvss_base_score", None)
    if isinstance(score, (int, float)):
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        if score > 0:
            return "low"

    return "low"


def _count_severities(vulns: List[Any]) -> Dict[str, int]:
    """
    統計各嚴重度弱點數量，回傳 dict：
        {"critical": x, "high": y, "medium": z, "low": w}
    """
    counts: Dict[str, int] = {k: 0 for k in SEVERITY_ORDER}
    for v in vulns:
        if v is None:
            continue
        sev = _extract_severity(v)
        counts[sev] = counts.get(sev, 0) + 1
    return counts


# ---------------------------------------------------------------------------
# 核心計分邏輯
# ---------------------------------------------------------------------------

def compute_device_risk_score(
    device_criticality: Optional[str],
    vulns: List[Any],
    control_strength: str = "weak",
) -> Tuple[float, str, Dict[str, int]]:
    """
    計算「單一設備」在指定控制強度下的風險分數。

    參數：
        device_criticality : 裝置重要程度（"low" / "medium" / "high" / "critical" / None）
        vulns              : 弱點清單（可以是 ORM Vulnerability 或 dataclass Finding）
        control_strength   : 控制強度（"strong" / "good" / "normal" / "weak" / "none"）

    回傳：
        (risk_score, risk_level, severity_counts)

        - risk_score: 0.0 ~ 100.0
        - risk_level: "none" / "low" / "medium" / "high" / "critical"
        - severity_counts: 各嚴重度弱點數量 dict
    """
    vulns = vulns or []
    severity_counts = _count_severities(vulns)
    total_vulns = sum(severity_counts.values())

    # 沒有弱點 → 直接視為風險為 0
    if total_vulns == 0:
        return 0.0, "none", severity_counts

    # 1) 先把每個弱點轉成數值嚴重度（1~4），計算平均與最大值
    sev_values: List[float] = []
    for v in vulns:
        if v is None:
            continue
        sev_key = _extract_severity(v)
        sev_values.append(SEVERITY_WEIGHT[sev_key])

    avg_sev = sum(sev_values) / len(sev_values)
    max_sev = max(sev_values)

    # ----------------------------------------------------------------------
    # 2) 由弱點推算 Likelihood L
    # ----------------------------------------------------------------------
    # 2-1) 弱點數量影響（volume factor）
    if total_vulns <= 2:
        volume_factor = 0.0
    elif total_vulns <= 5:
        volume_factor = 0.5
    elif total_vulns <= 10:
        volume_factor = 1.0
    else:
        volume_factor = 1.5

    # 2-2) 由平均嚴重度 + 最嚴重弱點組合出一個基礎 L
    #      - 平均嚴重度佔 60%
    #      - 最嚴重弱點佔 40%
    base_L = 0.6 * avg_sev + 0.4 * max_sev + volume_factor

    # 2-3) 控制強度的補正（控制越弱，L 越高）
    cs = (control_strength or "weak").lower().strip()
    offset = CONTROL_OFFSET.get(cs, 0.0)

    L_raw = base_L + offset
    L = _clamp(L_raw, 1.0, 5.0)  # 允許是浮點數，避免全部擠在同一級

    # ----------------------------------------------------------------------
    # 3) 由設備重要度 + 最嚴重弱點推算 Impact I
    # ----------------------------------------------------------------------
    crit = (device_criticality or "").lower().strip()
    I_base = CRITICALITY_IMPACT.get(crit, 2.5)

    # 3-1) 依最嚴重弱點給予少量加成，避免 Impact 完全只看重要程度
    severity_bonus = 0.0
    if max_sev >= 4.0:          # 有 critical 弱點
        severity_bonus += 0.7
    elif max_sev >= 3.0:        # 有 high 弱點
        severity_bonus += 0.4
    elif max_sev >= 2.0:        # 至少有 medium
        severity_bonus += 0.2

    # 3-2) 弱點很多時再加一點點 Impact（最多 +0.3）
    if total_vulns > 10:
        severity_bonus += 0.3
    elif total_vulns > 5:
        severity_bonus += 0.1

    I_raw = I_base + severity_bonus
    I = _clamp(I_raw, 1.0, 5.0)

    # ----------------------------------------------------------------------
    # 4) 組合為 0~100 分的風險分數
    # ----------------------------------------------------------------------
    risk_index = L * I  # 1 ~ 25 之間（浮點）
    risk_score = round(risk_index / 25.0 * 100.0, 1)

    # 5) 依分數區間決定風險等級字串
    if risk_score <= 0:
        level = "none"
    elif risk_score < 25:
        level = "low"
    elif risk_score < 50:
        level = "medium"
    elif risk_score < 75:
        level = "high"
    else:
        level = "critical"

    return risk_score, level, severity_counts


def compute_risk(
    device_criticality: Optional[str],
    vulns: List[Any],
) -> Tuple[float, str, Dict[str, int]]:
    """
    給「掃描完成時」使用的簡化版介面。

    - 不另外指定控制強度，預設視為 "weak"
    - 回傳內容同 compute_device_risk_score()
    """
    return compute_device_risk_score(
        device_criticality=device_criticality,
        vulns=vulns,
        control_strength="weak",
    )


def compute_device_risk_score_legacy(
    device_criticality: Optional[str],
    vulns: List[Any],
    control_strength: str = "weak",
) -> Tuple[float, str, Dict[str, int]]:
    """
    舊名稱相容函式。

    目前程式碼已經統一使用 compute_device_risk_score()，
    但若有舊版本仍引用 compute_device_risk_score_legacy，
    仍然可以運作。
    """
    return compute_device_risk_score(device_criticality, vulns, control_strength)
