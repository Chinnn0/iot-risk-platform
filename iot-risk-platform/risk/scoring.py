# risk/scoring.py
"""
IoT 裝置風險評分模型（5×5 風險矩陣版）

設計目標：
- 讓風險分數更貼近「標準風險評估流程」，
  以 Likelihood(可能性) × Impact(影響) 的 5×5 風險矩陣計算 1~25 的風險值，
  再正規化為 0~100 分。
- 掃描模組只需要提供「弱點嚴重度與數量」，
  真正的風險評估可以在風險分析 / 設備風險總攬等功能使用同一套公式。

核心公式：
    L = clamp(1, 5, S + N_score + C_offset)
    I = clamp(1, 5, I_base)
    R = L * I  (1 ~ 25)
    risk_score = round(R / 25 * 100, 1)
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


# ---- 嚴重度與重要度對應表 ----

# 將各種寫法統一映射到 4 個等級
_SEVERITY_NORMALIZE_MAP = {
    "critical": "critical",
    "crit": "critical",
    "c": "critical",

    "high": "high",
    "h": "high",

    "medium": "medium",
    "med": "medium",
    "m": "medium",

    "low": "low",
    "l": "low",

    "info": "low",
    "informational": "low",
}

# 嚴重度到分數 S (1~5)
_SEVERITY_TO_SCORE = {
    "none": 1,
    "low": 2,
    "medium": 3,
    "high": 4,
    "critical": 5,
}

# 裝置重要度 → 影響基準 I_base (1~5)
_CRITICALITY_TO_IMPACT = {
    "low": 2,
    "medium": 3,
    "high": 4,
    "critical": 5,
}

# 控制強度 → C_offset
#   strong / good: -1
#   normal       :  0
#   weak         : +1
_CONTROL_STRENGTH_OFFSET = {
    "strong": -1,
    "good": -1,
    "normal": 0,
    "weak": 1,
}


def _clamp(val: float, lo: float, hi: float) -> float:
    if val < lo:
        return lo
    if val > hi:
        return hi
    return val


def _get_severity(v: Any) -> str:
    """
    從 Vulnerability / dict 物件中取出 severity，並正規化為
    "critical"/"high"/"medium"/"low" 四種之一。
    """
    raw: Optional[str]
    if isinstance(v, dict):
        raw = v.get("severity")  # type: ignore[assignment]
    else:
        raw = getattr(v, "severity", None)

    if not raw:
        return "medium"

    s = str(raw).strip().lower()
    norm = _SEVERITY_NORMALIZE_MAP.get(s)
    if norm:
        return norm

    # 若完全不認得，就 fallback 到 medium
    if s in ("none", "n"):
        return "low"
    return "medium"


def _severity_counts(vulns: List[Any]) -> Dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for v in vulns:
        sev = _get_severity(v)
        if sev not in counts:
            sev = "medium"
        counts[sev] += 1
    return counts


def compute_device_risk_score(
    device_criticality: Optional[str],
    vulns: List[Any],
    control_strength: str = "weak",
) -> Tuple[float, str, Dict[str, int]]:
    """
    以「設備」為單位計算風險分數。

    參數：
        device_criticality : 裝置重要度（"low"/"medium"/"high"/"critical"）
        vulns              : 該設備某次掃描的弱點列表
        control_strength   : 現有控制強度（"weak"/"normal"/"good"/"strong"）

    輸出：
        (risk_score_0_100, risk_level, severity_counts)

    計算步驟：
      1. 根據所有弱點計算：
         - severity_counts：各等級弱點數
         - S：最高嚴重度對應的 1~5 分
         - N_score：依弱點總數給 0/1/2 分
      2. 根據 control_strength 取得 C_offset（-1/0/+1），
         Likelihood L = clamp(1,5, S + N_score + C_offset)
      3. 根據裝置重要度 device_criticality 映射 I_base，
         Impact I = clamp(1,5, I_base)
      4. 風險值 R = L * I (1~25)；再正規化為 0~100 分。
      5. 依 R 分段成 none / low / medium / high。
    """
    # 1) 若完全沒有弱點，直接回傳 0 分
    if not vulns:
        return 0.0, "none", {"critical": 0, "high": 0, "medium": 0, "low": 0}

    # 2) 弱點嚴重度統計與 S
    severity_counts = _severity_counts(vulns)

    # 找出最高嚴重度
    highest_sev_score = 1  # 預設 none -> 1
    for sev, cnt in severity_counts.items():
        if cnt <= 0:
            continue
        score = _SEVERITY_TO_SCORE.get(sev, 3)
        if score > highest_sev_score:
            highest_sev_score = score
    S = highest_sev_score

    # 3) 弱點總數對 Likelihood 的加權 N_score
    total_vulns = sum(severity_counts.values())
    if total_vulns <= 2:
        N_score = 0
    elif total_vulns <= 5:
        N_score = 1
    else:
        N_score = 2

    # 4) 控制強度 offset
    c_key = (control_strength or "weak").strip().lower()
    C_offset = _CONTROL_STRENGTH_OFFSET.get(c_key, 0)

    # Likelihood 1~5
    L_raw = S + N_score + C_offset
    L = _clamp(L_raw, 1, 5)

    # 5) Impact：僅由裝置重要度決定（之後若要加「資料敏感度」可以在這裡加額外偏移）
    crit_key = (device_criticality or "medium").strip().lower()
    I_base = _CRITICALITY_TO_IMPACT.get(crit_key, 3)
    I = _clamp(I_base, 1, 5)

    # 6) 風險值 R 與正規化分數
    R = L * I  # 1~25
    risk_score = round(R / 25.0 * 100.0, 1)

    # 7) 風險等級分段
    if R <= 0:
        level = "none"
    elif R <= 3:
        level = "none"
    elif R <= 8:
        level = "low"
    elif R <= 16:
        level = "medium"
    else:
        level = "high"

    return risk_score, level, severity_counts


def compute_risk(
    device_criticality: str,
    vulns: List[Any],
    *,
    category_overrides: Optional[Dict[str, float]] = None,  # 保留參數相容性，實作中未使用
) -> Tuple[float, str, Dict[str, int]]:
    """
    舊版介面的相容函式。

    目前直接呼叫 compute_device_risk_score，並假設 control_strength="weak"，
    主要給掃描流程或舊程式碼沿用，避免大量修改。
    """
    return compute_device_risk_score(device_criticality, vulns, control_strength="weak")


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
