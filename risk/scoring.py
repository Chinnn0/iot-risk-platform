# risk/scoring.py

"""
設備風險評分模組（0~100 分），設計成「類 CVSS」邏輯：

- 每一個弱點先對應到一個 0~10 的基礎分數：
  - 若有 cvss_base_score（例如未來從 CVE/NVD 匯入）→ 直接使用。
  - 沒有時，依 severity 使用預設分數：
        critical → 9.5
        high     → 8.0
        medium   → 5.0
        low      → 2.5

- 一台設備可能有多個弱點：
  - 以「最嚴重一條」作為基礎分數。
  - 其他弱點帶來少量加分（每條 +0.3，最多加 3 條）。

- 設備重要度（device_criticality）只做「微調」，避免分數被放大得太誇張：
  - high   → ×1.0
  - medium → ×0.9
  - low    → ×0.8

- 最後得到 0~10 分，乘以 10 → 0~100 分。
  對應的風險等級區間：
  - 0            → none
  - 0.1~39.9     → low
  - 40.0~69.9    → medium
  - 70.0~100.0   → high
"""

from typing import Any, Dict, List

# 類 CVSS 的預設基礎分數（0~10）
SEVERITY_BASE_SCORE: Dict[str, float] = {
    "critical": 9.5,
    "high": 8.0,
    "medium": 5.0,
    "low": 2.5,
}

# 設備重要度微調因子
CRITICALITY_FACTOR: Dict[str, float] = {
    "high": 1.0,
    "medium": 0.9,
    "low": 0.8,
}

# 每多一個弱點額外加分（最多加 3 次）
EXTRA_PER_VULN: float = 0.3
EXTRA_VULN_CAP: int = 3


def _get_severity(v: Any) -> str:
    """從 ORM 物件或 dict 取出 severity，並正規化為 critical/high/medium/low。"""
    sev_raw = None
    if hasattr(v, "severity"):
        sev_raw = getattr(v, "severity", None)
    elif isinstance(v, dict):
        sev_raw = v.get("severity")

    sev = (sev_raw or "medium").lower()
    if sev not in ("critical", "high", "medium", "low"):
        sev = "medium"
    return sev


def _get_cvss_base(v: Any) -> float | None:
    """
    若物件上有 cvss_base_score，就優先取用；
    沒有就回傳 None。
    """
    val = None
    if hasattr(v, "cvss_base_score"):
        val = getattr(v, "cvss_base_score", None)
    elif isinstance(v, dict):
        val = v.get("cvss_base_score")

    try:
        if val is None:
            return None
        f = float(val)
        if f < 0.0:
            return 0.0
        if f > 10.0:
            return 10.0
        return f
    except (TypeError, ValueError):
        return None


def compute_risk(device_criticality: str, vulns: List[Any]):
    """
    計算單一設備的風險分數。

    參數：
    - device_criticality: "high" / "medium" / "low"（其他值一律當 medium）
    - vulns: ORM 物件或 dict 的 list，每個元素至少要有 severity 欄位

    回傳：
    - risk_score: float，0~100
    - risk_level: str，"none" / "low" / "medium" / "high"
    - counts: dict，各嚴重度弱點數量
    """
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    per_vuln_scores: List[float] = []

    for v in vulns:
        sev = _get_severity(v)
        counts[sev] += 1

        # 若有 cvss_base_score，就優先用
        cvss_score = _get_cvss_base(v)
        if cvss_score is not None:
            base = cvss_score
        else:
            base = SEVERITY_BASE_SCORE.get(sev, SEVERITY_BASE_SCORE["medium"])

        per_vuln_scores.append(base)

    total_vulns = len(per_vuln_scores)

    # 沒有弱點 → 直接 0 分 none
    if total_vulns == 0:
        return 0.0, "none", counts

    # 最嚴重的那一條
    max_base_score = max(per_vuln_scores)

    # 其他弱點的「額外風險」
    extra_count = max(0, min(total_vulns - 1, EXTRA_VULN_CAP))
    extra_score = extra_count * EXTRA_PER_VULN

    # 設備重要度微調
    crit = (device_criticality or "medium").lower()
    crit_factor = CRITICALITY_FACTOR.get(crit, CRITICALITY_FACTOR["medium"])

    # 0~10 分
    score_10 = (max_base_score + extra_score) * crit_factor

    if score_10 < 0.0:
        score_10 = 0.0
    elif score_10 > 10.0:
        score_10 = 10.0

    # 0~100 分
    risk_score = round(score_10 * 10.0, 1)

    # 分級（區間與報告說明一致）
    if risk_score == 0:
        risk_level = "none"
    elif risk_score < 40.0:
        risk_level = "low"
    elif risk_score < 70.0:
        risk_level = "medium"
    else:
        risk_level = "high"

    return risk_score, risk_level, counts
