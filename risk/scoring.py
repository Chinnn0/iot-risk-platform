# risk/scoring.py

"""
風險/評分.py
------------

本模組實作一個簡易且可擴充的 IoT 裝置風險評分引擎。
每一項發現的弱點（``Finding``）都有一個 0 到 10 的基礎分數，
最終裝置分數取所有弱點中的最高基礎分並對其餘弱點增加少量加分。
此 0–10 的數值再換算為 0–100 的分數，並依設備重要度微調，
最後映射為「無風險／低風險／中風險／高風險」等級。

本評分演算法遵循以下規則：

* **單一弱點的基礎分數** – 優先從 ``CATEGORY_BASE_SCORE`` 查詢分類專用分數。
  此表定義了常見弱點類別的預設影響程度（例如 ``TELNET_OPEN`` 或 ``HTTP_NO_TLS``）。
  管理者可透過 ``schema.py`` 中的 ``RiskModel`` 表自訂或擴充此對照。
  若弱點包含來自 CVE 映射的 CVSS 分數，將優先採用。

* **未命中分類時回退到嚴重度** – 如果找不到類別專用分數，且沒有 CVSS，
  就依 ``SEVERITY_BASE_SCORE`` 中的嚴重度對應取得基礎分。

* **多重弱點** – 若一台設備有多個弱點，計算時先採用最高基礎分，
  再為每個額外弱點加上小幅加分（由 ``EXTRA_PER_VULN`` 定義），
  上限為 ``EXTRA_VULN_CAP`` 次。這兼顧修補最關鍵漏洞與總量風險。

* **重要度調整** – 裝置的重要度（``high``／``medium``／``low``）
  會透過 ``CRITICALITY_FACTOR`` 微幅調整整體分數，
  讓關鍵裝置的風險分更醒目，但又不致失衡。

* **分級映射** – 0–10 的數值乘以 10 得到 0–100 分，
  分數恰為 0 則風險等級為 ``none``，
  1–39 為 ``low``，40–69 為 ``medium``，
  70 以上為 ``high``。

本實作刻意保持單純且無副作用，
未來可擴充從 ``RiskModel`` 表動態載入設定或採用更複雜的加權。
"""

from typing import Any, Dict, List, Optional

# 各類 CVSS 的預設基線評分（0~10）
# 依嚴重程度劃分的預設基線評分。當未定義類別特定的基線評分，且未在診斷結果中提供 CVSS 基線評分時，將使用這些值。
# 調整這些數值以校準嚴重程度等級的相對權重。
SEVERITY_BASE_SCORE: Dict[str, float] = {
    "critical": 9.5,
    "high": 8.0,
    "medium": 5.0,
    "low": 2.5,
}

# 每個類別的預設基本分數。這些鍵對應於「尋找」物件的
# ``category`` 屬性，並對應到 0-10 的
# 嚴重性分數。管理員可以透過 RiskModel 表中的條目覆蓋或擴充這些預設值。此處未列出的類別將回退到基於嚴重性的評分。
CATEGORY_BASE_SCORE: Dict[str, float] = {
    # Protocol 配置錯誤
    "TELNET_OPEN": 9.0,
    "HIGH_RISK_PORT_GROUP_OPEN": 8.5,
    "FTP_ANONYMOUS_LOGIN": 8.5,
    "FTP_PLAINTEXT": 5.5,
    "SSH_WEAK_VERSION": 7.5,
    "SSH_SERVICE_DETECTED": 2.0,
    "HTTP_NO_TLS": 8.0,
    "HTTP_AND_HTTPS": 6.0,
    "HTTP_MISSING_SECURITY_HEADERS": 4.0,
    "HTTP_LOGIN_INTERFACE_DETECTED": 3.5,
    "HTTP_LOGIN_OVER_INSECURE_CHANNEL": 9.0,
    "HTTP_SENSITIVE_PATH_DISCOVERED": 5.5,
    "MQTT_NO_ENCRYPTION": 6.0,
    "MQTT_ANONYMOUS_ALLOWED": 8.0,
    "RTSP_OPEN": 5.0,
    "RTSP_NO_AUTH": 8.5,
    # Generic CVE; 實際評分使用提供的 CVSS 基準值
    "CVE": 0.0,
    # Generic services
    "SMTP_SERVICE_DETECTED": 2.0,
    "SMTP_PLAINTEXT": 4.5,
    "MYSQL_SERVICE_DETECTED": 4.0,
    "TOO_MANY_OPEN_PORTS": 5.0,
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


def compute_risk(
    device_criticality: str,
    vulns: List[Any],
    *,
    category_overrides: Optional[Dict[str, float]] = None,
) -> tuple[float, str, Dict[str, int]]:
    """
    計算單一裝置的風險分數。

    參數
    ----
    device_criticality : str
        「high」/「medium」/「low」之一，若傳入其他值則預設為「medium」。
    vulns : List[Any]
        一個可迭代的弱點物件列表（``Finding`` 或類字典），
        其屬性至少包含 ``severity``，可選 ``category`` 與 ``cvss_base_score``。
    category_overrides : Optional[Dict[str, float]]
        類別名稱對基礎分的覆寫表，可動態調整 ``CATEGORY_BASE_SCORE``
       （例如連接到 RiskModel 資料表）。

    回傳
    ----
    tuple
        回傳 ``(risk_score, risk_level, counts)``：
        ``risk_score`` 為 0–100 的浮點數，
        ``risk_level`` 為 ``none``/``low``/``medium``/``high`` 之一，
        ``counts`` 為依嚴重度統計的弱點數量字典。
    """
    # Normalise device criticality
    crit = (device_criticality or "medium").lower()
    crit_factor = CRITICALITY_FACTOR.get(crit, CRITICALITY_FACTOR["medium"])

    # Merge overrides with default category scores
    category_score_map: Dict[str, float] = dict(CATEGORY_BASE_SCORE)
    if category_overrides:
        category_score_map.update(category_overrides)

    # Tally counts and collect per‑finding scores
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    per_vuln_scores: List[float] = []

    for v in vulns:
        sev = _get_severity(v)
        counts[sev] += 1
        # 1) use CVSS base if present
        cvss_score = _get_cvss_base(v)
        if cvss_score is not None:
            base = cvss_score
        else:
            # 2) use category specific score if defined
            category = None
            if hasattr(v, "category"):
                category = getattr(v, "category", None)
            elif isinstance(v, dict):
                category = v.get("category")
            if category:
                base = category_score_map.get(category.upper() if isinstance(category, str) else category, None)
            else:
                base = None
            # 3) fallback to severity score
            if base is None:
                base = SEVERITY_BASE_SCORE.get(sev, SEVERITY_BASE_SCORE["medium"])
        per_vuln_scores.append(float(base))

    total_vulns = len(per_vuln_scores)
    # No vulnerabilities yields zero score
    if total_vulns == 0:
        return 0.0, "none", counts

    # Determine maximum individual base score
    max_base_score = max(per_vuln_scores)

    # Additional minor contribution for multiple findings
    extra_count = max(0, min(total_vulns - 1, EXTRA_VULN_CAP))
    extra_score = extra_count * EXTRA_PER_VULN

    # Combine and apply criticality factor
    score_10 = (max_base_score + extra_score) * crit_factor
    # Clamp score between 0 and 10
    score_10 = min(max(score_10, 0.0), 10.0)
    risk_score = round(score_10 * 10.0, 1)

    # Determine qualitative level
    if risk_score == 0:
        risk_level = "none"
    elif risk_score < 40.0:
        risk_level = "low"
    elif risk_score < 70.0:
        risk_level = "medium"
    else:
        risk_level = "high"
    return risk_score, risk_level, counts
