# risk/cve_client.py
"""
負責與 NVD CVE API 溝通的簡易 client。

功能：
- search_cves(keyword, max_results=3): 回傳相關 CVE 清單（含 cve_id、描述、cvss_base）
- cvss_to_severity(score): 將 CVSS 分數轉成 critical/high/medium/low
"""

import os
from typing import List, Dict, Optional

import requests

# NVD 2.0 API 入口
NVD_API_URL = os.getenv(
    "NVD_API_URL",
    "https://services.nvd.nist.gov/rest/json/cves/2.0",
)

# 建議把 API Key 設成環境變數 NVD_API_KEY
NVD_API_KEY = os.getenv("NVD_API_KEY")
print("【DEBUG】NVD_API_KEY 是否有抓到？", bool(NVD_API_KEY))


def cvss_to_severity(score: Optional[float]) -> str:
    """
    將 CVSS 基礎分數轉成 severity 等級。
    這裡採用常見區間：
    - 9.0–10.0  → critical
    - 7.0–8.9   → high
    - 4.0–6.9   → medium
    - 0.1–3.9   → low
    - None 或 0 → medium（保守一點）
    """
    if score is None:
        return "medium"
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "medium"

    if s >= 9.0:
        return "critical"
    elif s >= 7.0:
        return "high"
    elif s >= 4.0:
        return "medium"
    elif s > 0:
        return "low"
    else:
        return "medium"


def search_cves(keyword: str, max_results: int = 3) -> List[Dict]:
    """
    用關鍵字在 NVD 搜尋 CVE。

    回傳格式範例：
    [
        {
            "cve_id": "CVE-2023-12345",
            "description": "xxxx",
            "cvss_base": 7.5,
        },
        ...
    ]

    若呼叫失敗或解析錯誤，會回傳空清單，不會讓主程式炸掉。
    """
    if not keyword:
        return []

    params = {
        "keywordSearch": keyword,
        "resultsPerPage": max_results,
    }

    headers = {}
    # 有 API Key 就帶上去，沒有就用匿名（可能有速率限制）
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY

    try:
        resp = requests.get(
            NVD_API_URL,
            headers=headers,
            params=params,
            timeout=10,
        )
        print("【DEBUG】NVD status =", resp.status_code, "message =", resp.headers.get("message"))
        resp.raise_for_status()
        data = resp.json()
    except Exception as e:
        print("【DEBUG】search_cves 呼叫 NVD API 失敗：", type(e).__name__, repr(e))
        return []

    results: List[Dict] = []

    for item in data.get("vulnerabilities", []):
        try:
            cve = item["cve"]
            cve_id = cve["id"]

            desc_list = cve.get("descriptions") or []
            if desc_list:
                description = desc_list[0].get("value") or ""
            else:
                description = ""

            metrics = cve.get("metrics") or {}
            cvss_base = None

            # 優先用 CVSS v3.1，再來 v3.0，最後 v2
            if "cvssMetricV31" in metrics:
                cvss_base = metrics["cvssMetricV31"][0]["cvssData"]["baseScore"]
            elif "cvssMetricV30" in metrics:
                cvss_base = metrics["cvssMetricV30"][0]["cvssData"]["baseScore"]
            elif "cvssMetricV2" in metrics:
                cvss_base = metrics["cvssMetricV2"][0]["cvssData"]["baseScore"]

            results.append(
                {
                    "cve_id": cve_id,
                    "description": description,
                    "cvss_base": float(cvss_base) if cvss_base is not None else None,
                }
            )
        except Exception:
            # 單筆壞掉沒關係，繼續下一筆
            continue

    return results
def search_cves_by_cpe(cpe: str, max_results: int = 10) -> List[Dict[str, Optional[float]]]:
    """
    用 CPE URI 向 NVD 查詢相關 CVE。
    cpe 例子：cpe:2.3:o:dlink:dir-850l_firmware:1.21:*:*:*:*:*:*:*
    """
    if not cpe:
        return []

    params = {
        "cpeName": cpe,
        "resultsPerPage": max_results,
    }
    if NVD_API_KEY:
        params["apiKey"] = NVD_API_KEY

    try:
        resp = requests.get(NVD_API_URL, params=params, timeout=20)
        resp.raise_for_status()
    except Exception as e:
        print(f"【DEBUG】search_cves_by_cpe 呼叫 NVD API 失敗：{e}")
        return []

    data = resp.json()
    results: List[Dict[str, Optional[float]]] = []

    for item in data.get("vulnerabilities", []):
        try:
            cve = item["cve"]
            cve_id = cve["id"]
            descs = cve.get("descriptions") or []
            description = descs[0]["value"] if descs else ""

            metrics = cve.get("metrics") or {}
            cvss_base = None
            if "cvssMetricV31" in metrics:
                cvss_base = metrics["cvssMetricV31"][0]["cvssData"]["baseScore"]
            elif "cvssMetricV30" in metrics:
                cvss_base = metrics["cvssMetricV30"][0]["cvssData"]["baseScore"]
            elif "cvssMetricV2" in metrics:
                cvss_base = metrics["cvssMetricV2"][0]["cvssData"]["baseScore"]

            results.append(
                {
                    "cve_id": cve_id,
                    "description": description,
                    "cvss_base": float(cvss_base) if cvss_base is not None else None,
                }
            )
        except Exception:
            continue

    return results
