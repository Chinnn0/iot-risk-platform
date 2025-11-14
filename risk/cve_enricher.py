# risk/cve_enricher.py
"""
把掃描出的弱點 findings 拿去對 CVE / NVD 做 enrichment。

流程：
1. 依弱點類型與協定產生 keyword
2. 先用 NVD API 搜尋相關 CVE（search_cves）
3. 查不到或失敗時，改用內建的 STATIC_CVE_MAP 當「示意案例」
4. 回傳一串 dict，給 app.py 寫入 Vulnerability（category="CVE"）

注意：這裡不會修改原本 TELNET_OPEN / MQTT_NO_ENCRYPTION 那些弱點，
而是「額外增加」一些與它相關的 CVE 弱點。
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .cve_client import search_cves, cvss_to_severity, search_cves_by_cpe


# 針對你目前有的幾種 IoT 弱點，先設計對應的關鍵字
CATEGORY_KEYWORDS = {
    "TELNET_OPEN": "telnet default password router",
    "HTTP_AND_HTTPS": "http admin interface cleartext login",
    "RTSP_OPEN": "rtsp unauthenticated ip camera video stream",
    "MQTT_NO_ENCRYPTION": "mqtt unauthenticated access iot",
    "MQTT_ANONYMOUS_ALLOWED": "mqtt anonymous access iot",
    "HTTP_MISSING_SECURITY_HEADERS": "http missing security headers clickjacking mime sniffing",
}


# 如果 NVD 查不到，就用這些「事先整理好的 CVE 範例」
# （這些 CVE 都是真實存在的，內容是代表性案例，方便你在報告裡引用）
STATIC_CVE_MAP: Dict[str, List[Dict[str, Any]]] = {
    "TELNET_OPEN": [
        {
            "cve_id": "CVE-2024-53937",
            "cvss_base": 8.8,
            "summary": "某些 WiFi 路由器預設啟用 Telnet，使用預設帳密，區網攻擊者可取得裝置最高權限。",
        },
        {
            "cve_id": "CVE-2024-53938",
            "cvss_base": 8.8,
            "summary": "路由器內建 Telnet 服務對區網開放，root 帳號無密碼即可登入，裝置可被完全接管。",
        },
    ],
    "MQTT_NO_ENCRYPTION": [
        {
            "cve_id": "CVE-2023-1748",
            "cvss_base": 8.8,
            "summary": "智慧家電使用硬編碼憑證連到 MQTT 伺服器，未妥善保護通道，攻擊者可攔截或控制裝置。",
        },
        {
            "cve_id": "CVE-2024-52285",
            "cvss_base": 7.5,
            "summary": "設備曝露多個 MQTT URL，缺乏適當存取控制，可能導致敏感資料外洩或被未授權存取。",
        },
    ],
    "MQTT_ANONYMOUS_ALLOWED": [
        {
            "cve_id": "CVE-2017-7651",
            "cvss_base": 7.5,
            "summary": "MQTT broker 在未驗證情況下接受惡意連線，可能導致資源耗盡或拒絕服務。",
        },
        {
            "cve_id": "CVE-2025-6074",
            "cvss_base": 7.5,
            "summary": "工控設備的 MQTT 設定介面缺乏妥善保護，未經授權者可存取或修改設定資料。",
        },
    ],
    "RTSP_OPEN": [
        {
            "cve_id": "CVE-2024-51362",
            "cvss_base": 7.5,
            "summary": "某些 IP 攝影機的 RTSP 實作缺乏認證，區網內任意主機即可取得即時影像。",
        },
        {
            "cve_id": "CVE-2013-4985",
            "cvss_base": 7.1,
            "summary": "部分 IP 攝影機可繞過 RTSP 基本認證，未授權的遠端攻擊者可存取串流內容。",
        },
    ],
    "HTTP_AND_HTTPS": [
        {
            "cve_id": "CVE-2024-51978",
            "cvss_base": 7.5,
            "summary": "設備使用可預測的預設密碼，若管理介面未強制 HTTPS，將增加帳密被竊聽的風險。",
        },
    ],
    "HTTP_MISSING_SECURITY_HEADERS": [
        {
            "cve_id": "CVE-2022-30326",
            "cvss_base": 5.0,
            "summary": "某些路由器 Web 介面缺乏適當防護，容易受到瀏覽器端攻擊（如 XSS、點擊劫持）。",
        }
    ],
}


def _build_keyword_from_finding(finding: Any, device_info: Dict[str, Any]) -> str:
    """
    依弱點類型與協定組出一個給 NVD 用的關鍵字。
    """
    cat = getattr(finding, "category", "") or ""
    svc = getattr(finding, "service", "") or ""
    port = getattr(finding, "port", None)

    # 先看有沒有針對這個 category 的專用 keyword
    if cat in CATEGORY_KEYWORDS:
        return CATEGORY_KEYWORDS[cat]

    # 沒有的話就退而求其次，用服務 + port + device_type 拼一個泛用關鍵字
    device_type = (device_info.get("device_type") or "").lower()
    base = f"{svc} port {port} iot device vulnerability"
    if device_type:
        base += f" {device_type}"
    return base

def _build_cve_vulns_from_cpe(
    device_cpe: str,
    attach_port: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """
    透過 CPE URI 從 NVD 撈 CVE，包裝成 Vulnerability dict。
    attach_port: 如果想把這些 CVE 掛在某個 port (例如 80)，就傳進來；
                 不然就用 None，表示「設備層級」弱點。
    """
    cve_items = search_cves_by_cpe(device_cpe, max_results=10)
    results: List[Dict[str, Any]] = []

    for item in cve_items:
        sev = cvss_to_severity(item.get("cvss_base"))
        results.append(
            {
                "severity": sev,
                "category": "CVE_CPE",   # 跟一般 CVE 做個區分（可選）
                "port": attach_port,     # 想掛在哪個 port 就塞哪個，不想就用 None
                "service": "firmware",
                "description": item.get("description") or "",
                "suggestion": "依設備廠商公告更新韌體或套用官方修補。",
                "cve_id": item.get("cve_id"),
                "cvss_base_score": item.get("cvss_base"),
                "source": "NVD_CPE",
            }
        )

    print(
        f"【DEBUG】CPE enrichment - 由 CPE {device_cpe} 產生 {len(results)} 筆 CVE_CPE 弱點"
    )
    return results

def _build_cve_vulns_from_nvd(
    finding: Any,
    cve_items: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    把 NVD 回來的結果轉成我們要寫進 Vulnerability 的 dict。
    每一筆對應一個 CVE。
    """
    results: List[Dict[str, Any]] = []

    for item in cve_items:
        cve_id = item.get("cve_id")
        desc = item.get("description") or ""
        base = item.get("cvss_base")

        sev = cvss_to_severity(base)

        results.append(
            {
                "severity": sev,
                "category": "CVE",
                "port": getattr(finding, "port", None),
                "service": getattr(finding, "service", None),
                "description": f"{cve_id}：{desc}",
                "suggestion": (
                    "請確認此 CVE 是否影響目前設備的韌體或服務版本，"
                    "並依設備廠商公告更新韌體或關閉相關服務。"
                ),
                "cve_id": cve_id,
                "cvss_base_score": base,
                "source": "nvd_api",
            }
        )

    return results


def _build_cve_vulns_from_static(
    finding: Any,
    static_items: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    用我們事先整理好的 STATIC_CVE_MAP 產生 CVE 弱點。
    """
    results: List[Dict[str, Any]] = []

    for item in static_items:
        cve_id = item.get("cve_id")
        base = item.get("cvss_base")
        summary = item.get("summary") or ""

        sev = cvss_to_severity(base)

        results.append(
            {
                "severity": sev,
                "category": "CVE",
                "port": getattr(finding, "port", None),
                "service": getattr(finding, "service", None),
                "description": f"{cve_id}：{summary}",
                "suggestion": (
                    "建議檢視該 CVE 的官方說明與修補建議，"
                    "包含韌體更新、關閉不必要服務、強化帳號與網路存取控管。"
                ),
                "cve_id": cve_id,
                "cvss_base_score": base,
                "source": "static_map",
            }
        )

    return results


def enrich_findings_with_cves(
    device_info: Dict[str, Any],
    findings: List[Any],
) -> List[Dict[str, Any]]:
    """
    給 app.py 呼叫的主函式。

    參數：
    - device_info: {"name": ..., "ip_address": ..., "device_type": ...}
    - findings: 掃描 engine 回傳的一串 Finding 物件

    回傳：
    - 一串 dict，每一筆代表「與原本 finding 相關的 CVE 弱點」，
      讓 app.py 去建立 Vulnerability(row)。
    """
    cve_vulns: List[Dict[str, Any]] = []

    # 先處理「整台設備的 CPE」對應的 CVE（設備層級）
    device_cpe = (device_info.get("cpe") or "").strip()
    if device_cpe:
        # 如果想把這些 CVE 掛在 HTTP port，可以先找一個 http port：
        http_port = None
        for f in findings:
            svc = (getattr(f, "service", "") or "").lower()
            if svc in ("http", "https"):
                http_port = getattr(f, "port", None)
                break

        cpe_cves = _build_cve_vulns_from_cpe(device_cpe, attach_port=http_port)
        cve_vulns.extend(cpe_cves)

    for f in findings:
        cat = getattr(f, "category", "")
        keyword = _build_keyword_from_finding(f, device_info)

        print(
            f"【DEBUG】CVE enrichment - category={cat}, "
            f"service={getattr(f, 'service', None)}, port={getattr(f, 'port', None)}, "
            f"keyword='{keyword}'"
        )

        # 1) 試著用 NVD API 找 CVE
        from_nvd: List[Dict[str, Any]] = []
        try:
            nvd_items = search_cves(keyword, max_results=3)
            if nvd_items:
                from_nvd = _build_cve_vulns_from_nvd(f, nvd_items)
                print(
                    f"【DEBUG】CVE enrichment - NVD 找到 {len(from_nvd)} 筆 "
                    f"category={cat}"
                )
        except Exception as e:
            print("【DEBUG】CVE enrichment 呼叫 NVD 失敗：", repr(e))

        # 2) 如果 NVD 沒找到，就用 STATIC_CVE_MAP 補一些典型案例
        from_static: List[Dict[str, Any]] = []
        if not from_nvd:
            static_items = STATIC_CVE_MAP.get(cat, [])
            if static_items:
                from_static = _build_cve_vulns_from_static(f, static_items)
                print(
                    f"【DEBUG】CVE enrichment - 使用 STATIC_CVE_MAP，"
                    f"產生 {len(from_static)} 筆 category={cat}"
                )
            else:
                print(
                    f"【DEBUG】CVE enrichment - 此類別沒有對應的 STATIC_CVE_MAP：{cat}"
                )

        cve_vulns.extend(from_nvd)
        cve_vulns.extend(from_static)

    print(f"【DEBUG】CVE enrichment 完成，總共產生 {len(cve_vulns)} 筆 CVE 弱點")
    return cve_vulns
