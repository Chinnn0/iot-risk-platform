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

import os
import sqlite3
from risk.device_fingerprint import DeviceProfile  # ★ 新增

from .cve_client import search_cves, cvss_to_severity, search_cves_by_cpe

# ============================================================
#  本地 cve_library 對照設定（使用 protocol_tags + summary/description）
# ============================================================

# 允許用環境變數指定 cve_library 所在的 SQLite 檔案
# 例如： set CVE_LIBRARY_DB=.\iot_risk_final.db
CVE_LIBRARY_DB = r".\iot_risk_final.db"

print(f"【DEBUG】cve_enricher 載入，CVE_LIBRARY_DB = {CVE_LIBRARY_DB}")



# key: category 的大寫字串，例如 "MQTT_NO_ENCRYPTION"
LOCAL_CVE_RULES: Dict[str, Dict[str, Any]] = {
    # HTTP
    "HTTP_NO_TLS": {
        "protocol": "http",
        "keywords": ["unencrypted", "cleartext", "login", "credential"],
    },
    "HTTP_MISSING_SECURITY_HEADERS": {
        "protocol": "http",
        "keywords": ["header", "xss", "clickjacking", "csp"],
    },

    # TELNET
    "TELNET_OPEN": {
        "protocol": "telnet",
        "keywords": ["telnet", "default password", "hardcoded"],
    },

    # MQTT
    "MQTT_NO_ENCRYPTION": {
        "protocol": "mqtt",
        "keywords": ["unencrypted", "no tls", "plaintext", "broker"],
    },

    # SSH
    "SSH_SERVICE_DETECTED": {
        "protocol": "ssh",
        "keywords": ["ssh", "openssh"],
    },

    # FTP
    "FTP_PLAINTEXT": {
        "protocol": "ftp",
        "keywords": ["ftp", "plaintext", "unencrypted"],
    },

    # MySQL
    "MYSQL_SERVICE_DETECTED": {
        "protocol": "mysql",
        "keywords": ["mysql", "auth bypass", "password"],
    },

    # 開太多 port / 高風險 port：暫時不綁特定 protocol，只用關鍵字
    "TOO_MANY_OPEN_PORTS": {
        "protocol": None,
        "keywords": ["exposed", "iot", "multiple service"],
    },
    "HIGH_RISK_PORT_GROUP_OPEN": {
        "protocol": None,
        "keywords": ["telnet", "ftp", "rdp", "exposed"],
    },
}



def _query_cve_library(
    protocol: Optional[str],
    keywords: Optional[List[str]] = None,
    limit: int = 5,
    profile: Optional[DeviceProfile] = None,
) -> List[Dict[str, Any]]:
    """
    從本地 SQLite cve_library 查詢對應的 CVE。

    過濾條件：
    - is_iot = 1：只取 IoT 相關
    - protocol_tags LIKE '%protocol%'（若有傳進來）
    - summary/description 依 keywords 做 OR LIKE
    - 若有 DeviceProfile：
        - brand   → 比對 brand_tags
        - role    → 比對 device_tags（例如 router / camera / gateway）
        - tags    → 也拿去 match device_tags / brand_tags
    """
    print("【DEBUG】_query_cve_library 被呼叫了（指紋版）")
    print(f"【DEBUG】protocol={protocol}, keywords={keywords}")

    if profile:
        print(
            f"【DEBUG】DeviceProfile: role={profile.role}, "
            f"os={profile.os_family}, brand={profile.brand}, tags={profile.tags}"
        )

    if not os.path.exists(CVE_LIBRARY_DB):
        print(f"【DEBUG】cve_library DB 不存在：{CVE_LIBRARY_DB}")
        return []

    keywords = keywords or []

    sql = """
        SELECT
            cve_id,
            summary,
            description,
            cvss_base_score AS cvss_base,
            protocol_tags,
            device_tags,
            brand_tags
        FROM cve_library
        WHERE is_iot = 1
    """
    params: List[Any] = []

    # 1) protocol_tags 條件（若有）
    if protocol:
        sql += " AND LOWER(COALESCE(protocol_tags, '')) LIKE ?"
        params.append(f"%{protocol.lower()}%")

    # 2) 依 DeviceProfile 過濾 device_tags / brand_tags
    profile_clauses: List[str] = []
    if profile:
        # brand → brand_tags
        if profile.brand:
            profile_clauses.append("LOWER(COALESCE(brand_tags, '')) LIKE ?")
            params.append(f"%{profile.brand.lower()}%")

        # role / tags → device_tags
        role_kw = profile.role.lower()
        profile_clauses.append("LOWER(COALESCE(device_tags, '')) LIKE ?")
        params.append(f"%{role_kw}%")

        for tag in profile.tags:
            t = tag.lower()
            profile_clauses.append(
                "(LOWER(COALESCE(device_tags, '')) LIKE ? OR LOWER(COALESCE(brand_tags, '')) LIKE ?)"
            )
            like = f"%{t}%"
            params.extend([like, like])

    if profile_clauses:
        sql += " AND (" + " OR ".join(profile_clauses) + ")"

    # 3) 關鍵字：在 summary / description 做 OR LIKE
    if keywords:
        kw_clauses = []
        for kw in keywords:
            kw = kw.lower()
            kw_clauses.append(
                "(LOWER(COALESCE(summary, '')) LIKE ? OR LOWER(COALESCE(description, '')) LIKE ?)"
            )
            like = f"%{kw}%"
            params.extend([like, like])
        sql += " AND (" + " OR ".join(kw_clauses) + ")"

    sql += " ORDER BY COALESCE(cvss_base_score, 0) DESC LIMIT ?"
    params.append(limit)

    print("【DEBUG】即將執行 SQL：")
    print(sql)
    print(f"【DEBUG】SQL 參數：{params}")

    try:
        conn = sqlite3.connect(CVE_LIBRARY_DB)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute(sql, params)
        rows = cur.fetchall()
        conn.close()
    except Exception as e:
        print("【DEBUG】查詢 cve_library 失敗：", repr(e))
        return []

    print(f"【DEBUG】cve_library 查詢回傳 {len(rows)} 筆資料")

    results: List[Dict[str, Any]] = []
    for r in rows:
        results.append(
            {
                "cve_id": r["cve_id"],
                "summary": r["summary"],
                "description": r["description"],
                "cvss_base": r["cvss_base"],
            }
        )
    return results

def _build_cve_vulns_from_local(
    finding: Any,
    protocol: Optional[str],
    keywords: Optional[List[str]],
    profile: Optional[DeviceProfile],

) -> List[Dict[str, Any]]:
    """
    把本地 cve_library 查到的資料，轉成 Vulnerability dict。
    source 固定標記為 'cve_library'。
    """
    items = _query_cve_library(protocol, keywords, limit=5, profile=profile)
    results: List[Dict[str, Any]] = []

    for item in items:
        base = item.get("cvss_base")
        sev = cvss_to_severity(base)
        cve_id = item.get("cve_id") or ""
        desc = item.get("description") or item.get("summary") or ""

        root_cat = getattr(finding, "category", None) or "UNSPECIFIED"

        results.append(
            {
                "severity": sev,
                "category": root_cat,   # ← 改這裡，不要再寫 "CVE"
                "port": getattr(finding, "port", None),
                "service": getattr(finding, "service", None),
                "description": f"{cve_id}：{desc}",
                "suggestion": (
                    "建議檢視該 CVE 的官方說明與修補建議，"
                    "包含韌體更新、關閉不必要服務、強化帳號與網路存取控管。"
                ),
                "cve_id": cve_id,
                "cvss_base_score": base,
                "source": "cve_mapping",   # 或 "static_map" 等，你原本使用的值
            }
        )

    if results:
        print(
            f"【DEBUG】cve_library - 由 category={getattr(finding, 'category', None)} "
            f"protocol={protocol} 產生 {len(results)} 筆 CVE"
        )
    return results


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
    profile: Optional[DeviceProfile] = device_info.get("device_profile")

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
        cat = getattr(f, "category", "") or ""
        keyword = _build_keyword_from_finding(f, device_info)
        svc = (getattr(f, "service", "") or "").lower()
        cat_upper = cat.upper()

        print(
            f"【DEBUG】CVE enrichment - category={cat}, "
            f"service={svc}, port={getattr(f, 'port', None)}, "
            f"keyword='{keyword}'"
        )

        # 0) 先試著用本地 cve_library 對照
        from_local: List[Dict[str, Any]] = []
        local_cfg = LOCAL_CVE_RULES.get(cat_upper)
        if local_cfg is not None:
            protocol = local_cfg.get("protocol") or svc or None
            kw_for_query = local_cfg.get("keywords") or []

            print(
                f"【DEBUG】準備查 cve_library，category={cat_upper}, "
                f"protocol={protocol}, keywords={kw_for_query}"
            )

            from_local = _build_cve_vulns_from_local(
                f,
                protocol,
                kw_for_query,
                profile,  # ★ 把設備輪廓一起帶進去
            )

        # 1) 再試著用 NVD API 找 CVE（有本地結果就先不用打外網）
        from_nvd: List[Dict[str, Any]] = []
        if not from_local:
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

        # 2) 如果本地跟 NVD 都沒找到，就用 STATIC_CVE_MAP 補一些典型案例
        from_static: List[Dict[str, Any]] = []
        if not from_local and not from_nvd:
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

        cve_vulns.extend(from_local)
        cve_vulns.extend(from_nvd)
        cve_vulns.extend(from_static)
        
    print(f"【DEBUG】CVE enrichment 完成，總共產生 {len(cve_vulns)} 筆 CVE 弱點")
    return cve_vulns
