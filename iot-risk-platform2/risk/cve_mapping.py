# risk/cve_mapping.py
"""
簡單的 CVE 對照表，示範如何根據服務與 banner 對應到 CVE 與 CVSS 分數。

未來可以改成：
- 從 NVD / CVE 官方資料匯入
- 或接 OpenVAS / 其他掃描器的輸出
"""

from typing import List, Dict, Optional


# 示範用資料：可以換成你查到的實際 CVE
_CVE_ENTRIES = [
    # Telnet generic vulnerability
    {
        "match_service": "telnet",
        "match_keyword": None,
        "cve_id": "CVE-2019-0001",
        "cvss_base": 9.8,
        "title": "Telnet 服務可能允許未授權遠端存取。",
    },
    # MQTT generic risks
    {
        "match_service": "mqtt",
        "match_keyword": None,
        "cve_id": "CVE-2020-5678",
        "cvss_base": 6.8,
        "title": "MQTT 服務可能存在未加密或弱認證風險。",
    },
    # RTSP streaming issues
    {
        "match_service": "rtsp",
        "match_keyword": None,
        "cve_id": "CVE-2018-1234",
        "cvss_base": 6.5,
        "title": "RTSP 影音串流服務可能導致影像竊聽。",
    },
    # FTP backdoor example (vsftpd 2.3.4)
    {
        "match_service": "ftp",
        "match_keyword": None,
        "cve_id": "CVE-2011-2523",
        "cvss_base": 10.0,
        "title": "vsftpd 2.3.4 存在後門，使遠端攻擊者取得 shell。",
    },
    # SMTP generic vulnerability (Exim remote exploitation)
    {
        "match_service": "smtp",
        "match_keyword": None,
        "cve_id": "CVE-2020-28017",
        "cvss_base": 7.5,
        "title": "SMTP 服務可能遭受遠端代碼執行攻擊（例如 Exim。",
    },
    # MySQL authentication bypass
    {
        "match_service": "mysql",
        "match_keyword": None,
        "cve_id": "CVE-2012-2122",
        "cvss_base": 6.5,
        "title": "MySQL 身份驗證繞過漏洞，允許任意使用者登入。",
    },
    # SSH outdated versions (placeholder)
    {
        "match_service": "ssh",
        "match_keyword": None,
        "cve_id": "CVE-2016-0777",
        "cvss_base": 7.5,
        "title": "舊版 OpenSSH 客戶端可導致私鑰洩漏。",
    },
    # Web server generic CVE placeholder
    {
        "match_service": "http",
        "match_keyword": None,
        "cve_id": "CVE-2021-41773",
        "cvss_base": 7.5,
        "title": "Apache HTTP Server 路徑遍歷與 RCE 弱點。",
    },
]


def find_cves(
    service_name: Optional[str],
    banner: Optional[str] = None,
) -> List[Dict]:
    """
    根據 service 名稱與 banner（可選）回傳對應的 CVE 清單。
    這裡刻意設計得很簡單，只做示範。
    """
    s = (service_name or "").lower()
    b = (banner or "").lower()

    results: List[Dict] = []
    for entry in _CVE_ENTRIES:
        ms = entry["match_service"]
        mk = entry["match_keyword"]

        if ms and ms not in s:
            continue
        if mk and mk not in b:
            continue

        results.append(entry)

    return results


def severity_from_cvss(score: float) -> str:
    """
    根據 CVSS base score 粗略對應到 severity 等級。
    """
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "low"
