"""
smtp_checks.py
----------------

SMTP 服務的額外檢查。本模組會連線到 SMTP 伺服器，擷取初始歡迎 banner，
並產生關於該服務的發現。它不會試圖寄送郵件或中繼訊息；
而是專注於識別 SMTP 服務的存在、警告明文傳輸，
並透過 ``risk.cve_mapping`` 執行簡易的 CVE 對照。

函式
~~~~~

run_smtp_checks(target_ip: str, port: int) -> List[Finding]
    探測 SMTP 服務並回傳弱點發現清單。
"""

from typing import List
import socket
from .models import Finding
from risk.cve_mapping import find_cves, severity_from_cvss


def _read_banner(host: str, port: int, timeout: float = 3.0) -> str:
    """
    開啟到指定主機／埠的 socket 並讀取單行 banner。
    """
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            data = s.recv(1024)
            if not data:
                return ""
            return data.decode("utf-8", errors="ignore").strip()
    except Exception:
        return ""


def run_smtp_checks(target_ip: str, port: int = 25) -> List[Finding]:
    """
    對目標主機／埠執行 SMTP 特定檢查。

    此函式會嘗試連線至 SMTP 伺服器、收集 banner 字串，並生成
    有關服務存在與安全狀態的發現。由於 SMTP 通常在 25 埠上
    以明文方式傳輸，本檢查亦會提醒是否應遷移至 TLS（SMTPS）。
    """
    findings: List[Finding] = []

    banner = _read_banner(target_ip, port)
    if banner:
        findings.append(
            Finding(
                severity="low",
                category="SMTP_SERVICE_DETECTED",
                port=port,
                service="smtp",
                description="偵測到 SMTP 服務開啟。",
                evidence=f"從 {target_ip}:{port} 收到 SMTP banner：{banner}",
                suggestion="請確認郵件伺服器配置適當的 TLS 加密並拒絕未授權中繼。",
                source="smtp_checks",
            )
        )
        # 對 SMTP 使用 CVE 對照（若有）
        for match in find_cves("smtp", banner):
            cvss = float(match.get("cvss_base") or 0.0)
            sev = severity_from_cvss(cvss)
            findings.append(
                Finding(
                    severity=sev,
                    category="CVE",
                    port=port,
                    service="smtp",
                    description=f"{match.get('title')}（對應 {match.get('cve_id')}，CVSS {cvss}）。",
                    evidence=f"SMTP banner 對應 CVE：{match.get('cve_id')}",
                    suggestion="建議更新郵件伺服器至修補版本，並遵循資安最佳實踐。",
                    cve_id=match.get("cve_id"),
                    cvss_base_score=cvss,
                    source="cve_mapping",
                )
            )

    # 若 banner 為空，仍記錄服務存在且為明文
    else:
        findings.append(
            Finding(
                severity="medium",
                category="SMTP_PLAINTEXT",
                port=port,
                service="smtp",
                description="SMTP 服務使用明文通訊，可能曝露郵件內容與登入資訊。",
                evidence=f"無法讀取 {target_ip}:{port} 之 SMTP banner，但服務可連線。",
                suggestion="建議使用 STARTTLS 或改用 SMTPS (465) 以保護通訊內容。",
                source="smtp_checks",
            )
        )

    return findings
