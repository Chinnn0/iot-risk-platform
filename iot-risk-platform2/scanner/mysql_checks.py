"""
mysql_checks.py
----------------

MySQL 服務的輕量探測。本模組嘗試建立與 MySQL 伺服器的 TCP 連線，
並讀取握手封包以識別伺服器版本。它會回報服務是否存在並
警告未經認證曝光的風險。

函式
~~~~~

run_mysql_checks(target_ip: str, port: int) -> List[Finding]
    探測 MySQL 服務並回傳弱點發現清單。

注意
~~~~~

預設情況下 MySQL 連線未加密，若設定不當可能允許匿名或無密碼使用者。
本模組不嘗試認證；它僅讀取伺服器的握手以推斷版本並執行 CVE 查詢。
"""

from typing import List
import socket
from .models import Finding
from risk.cve_mapping import find_cves, severity_from_cvss


def _read_handshake(host: str, port: int, timeout: float = 3.0) -> str:
    """
    讀取 MySQL 握手封包並擷取版本字串。
    """
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            data = s.recv(256)
            if not data:
                return ""
            # MySQL handshake packet: [packet_length][packet_number][protocol][version]\0...
            # Skip first 5 bytes (packet length and number)
            payload = data[5:]
            # Extract null-terminated string as version
            version_bytes = bytearray()
            for b in payload:
                if b == 0:
                    break
                version_bytes.append(b)
            return version_bytes.decode("utf-8", errors="ignore")
    except Exception:
        return ""


def run_mysql_checks(target_ip: str, port: int = 3306) -> List[Finding]:
    """
    在目標主機上執行基本的 MySQL 檢查。

    參數
    ----
    target_ip: str
        目標裝置的 IP 位址。
    port: int, 選用
        要探測的 TCP 埠號，預設為 3306。

    回傳值
    -------
    List[Finding]
        描述 MySQL 服務潛在問題的 Finding 清單。若服務無法連線，
        則回傳空列表。
    """
    findings: List[Finding] = []
    version = _read_handshake(target_ip, port)
    if not version:
        return findings

    # Record that MySQL service is detected
    findings.append(
        Finding(
            severity="medium",
            category="MYSQL_SERVICE_DETECTED",
            port=port,
            service="mysql",
            description="偵測到 MySQL 服務開啟，預設通訊為明文且可能允許弱密碼。",
            evidence=f"{target_ip}:{port} 回傳 MySQL 版本：{version}",
            suggestion="請確認資料庫限制遠端連線、設定強密碼，並考慮加密連線。",
            source="mysql_checks",
        )
    )
    # 對 MySQL 服務的版本做 CVE 對照
    for entry in find_cves("mysql", version):
        cvss = float(entry.get("cvss_base") or 0.0)
        sev = severity_from_cvss(cvss)
        findings.append(
            Finding(
                severity=sev,
                category="CVE",
                port=port,
                service="mysql",
                description=f"{entry.get('title')}（對應 {entry.get('cve_id')}，CVSS {cvss}）。",
                evidence=f"MySQL 版本 {version} 對應 CVE：{entry.get('cve_id')}",
                suggestion="建議更新 MySQL 至修補版本，並檢查使用者帳號與密碼安全。",
                cve_id=entry.get("cve_id"),
                cvss_base_score=cvss,
                source="cve_mapping",
            )
        )
    return findings
