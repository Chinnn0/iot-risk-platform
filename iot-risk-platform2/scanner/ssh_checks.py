# scanner/ssh_checks.py
"""
SSH 弱點檢查模組
功能：
1. 抓 SSH banner（OpenSSH_x.x）
2. 判斷是否為舊版 OpenSSH（弱版本）
3. 若找到版本 → 做簡易 CVE mapping
"""

import socket
import re
from typing import List
from .models import Finding


# 弱版本比對（你可以自行擴充）
WEAK_SSH_VERSIONS = {
    "OpenSSH_5": "OpenSSH 5.x 已知多個弱點，包含資訊洩漏與弱安全性演算法",
    "OpenSSH_6": "OpenSSH 6.x 存在多個 CVE，建議升級至最新版本",
}


def run_ssh_checks(target_ip: str, port: int = 22) -> List[Finding]:
    findings = []

    try:
        # 連線 22 port，取得 banner
        sock = socket.socket()
        sock.settimeout(2)
        sock.connect((target_ip, port))
        banner = sock.recv(2048).decode(errors="ignore")
        sock.close()
    except Exception:
        return findings

    if not banner:
        return findings

    # 解析 banner
    match = re.search(r"OpenSSH[_0-9\.]+", banner)
    if match:
        version = match.group()

        # 判斷弱版本
        for weak_prefix, desc in WEAK_SSH_VERSIONS.items():
            if version.startswith(weak_prefix):
                findings.append(
                    Finding(
                        severity="high",
                        category="SSH_WEAK_VERSION",
                        port=port,
                        service="ssh",
                        description="偵測到弱版本的 OpenSSH。",
                        evidence=f"抓取到 SSH banner：{banner.strip()}",
                        suggestion=f"{desc}。建議更新至 OpenSSH 最新版本。",
                        source="ssh_checks",
                    )
                )

        # 塞一個一般資訊（可選）
        findings.append(
            Finding(
                severity="low",
                category="SSH_SERVICE_DETECTED",
                port=port,
                service="ssh",
                description="偵測到 SSH 服務。",
                evidence=banner.strip(),
                suggestion="請確保 SSH 僅開放可信來源存取。",
                source="ssh_checks",
            )
        )

    return findings
