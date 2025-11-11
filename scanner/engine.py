# scanner/engine.py
import socket
from typing import List, Tuple
from .models import OpenPort, Finding


# 常見要掃的 Port（可以之後自行再加）
COMMON_PORTS = [
    (80, "http"),
    (443, "https"),
    (23, "telnet"),
    (554, "rtsp"),
]


def _is_port_open(ip: str, port: int, timeout: float = 1.5) -> bool:
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def run_scan(target_ip: str, scan_type: str = "quick") -> Tuple[List[OpenPort], List[Finding]]:
    """
    簡單真實掃描：
    - quick：只掃 80 / 443
    - full：掃 COMMON_PORTS 裡列出的全部 port
    - 依開啟的 port 套幾條基本規則，產生 Finding
    """

    if scan_type == "quick":
        ports_to_scan = [80, 443]
    else:  # "full" 或其他字串都當 full
        ports_to_scan = [p for p, _ in COMMON_PORTS]

    open_ports: List[OpenPort] = []
    for port, service in COMMON_PORTS:
        if port not in ports_to_scan:
            continue
        if _is_port_open(target_ip, port):
            open_ports.append(OpenPort(port=port, service=service, banner=None))

    findings: List[Finding] = []

    # ---- 規則 1：有 HTTP 但沒有 HTTPS ----
    has_http = any(p.port == 80 for p in open_ports)
    has_https = any(p.port == 443 for p in open_ports)

    if has_http and not has_https:
        findings.append(
            Finding(
                severity="high",
                category="HTTP_HTTPS",
                port=80,
                service="http",
                description="偵測到 HTTP 服務但未啟用 HTTPS。",
                evidence=f"http://{target_ip}:80 可連線，未發現 443 連線。",
                suggestion="建議啟用 HTTPS，並將 HTTP 自動重新導向至 HTTPS。",
            )
        )

    # ---- 規則 2：HTTPS 存在但未額外檢查憑證（先標記為資訊）----
    if has_https:
        findings.append(
            Finding(
                severity="low",
                category="TLS_BASIC",
                port=443,
                service="https",
                description="偵測到 HTTPS 服務，但尚未進一步檢查憑證強度。",
                evidence=f"https://{target_ip}:443 可連線。",
                suggestion="建議後續加入憑證有效期與簽發者檢查。",
            )
        )

    # ---- 規則 3：Telnet 開啟 -> 高風險 ----
    has_telnet = any(p.port == 23 for p in open_ports)
    if has_telnet:
        findings.append(
            Finding(
                severity="high",
                category="TELNET_OPEN",
                port=23,
                service="telnet",
                description="偵測到 Telnet 服務開啟，傳輸未加密，風險極高。",
                evidence=f"{target_ip}:23 可建立連線。",
                suggestion="建議停用 Telnet，改用 SSH 等加密協定進行遠端管理。",
            )
        )

    # ---- 規則 4：RTSP 開啟 -> 中風險 ----
    has_rtsp = any(p.port == 554 for p in open_ports)
    if has_rtsp:
        findings.append(
            Finding(
                severity="medium",
                category="RTSP_OPEN",
                port=554,
                service="rtsp",
                description="偵測到 RTSP 影音串流服務，若未妥善保護可能造成影像外洩。",
                evidence=f"{target_ip}:554 可建立連線。",
                suggestion="請確認 RTSP 服務僅對內部網路開放，並設定強度足夠的帳號密碼。",
            )
        )

    return open_ports, findings
