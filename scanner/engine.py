# scanner/engine.py
import socket
import http.client as http_client

from typing import List, Tuple
from .models import OpenPort, Finding


# 常見要掃的 Port（可以之後自行再加）
COMMON_PORTS = [
    (80, "http"),
    (443, "https"),
    (23, "telnet"),
    (554, "rtsp"),
    (1883, "mqtt"),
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

def _fetch_http_headers(ip: str, port: int = 80, timeout: float = 2.0) -> str | None:
    """
    嘗試對 HTTP 服務送 HEAD 請求，回傳原始 Header 字串（給弱點描述用）。
    """
    try:
        conn = http_client.HTTPConnection(ip, port=port, timeout=timeout)
        conn.request("HEAD", "/")
        resp = conn.getresponse()
        headers = "".join(f"{k}: {v}\r\n" for k, v in resp.getheaders())
        conn.close()
        return headers
    except Exception:
        return None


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

    # ---- 規則 2-1：HTTP Header 資訊洩漏與缺少安全標頭（簡易版）----
    if has_http:
        headers = _fetch_http_headers(target_ip, port=80)
        if headers:
            # 有 Server header -> 資訊洩漏（版本指紋）
            if "Server:" in headers:
                findings.append(
                    Finding(
                        severity="low",
                        category="HTTP_INFO_LEAK",
                        port=80,
                        service="http",
                        description="HTTP 回應中包含 Server 標頭，可能洩漏伺服器版本資訊。",
                        evidence=headers.split("\r\n")[0][:200],
                        suggestion="建議在 Web Server 設定中關閉或模糊化 Server 標頭，以降低版本指紋被蒐集的風險。",
                    )
                )

            # 檢查常見安全標頭是否缺少（非常簡化）
            missing_headers = []
            for h in ["X-Frame-Options", "Content-Security-Policy"]:
                if h not in headers:
                    missing_headers.append(h)

            if missing_headers:
                findings.append(
                    Finding(
                        severity="low",
                        category="HTTP_MISSING_SEC_HEADERS",
                        port=80,
                        service="http",
                        description="HTTP 回應中缺少常見的安全性標頭，可能增加點擊劫持或內容注入風險。",
                        evidence=f"缺少的標頭：{', '.join(missing_headers)}",
                        suggestion="建議於 Web 伺服器設定中加入對應的安全性標頭，例如 X-Frame-Options、Content-Security-Policy。",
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
    # ---- 規則 3-1：MQTT 開啟 -> 中風險（未檢查是否有認證 / TLS）----
    has_mqtt = any(p.port == 1883 for p in open_ports)
    if has_mqtt:
        findings.append(
            Finding(
                severity="medium",
                category="MQTT_OPEN",
                port=1883,
                service="mqtt",
                description="偵測到 MQTT 服務開啟，若未啟用加密或身分驗證，可能被未授權訂閱或發布訊息。",
                evidence=f"{target_ip}:1883 可建立連線。",
                suggestion="建議啟用 TLS 加密與帳號密碼或 ACL，限制僅可信任的 Client 可連線，或限制在內部網段使用。",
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
