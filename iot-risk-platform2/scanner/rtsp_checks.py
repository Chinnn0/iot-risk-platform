import socket
from typing import List

from .models import Finding


def _send_rtsp_options(target_ip: str, port: int, timeout: float = 3.0) -> str:
    """
    嘗試送出 RTSP OPTIONS 要求並讀取部分回應。
    成功時回傳回應字串，失敗回傳空字串。
    """
    req = (
        f"OPTIONS rtsp://{target_ip}:{port}/ RTSP/1.0\r\n"
        f"CSeq: 1\r\n"
        f"User-Agent: iot-risk-scanner\r\n"
        f"\r\n"
    )

    try:
        with socket.create_connection((target_ip, port), timeout=timeout) as s:
            s.sendall(req.encode("utf-8", errors="ignore"))
            s.settimeout(timeout)
            data = s.recv(4096)
            return data.decode("utf-8", errors="ignore")
    except OSError:
        return ""


def run_rtsp_checks(target_ip: str, port: int) -> List[Finding]:
    """
    針對 RTSP 服務做額外檢查：

    - 若回應中包含 "401 Unauthorized" 或 "WWW-Authenticate"：
        表示需要驗證（至少不是完全裸露）。
        → 這裡先不產生 Finding，當成正常保護。
    - 若回應為 "200 OK" 且沒有要求驗證：
        代表可能不需帳密就能存取串流 → 高風險 RTSP_NO_AUTH。

    若無法判斷或連線失敗，則不產生 Finding。
    """
    findings: List[Finding] = []

    resp = _send_rtsp_options(target_ip, port)
    if not resp:
        return findings

    lower = resp.lower()

    # 需要驗證的情境（先當成正常，不另外產生 Finding）
    if "401 unauthorized" in lower or "www-authenticate" in lower:
        return findings

    # 沒看到認證要求又直接 200 OK，視為未保護的 RTSP
    if "200 ok" in lower and "www-authenticate" not in lower:
        findings.append(
            Finding(
                severity="high",
                category="RTSP_NO_AUTH",
                port=port,
                service="rtsp",
                description="偵測到 RTSP 服務回應 200 OK 且無認證要求，可能代表可在未授權情況下存取即時影像串流。",
                evidence=(
                    f"對 rtsp://{target_ip}:{port}/ 發送 OPTIONS 要求，伺服器回應：\n"
                    f"{resp[:400]}..."
                ),
                suggestion=(
                    "建議為 RTSP 串流介面啟用帳號密碼或其他存取控制機制，"
                    "並限制僅能由內部網路或特定管理主機存取。"
                ),
                source="rtsp_checks",
            )
        )

    return findings
