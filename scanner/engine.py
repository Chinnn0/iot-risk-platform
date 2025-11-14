import socket
from typing import List, Tuple

from .models import OpenPort, Finding
from risk.cve_mapping import find_cves, severity_from_cvss
from . import mqtt_checks, http_checks, rtsp_checks

# 針對 IoT 設備的「重點服務埠」
IOT_PORTS = [
    80,    # HTTP
    443,   # HTTPS
    23,    # Telnet
    22,    # SSH
    554,   # RTSP
    8554,  # 常見 RTSP port
    1883,  # MQTT
    8883,  # MQTT over TLS
    8080,  # 常見 Web 管理介面
    8443,  # 常見 HTTPS 管理介面
]


def _tcp_scan_ports(target_ip: str, timeout: float = 1.5) -> List[OpenPort]:
    """
    使用 TCP connect 方式逐一測試 IOT_PORTS，連得上就視為 open。
    不透過 nmap，避免環境差異造成不穩定。
    """
    open_ports: List[OpenPort] = []

    for port in IOT_PORTS:
        try:
            with socket.create_connection((target_ip, port), timeout=timeout):
                # 這裡簡單猜一下常見 service 名稱，主要給 UI / 報告用
                svc = None
                if port in (80, 8080):
                    svc = "http"
                elif port in (443, 8443):
                    svc = "https"
                elif port == 23:
                    svc = "telnet"
                elif port == 22:
                    svc = "ssh"
                elif port in (554, 8554):
                    svc = "rtsp"
                elif port in (1883, 8883):
                    svc = "mqtt"

                open_ports.append(OpenPort(port=port, service=svc, banner=None))
        except OSError:
            # 連不上就當作沒開
            continue

    return open_ports


def _collect_ports_by_service(
    open_ports: List[OpenPort],
    default_ports: List[int],
    keywords: List[str],
) -> List[int]:
    """
    取得所有「port 在預設列表中」或「service 名稱含指定關鍵字」的 port。
    未來如果你自己補 service 名稱時，也可以支援非預設 port。
    """
    ports = set()
    kw_lower = [k.lower() for k in keywords]

    for p in open_ports:
        if p.port in default_ports:
            ports.add(p.port)
        svc = (p.service or "").lower()
        if any(kw in svc for kw in kw_lower):
            ports.add(p.port)

    return sorted(ports)


def _build_iot_findings(target_ip: str, open_ports: List[OpenPort]) -> List[Finding]:
    """
    根據 IoT 場景的幾條固定規則產生弱點 Finding。
    （這裡已經不再產生 MQTT_OPEN，避免和 MQTT_NO_ENCRYPTION / MQTT_ANONYMOUS_ALLOWED 重複）
    """
    findings: List[Finding] = []

    ports = {p.port for p in open_ports}
    services_by_port = {p.port: (p.service or "").lower() for p in open_ports}

    # --- HTTP / HTTPS ---
    has_http = any(
        p.port in (80, 8080) or "http" in (p.service or "").lower()
        for p in open_ports
    )
    has_https = any(
        p.port in (443, 8443) or "https" in (p.service or "").lower()
        for p in open_ports
    )

    if has_http and not has_https:
        http_port = next(
            (p.port for p in open_ports
             if p.port in (80, 8080) or "http" in (p.service or "").lower()),
            80,
        )
        findings.append(
            Finding(
                severity="high",
                category="HTTP_NO_TLS",
                port=http_port,
                service=services_by_port.get(http_port, "http"),
                description="偵測到未加密的 HTTP 服務，可能導致帳號密碼與敏感資訊被竊聽。",
                evidence=f"{target_ip}:{http_port} 開啟 HTTP 服務，且未偵測到對應 HTTPS。",
                suggestion="建議關閉對外 HTTP 或強制導向 HTTPS，並使用有效的 TLS 憑證。",
                source="iot_rule",
            )
        )
    elif has_http and has_https:
        http_port = next(
            (p.port for p in open_ports
             if p.port in (80, 8080) or "http" in (p.service or "").lower()),
            80,
        )
        findings.append(
            Finding(
                severity="medium",
                category="HTTP_AND_HTTPS",
                port=http_port,
                service=services_by_port.get(http_port, "http"),
                description="同時偵測到 HTTP 與 HTTPS，若仍可透過 HTTP 存取管理介面，存在竊聽風險。",
                evidence=f"{target_ip} 同時開啟 HTTP 與 HTTPS，可能未強制導向 HTTPS。",
                suggestion="建議將 HTTP 自動轉址至 HTTPS，並僅允許加密連線存取管理介面。",
                source="iot_rule",
            )
        )

    # --- Telnet ---
    telnet_ports = _collect_ports_by_service(open_ports, default_ports=[23], keywords=["telnet"])
    if telnet_ports:
        p = telnet_ports[0]
        findings.append(
            Finding(
                severity="high",
                category="TELNET_OPEN",
                port=p,
                service=services_by_port.get(p, "telnet"),
                description="偵測到 Telnet 服務開啟，傳輸未加密，極易被竊聽與濫用。",
                evidence=f"{target_ip}:{p} 可建立 Telnet 連線（可能接受預設帳號密碼）。",
                suggestion="建議停用 Telnet，改用 SSH 等加密協定，並移除預設帳號密碼。",
                source="iot_rule",
            )
        )

    # --- RTSP ---
    rtsp_ports = _collect_ports_by_service(
        open_ports,
        default_ports=[554, 8554],
        keywords=["rtsp"],
    )
    if rtsp_ports:
        p = rtsp_ports[0]
        findings.append(
            Finding(
                severity="medium",
                category="RTSP_OPEN",
                port=p,
                service=services_by_port.get(p, "rtsp"),
                description="偵測到 RTSP 影音串流服務，若未妥善保護可能造成影像外洩。",
                evidence=f"{target_ip}:{p} 開啟 RTSP 串流服務，可能用於 IP 攝影機或 NVR。",
                suggestion="建議限制 RTSP 僅對內網開放，並設定強度足夠的帳號密碼或加密通道。",
                source="iot_rule",
            )
        )

    # ✅ 這裡刻意不再產生 MQTT_OPEN，讓 MQTT 風險交給 mqtt_checks 處理
    return findings


def _build_cve_findings(target_ip: str, open_ports: List[OpenPort]) -> List[Finding]:
    """
    依照 risk.cve_mapping 對應服務與 banner，產生 CVE 弱點。

    目前暫時只在「有 banner（版本資訊）」時才啟用，
    避免僅憑 service 名稱就硬對 CVE，造成和其他規則重複。
    """
    findings: List[Finding] = []

    for p in open_ports:
        # 沒有版本資訊就先略過，等你未來接 nmap -sV 或韌體欄位再開
        if not p.banner:
            continue

        matches = find_cves(p.service, p.banner)
        for entry in matches:
            cve_id = entry["cve_id"]
            cvss = float(entry.get("cvss_base") or 0.0)
            title = entry.get("title") or "此服務對應已知弱點。"

            severity = severity_from_cvss(cvss)

            desc = f"{title}（對應 {cve_id}，CVSS 基礎分數 {cvss}）。"
            ev = (
                f"{target_ip}:{p.port} 之服務（{p.service or 'unknown'}，"
                f"banner: {p.banner or 'N/A'}）對應至 {cve_id}。"
            )

            findings.append(
                Finding(
                    severity=severity,
                    category="CVE",
                    port=p.port,
                    service=p.service,
                    description=desc,
                    evidence=ev,
                    suggestion="建議更新設備韌體或套用該 CVE 對應的修補程式，並評估是否需要額外存取控制。",
                    cve_id=cve_id,
                    cvss_base_score=cvss,
                    source="cve_mapping",
                )
            )
    return findings


def run_scan(target_ip: str, scan_type: str = "full") -> Tuple[List[OpenPort], List[Finding]]:
    """
    提供給 FastAPI 呼叫的主要掃描函式。

    現在不再依賴 nmap，改用純 Python TCP 掃描 IOT_PORTS，
    著重在 IoT 相關服務的弱點評估，並呼叫各協定的進一步檢查模組。
    """
    open_ports = _tcp_scan_ports(target_ip)
    print(f"【DEBUG】(Python scanner) {target_ip} 開放 port = {[ (p.port, p.service) for p in open_ports ]}")

    # 1) 基本 IoT 規則（HTTP / Telnet / RTSP 等）
    iot_findings = _build_iot_findings(target_ip, open_ports)

    # 2) CVE 對照（目前因沒有 banner，實際上不會產生任何 Finding）
    cve_findings = _build_cve_findings(target_ip, open_ports)

    # 3) MQTT 深度檢查（匿名連線 / 未加密）
    mqtt_extra_findings: List[Finding] = []
    # 4) HTTP/HTTPS 深度檢查（安全標頭）
    http_extra_findings: List[Finding] = []
    # 5) RTSP 深度檢查（未授權串流）
    rtsp_extra_findings: List[Finding] = []

    for p in open_ports:
        svc = (p.service or "").lower()

        # MQTT
        if "mqtt" in svc or p.port in (1883, 8883):
            mqtt_extra_findings.extend(mqtt_checks.run_mqtt_checks(target_ip, p.port))

        # HTTP / HTTPS
        if "http" in svc or p.port in (80, 8080, 443, 8443):
            use_https = (p.port in (443, 8443)) or ("https" in svc)
            http_extra_findings.extend(
                http_checks.run_http_checks(target_ip, p.port, use_https=use_https)
            )

        # RTSP
        if "rtsp" in svc or p.port in (554, 8554):
            rtsp_extra_findings.extend(rtsp_checks.run_rtsp_checks(target_ip, p.port))

    all_findings = (
        iot_findings
        + cve_findings
        + mqtt_extra_findings
        + http_extra_findings
        + rtsp_extra_findings
    )
    return open_ports, all_findings
