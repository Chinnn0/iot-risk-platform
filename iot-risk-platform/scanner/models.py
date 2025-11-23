from dataclasses import dataclass
from typing import Optional


@dataclass
class OpenPort:
    """
    用來描述掃描到的一個開放 Port。
    - port:    連接埠號碼
    - service: nmap 或 fallback 推測出的服務名稱（http / https / telnet / mqtt / rtsp ...）
    - banner:  nmap 抓到的 product/version/extrainfo 字串（若有）
    """
    port: int
    service: Optional[str] = None
    banner: Optional[str] = None


@dataclass
class Finding:
    """
    用來描述一條弱點或風險。
    - severity:  critical / high / medium / low
    - category:  類型（HTTP_NO_TLS / TELNET_OPEN / MQTT_OPEN / RTSP_OPEN / CVE ...）
    - port:      發生在哪個 port（若有）
    - service:   服務名稱（http / telnet / mqtt / rtsp ...）
    - description: 弱點描述
    - evidence:    證據（哪些 port / banner / 行為）
    - suggestion:  建議修補做法

    - cve_id:           若有對應 CVE，就填在這裡（例如 "CVE-2019-0001"）
    - cvss_base_score:  若有 CVSS base score，就填 0~10 的值
    - source:           這條 Finding 的來源（"iot_rule" / "cve_mapping" / "external_scanner" 等）
    """
    severity: str
    category: str
    port: Optional[int]
    service: Optional[str]
    description: str
    evidence: str
    suggestion: str

    cve_id: Optional[str] = None
    cvss_base_score: Optional[float] = None
    source: Optional[str] = None
