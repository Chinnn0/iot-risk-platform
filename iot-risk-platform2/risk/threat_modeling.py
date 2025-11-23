#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
risk/threat_modeling.py

提供與 IoT 弱點結果整合的「威脅建模」工具函式。

設計目標
--------
* 不直接依賴 SQLAlchemy，只假設物件具備屬性：
  - category
  - severity
  - port
  - service
  - cve_id (可為 None)
  - device_id (可為 None)
* 可以被單一設備風險評估使用，也可以被多掃描彙總使用。
* 輸出結構適合直接丟給 FastAPI / 前端使用。

核心概念
--------
1. 以弱點類別 (category) 對應至 Threat Template：
   - title：情境名稱
   - description：風險說明
   - stride：對應 STRIDE 類別
   - dread：預設的 DREAD 五項評分 (1~10)
   - attack_steps：簡短的攻擊路徑敘述

2. build_threat_scenarios(device, vulns)
   - 針對「單一設備」產出威脅建模結果。

3. aggregate_threats(vulns)
   - 針對「多台設備 / 多個掃描的弱點總合」產出彙總結果，
     用在風險評估報告 (/risk-analysis/report)。
"""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any, Dict, Iterable, List, Optional

# ---- STRIDE / DREAD 相關型別 ----

DreadDict = Dict[str, float]
StrideCounts = Dict[str, int]


# ---- Threat Template 定義 ----

# 每個 template_id 對應一組 STRIDE / DREAD 與描述。
# 分數只是合理預設，未來可依實務經驗微調。
THREAT_TEMPLATES: Dict[str, Dict[str, Any]] = {
    "HTTP_NO_TLS": {
        "title": "未加密的 Web 管理介面",
        "description": "設備僅提供 HTTP 明文管理介面，登入憑證與設定內容可能被攔截或竄改。",
        "stride": ["Information Disclosure", "Tampering"],
        "dread": {
            "Damage": 7,
            "Reproducibility": 6,
            "Exploitability": 6,
            "AffectedUsers": 5,
            "Discoverability": 8,
        },
        "attack_steps": [
            "攻擊者位於相同網段或可監聽到管理流量。",
            "攔截 HTTP 明文封包以取得管理帳號密碼或 Session。",
            "登入設備後竄改網路設定、重新導向流量或植入惡意組態。",
        ],
    },
    "TELNET_OPEN": {
        "title": "開放 Telnet 遠端管理介面",
        "description": "Telnet 使用明文傳輸，且常搭配弱密碼或預設帳密，容易被暴力破解或竊聽。",
        "stride": ["Spoofing", "Elevation of Privilege", "Information Disclosure"],
        "dread": {
            "Damage": 8,
            "Reproducibility": 7,
            "Exploitability": 7,
            "AffectedUsers": 6,
            "Discoverability": 7,
        },
        "attack_steps": [
            "掃描設備對外開放的 23/TCP 服務。",
            "嘗試使用預設帳密或暴力破解登入 Telnet。",
            "取得系統 Shell 權限後，進一步植入後門或橫向移動。",
        ],
    },
    "RTSP_OPEN": {
        "title": "RTSP 串流服務未妥善保護",
        "description": "RTSP 服務若缺乏驗證或密碼強度不足，可能被未授權者觀看影像串流或調整攝影機設定。",
        "stride": ["Information Disclosure", "Elevation of Privilege"],
        "dread": {
            "Damage": 6,
            "Reproducibility": 6,
            "Exploitability": 6,
            "AffectedUsers": 6,
            "Discoverability": 7,
        },
        "attack_steps": [
            "探測設備是否開放 RTSP 服務 (通常為 554/TCP)。",
            "嘗試使用公開的 RTSP URL 或弱密碼進行連線。",
            "存取即時影像、聲音或控制攝影機角度與設定。",
        ],
    },
    "HIGH_RISK_PORT_GROUP_OPEN": {
        "title": "高風險服務組合同時開放",
        "description": "設備同時開放多個常見攻擊目標（如 Telnet、FTP、舊版 Web 管理介面等），增加被入侵與橫向移動的機會。",
        "stride": ["Elevation of Privilege", "Tampering"],
        "dread": {
            "Damage": 8,
            "Reproducibility": 6,
            "Exploitability": 7,
            "AffectedUsers": 7,
            "Discoverability": 8,
        },
        "attack_steps": [
            "掃描設備開放的管理與檔案傳輸服務（例如 Telnet、FTP、Web）。",
            "針對較弱的服務進行攻擊（弱密碼、預設設定或已知漏洞）。",
            "取得一個服務的存取權限後，進一步利用其他服務進行橫向移動或權限提升。",
        ],
    },
    "TOO_MANY_OPEN_PORTS": {
        "title": "開放過多服務與通訊埠",
        "description": "設備開放的通訊埠數量遠超出正常需求，暴露過多攻擊面，增加被利用的機會。",
        "stride": ["Information Disclosure", "Tampering"],
        "dread": {
            "Damage": 6,
            "Reproducibility": 5,
            "Exploitability": 6,
            "AffectedUsers": 5,
            "Discoverability": 8,
        },
        "attack_steps": [
            "對設備進行完整的埠掃描以發現所有可用服務。",
            "分析每個開放服務的版本與配置，尋找可利用弱點。",
            "選擇影響最大或最容易成功的服務作為攻擊切入點。",
        ],
    },
    "HTTP_AND_HTTPS": {
        "title": "HTTP / HTTPS 混合使用風險",
        "description": "同時開放 HTTP 與 HTTPS 服務，若未妥善導轉或限制，使用者可能誤用 HTTP 而暴露敏感資訊。",
        "stride": ["Information Disclosure"],
        "dread": {
            "Damage": 5,
            "Reproducibility": 6,
            "Exploitability": 5,
            "AffectedUsers": 5,
            "Discoverability": 7,
        },
        "attack_steps": [
            "誘導使用者連到 HTTP 管理介面或 API。",
            "攔截或竄改明文流量以竊取憑證或操作命令。",
            "再利用竊取的憑證登入 HTTPS 管理介面。",
        ],
    },
    "CVE_GENERIC": {
        "title": "已知 CVE 弱點",
        "description": "掃描結果對應到一個或多個公開披露的 CVE 弱點，代表設備或服務存在已知安全缺陷。",
        "stride": ["Tampering", "Information Disclosure", "Elevation of Privilege"],
        "dread": {
            "Damage": 7,
            "Reproducibility": 7,
            "Exploitability": 7,
            "AffectedUsers": 6,
            "Discoverability": 7,
        },
        "attack_steps": [
            "利用公開的弱點資訊與 PoC 工具針對目標服務進行攻擊。",
            "取得未授權存取、竄改資料或中斷服務。",
            "擴大存取範圍至同網段其他設備。",
        ],
    },
    "GENERIC": {
        "title": "一般性配置弱點",
        "description": "此弱點代表設備存在潛在風險，建議依描述檢閱配置並採取加固措施。",
        "stride": ["Information Disclosure"],
        "dread": {
            "Damage": 4,
            "Reproducibility": 5,
            "Exploitability": 4,
            "AffectedUsers": 4,
            "Discoverability": 6,
        },
        "attack_steps": [
            "針對配置不當或保護不足的服務進行探測。",
            "利用弱點取得更多系統資訊或有限的未授權存取。",
            "結合其他漏洞或弱點升級為更嚴重的攻擊。",
        ],
    },
}


def _classify_vuln_template(vuln: Any) -> str:
    """
    依 Vulnerability 的欄位決定要套用哪一個 Threat Template。

    若 category 在 THREAT_TEMPLATES 中，直接使用。
    若有 cve_id，則使用 "CVE_GENERIC"。
    其餘則使用 "GENERIC"。
    """
    cat = (getattr(vuln, "category", None) or "").upper().strip()
    cve_id = getattr(vuln, "cve_id", None)

    if cat in THREAT_TEMPLATES:
        return cat
    if cve_id:
        return "CVE_GENERIC"
    return "GENERIC"


def _accumulate_dread(total: DreadDict, tpl_dread: DreadDict) -> None:
    """將 template 的 DREAD 分數累加進總表。"""
    for k, v in tpl_dread.items():
        total[k] = total.get(k, 0.0) + float(v or 0.0)


def _average_dread(total: DreadDict, count: int) -> DreadDict:
    """將累計 DREAD 分數除以次數，得到平均值。"""
    if count <= 0:
        return {k: 0.0 for k in ["Damage", "Reproducibility", "Exploitability", "AffectedUsers", "Discoverability"]}
    return {k: round(v / count, 2) for k, v in total.items()}


def build_threat_scenarios(device: Any, vulns: Iterable[Any]) -> Dict[str, Any]:
    """
    針對「單一設備」產生威脅建模結果。
    """
    device_summary = {
        "id": getattr(device, "id", None),
        "name": getattr(device, "name", None),
        "ip_address": getattr(device, "ip_address", None),
        "device_type": getattr(device, "device_type", None),
        "location": getattr(device, "location", None),
        "criticality": getattr(device, "criticality", None),
    }

    vulns = list(vulns)

    if not vulns:
        return {
            "device": device_summary,
            "stride_counts": {},
            "dread_average": {k: 0.0 for k in ["Damage", "Reproducibility", "Exploitability", "AffectedUsers", "Discoverability"]},
            "scenarios": [],
        }

    # STRIDE / DREAD 累計
    stride_counter: Counter = Counter()
    dread_total: DreadDict = {}

    scenario_map: Dict[str, Dict[str, Any]] = {}
    scenario_dread_sum: Dict[str, DreadDict] = defaultdict(dict)
    scenario_counts: Dict[str, int] = defaultdict(int)

    for v in vulns:
        key = _classify_vuln_template(v)
        tpl = THREAT_TEMPLATES.get(key, THREAT_TEMPLATES["GENERIC"])

        for s in tpl["stride"]:
            stride_counter[s] += 1

        _accumulate_dread(dread_total, tpl["dread"])

        scenario_counts[key] += 1
        scenario_d = scenario_dread_sum.setdefault(key, {})
        _accumulate_dread(scenario_d, tpl["dread"])

        if key not in scenario_map:
            scenario_map[key] = {
                "key": key,
                "title": tpl["title"],
                "description": tpl["description"],
                "stride": tpl["stride"],
                "attack_steps": tpl["attack_steps"],
                "related_vulns": [],
                "vuln_count": 0,
                "dread": {},
            }

        scenario_map[key]["related_vulns"].append(
            {
                "id": getattr(v, "id", None),
                "severity": getattr(v, "severity", None),
                "category": getattr(v, "category", None),
                "port": getattr(v, "port", None),
                "service": getattr(v, "service", None),
                "cve_id": getattr(v, "cve_id", None),
            }
        )
        scenario_map[key]["vuln_count"] += 1

    # 每個情境自己的 DREAD 平均
    for key, s in scenario_map.items():
        dread_sum = scenario_dread_sum.get(key, {})
        count = scenario_counts.get(key, 0)
        s["dread"] = _average_dread(dread_sum, count)

    total_count = sum(scenario_counts.values())
    dread_avg = _average_dread(dread_total, total_count)

    scenarios_sorted = sorted(
        scenario_map.values(),
        key=lambda x: (-x["vuln_count"], x["title"]),
    )

    return {
        "device": device_summary,
        "stride_counts": dict(stride_counter),
        "dread_average": dread_avg,
        "scenarios": scenarios_sorted,
    }


def aggregate_threats(vulns: Iterable[Any]) -> Dict[str, Any]:
    """
    用於多掃描彙總的威脅建模版本。
    """
    vulns = list(vulns)
    if not vulns:
        return {
            "stride_counts": {},
            "dread_average": {k: 0.0 for k in ["Damage", "Reproducibility", "Exploitability", "AffectedUsers", "Discoverability"]},
            "scenarios": [],
        }

    stride_counter: Counter = Counter()
    dread_total: DreadDict = {}
    scenario_map: Dict[str, Dict[str, Any]] = {}
    scenario_dread_sum: Dict[str, DreadDict] = defaultdict(dict)
    scenario_counts: Dict[str, int] = defaultdict(int)
    scenario_device_ids: Dict[str, set] = defaultdict(set)

    for v in vulns:
        key = _classify_vuln_template(v)
        tpl = THREAT_TEMPLATES.get(key, THREAT_TEMPLATES["GENERIC"])

        for s in tpl["stride"]:
            stride_counter[s] += 1

        _accumulate_dread(dread_total, tpl["dread"])

        scenario_counts[key] += 1
        scenario_d = scenario_dread_sum.setdefault(key, {})
        _accumulate_dread(scenario_d, tpl["dread"])

        dev_id = getattr(v, "device_id", None)
        if dev_id is not None:
            scenario_device_ids[key].add(dev_id)

        if key not in scenario_map:
            scenario_map[key] = {
                "key": key,
                "title": tpl["title"],
                "description": tpl["description"],
                "stride": tpl["stride"],
                "attack_steps": tpl["attack_steps"],
                "vuln_count": 0,
                "affected_device_count": 0,
                "dread": {},
            }

        scenario_map[key]["vuln_count"] += 1

    for key, s in scenario_map.items():
        dread_sum = scenario_dread_sum.get(key, {})
        count = scenario_counts.get(key, 0)
        s["dread"] = _average_dread(dread_sum, count)
        s["affected_device_count"] = len(scenario_device_ids.get(key, set()))

    total_count = sum(scenario_counts.values())
    dread_avg = _average_dread(dread_total, total_count)

    scenarios_sorted = sorted(
        scenario_map.values(),
        key=lambda x: (-x["vuln_count"], x["title"]),
    )

    return {
        "stride_counts": dict(stride_counter),
        "dread_average": dread_avg,
        "scenarios": scenarios_sorted,
    }


if __name__ == "__main__":
    # 簡單自我測試
    class DummyVuln:
        def __init__(self, id, category, severity="medium", port=None, service=None, cve_id=None, device_id=None):
            self.id = id
            self.category = category
            self.severity = severity
            self.port = port
            self.service = service
            self.cve_id = cve_id
            self.device_id = device_id

    class DummyDevice:
        def __init__(self, id=1, name="Test Device", ip_address="192.168.0.10",
                     device_type="router", location="Lab", criticality="high"):
            self.id = id
            self.name = name
            self.ip_address = ip_address
            self.device_type = device_type
            self.location = location
            self.criticality = criticality

    dummy_vulns = [
        DummyVuln(1, "HTTP_NO_TLS", port=80, service="http", device_id=1),
        DummyVuln(2, "TELNET_OPEN", port=23, service="telnet", device_id=1),
        DummyVuln(3, "CVE", severity="high", cve_id="CVE-2023-0001", device_id=1),
    ]

    dev = DummyDevice()
    per_device = build_threat_scenarios(dev, dummy_vulns)
    print("Per-device threat modeling:", per_device)

    agg = aggregate_threats(dummy_vulns)
    print("Aggregate threat modeling:", agg)
