"""
import_iot_cves.py

離線從 NVD 匯入「跟 IoT 資安設備相關」的 CVE，
存成本地資料庫的 CVE 知識庫（cve_library 表）。

使用方式（在專案根目錄）：

    # 建議先設定 NVD API Key（沒有也可以，只是速率很慢、容易被限流）
    set NVD_API_KEY=你的APIKEY   # Windows PowerShell 用 $env:NVD_API_KEY="..."

    # 匯入 2018~2025 的 IoT 相關 CVE
    python -m tools.import_iot_cves --start-year 2018 --end-year 2025

你可以視需要調整：
- 年份範圍
- 關鍵字集合（協定 / 產品 / 品牌）
"""

import os
import time
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Iterable, Tuple, Set

import requests
from sqlalchemy import (
    Column,
    Integer,
    String,
    Float,
    DateTime,
    Text,
    Boolean,
)
from sqlalchemy.orm import Session

# 依照你的專案結構來 import
from etl.database import engine, SessionLocal, init_db
from etl.schema import Base
from risk.cve_client import NVD_API_URL, cvss_to_severity


# ---------------------------------------------------------------------------
# 1. SQLAlchemy 模型：CveLibrary
# ---------------------------------------------------------------------------

class CveLibrary(Base):
    """
    本地 IoT CVE 知識庫資料表。

    每一筆代表一個 CVE，並附帶：
    - 基本欄位（描述、CVSS、時間）
    - IoT 相關標記
    - 標籤（協定 / 裝置類型 / 品牌）
    - CPE URI 字串（選填）
    """
    __tablename__ = "cve_library"

    id = Column(Integer, primary_key=True, index=True)
    cve_id = Column(String(32), unique=True, index=True, nullable=False)

    summary = Column(String(1024), nullable=True)
    description = Column(Text, nullable=True)

    cvss_base_score = Column(Float, nullable=True)
    severity = Column(String(16), nullable=True)

    published_date = Column(DateTime, nullable=True)
    last_modified_date = Column(DateTime, nullable=True)

    is_iot = Column(Boolean, default=True)

    # 逗號分隔的標籤字串，舉例："mqtt,http,router"
    protocol_tags = Column(String(255), nullable=True)
    device_tags = Column(String(255), nullable=True)
    brand_tags = Column(String(255), nullable=True)

    # 原始 CPE URI 清單（可存成 JSON 字串或直接用換行分隔）
    cpe_uris = Column(Text, nullable=True)

    # 來源資訊，如：protocol/device/brand
    source_tags = Column(String(255), nullable=True)

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(
        DateTime,
        default=datetime.utcnow,
        onupdate=datetime.utcnow,
    )


# ---------------------------------------------------------------------------
# 2. IoT 關鍵字策略（協定 / 產品 / 品牌）
# ---------------------------------------------------------------------------

# 協定面：key = protocol tag, value = 對應關鍵字清單
PROTOCOL_KEYWORDS: Dict[str, List[str]] = {
    # MQTT
    "mqtt": [
        "mqtt",
        "mqtt broker",
        "unauthenticated mqtt",
        "mosquitto mqtt",
        "iot mqtt",
    ],
    # CoAP
    "coap": [
        "coap",
        "constrained application protocol",
        "coap iot",
    ],
    # HTTP / Web 管理介面
    "http": [
        "router web interface",
        "ip camera web interface",
        "http admin interface",
        "web management interface",
        "web admin",
    ],
    # RTSP
    "rtsp": [
        "rtsp camera",
        "rtsp ip camera",
        "rtsp unauthenticated",
        "rtsp video stream",
    ],
    # Telnet
    "telnet": [
        "telnet default password router",
        "telnet iot",
        "telnet hardcoded credentials",
    ],
    # UPnP / SSDP
    "upnp": [
        "upnp router",
        "upnp device",
        "upnp iot",
        "ssdp upnp",
        "upnp nat traversal",
        "upnp remote code execution",
    ],
    # Zigbee
    "zigbee": [
        "zigbee",
        "zigbee smart home",
        "zigbee light bulb",
        "zigbee gateway",
    ],
    # Z-Wave
    "z-wave": [
        "z-wave",
        "zwave",
        "z-wave smart lock",
        "z-wave controller",
    ],
    # Bluetooth / BLE
    "bluetooth": [
        "bluetooth",
        "bluetooth headset",
        "bluetooth pairing",
    ],
    "ble": [
        "bluetooth low energy",
        "ble iot",
        "ble smart lock",
        "ble wearable",
    ],
    # Wi-Fi / WPS
    "wifi": [
        "wifi router wps",
        "wifi router vulnerability",
        "wireless router",
        "wps pin",
    ],
}

# 產品面：key = device tag, value = 對應關鍵字清單
DEVICE_TYPE_KEYWORDS: Dict[str, List[str]] = {
    # IP 攝影機
    "ip-camera": [
        "ip camera",
        "network camera",
        "ip security camera",
        "cctv camera",
        "smart camera",
        "wifi camera",
        "ip camera iot",
    ],
    # NVR / DVR
    "nvr": [
        "nvr",
        "network video recorder",
    ],
    "dvr": [
        "dvr",
        "digital video recorder",
    ],
    # 家用路由器
    "router": [
        "home router",
        "wireless router",
        "broadband router",
        "wifi router",
        "router iot",
    ],
    # 智慧插座 / 插頭
    "smart-plug": [
        "smart plug",
        "wifi plug",
        "smart socket",
        "smart home plug",
        "smart plug iot",
    ],
    # 智慧家電
    "smart-home": [
        "smart home",
        "smart appliance",
        "smart tv",
        "smart thermostat",
    ],
    # NAS
    "nas": [
        "nas storage",
        "network attached storage",
        "home nas",
        "soho nas",
        "nas iot",
    ],
    # 智慧門鎖
    "smart-lock": [
        "smart lock",
        "door lock",
        "rfid door lock",
        "bluetooth lock",
    ],
    # IoT Gateway / Hub
    "iot-gateway": [
        "iot gateway",
        "iot hub",
        "home automation hub",
    ],
}

# 品牌面：key = brand tag, value = 對應關鍵字清單（偏台灣常見或台灣人常用）
BRAND_KEYWORDS: Dict[str, List[str]] = {
    # 路由器 / 網通
    "d-link": [
        "d-link router",
        "dlink router",
        "d-link dir-",
        "dlink dsl-",
    ],
    "asus": [
        "asus router",
        "asuswrt",
        "asus rt-ac",
        "asus rt-ax",
    ],
    "tp-link": [
        "tp-link router",
        "tplink router",
        "tp-link archer",
    ],
    "tenda": [
        "tenda router",
    ],
    "totolink": [
        "totolink router",
    ],
    "netgear": [
        "netgear router",
    ],
    "linksys": [
        "linksys router",
    ],

    # 攝影機 / NVR / DVR
    "hikvision": [
        "hikvision ip camera",
        "hikvision camera",
        "hikvision dvr",
        "hikvision nvr",
    ],
    "dahua": [
        "dahua ip camera",
        "dahua nvr",
        "dahua dvr",
    ],
    "vivotek": [
        "vivotek ip camera",
        "vivotek network camera",
    ],
    "axis": [
        "axis ip camera",
    ],
    "uniview": [
        "uniview ip camera",
    ],
    "reolink": [
        "reolink ip camera",
    ],

    # NAS
    "qnap": [
        "qnap nas",
        "qnap qts",
        "qnap firmware",
    ],
    "synology": [
        "synology nas",
        "synology dsm",
    ],
}


# ---------------------------------------------------------------------------
# 3. NVD API 呼叫與日期切片
# ---------------------------------------------------------------------------

DEFAULT_START_YEAR = 2018
DEFAULT_END_YEAR = datetime.utcnow().year
RESULTS_PER_PAGE = 2000  # 官方建議的預設值
REQUEST_SLEEP_SECONDS = 6  # 官方建議：每次請求間隔約 6s，減輕 NVD 負載


def iter_date_ranges(start_year: int, end_year: int, window_days: int = 120) -> Iterable[Tuple[datetime, datetime]]:
    """
    產生從 start_year 到 end_year 之間，符合 NVD 限制的日期區間（最多 120 天一段）。
    """
    start_dt = datetime(start_year, 1, 1)
    end_dt = datetime(end_year, 12, 31, 23, 59, 59)

    cur = start_dt
    while cur <= end_dt:
        window_end = cur + timedelta(days=window_days - 1)
        if window_end > end_dt:
            window_end = end_dt
        yield cur, window_end
        cur = window_end + timedelta(seconds=1)


def call_nvd(keyword: str, start: datetime, end: datetime, start_index: int, api_key: Optional[str]) -> Optional[Dict]:
    """
    呼叫 NVD CVE 2.0 API，一次回傳一頁結果。
    符合 2.0 規則：
    - API key 放在 Header：apiKey
    - URL 使用 /cves/2.0/（尾巴有 /）
    """
    # 參數
    params = {
        "keywordSearch": keyword,
        "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "pubEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000"),
        "resultsPerPage": RESULTS_PER_PAGE,
        "startIndex": start_index,
        # 可選：不拿已拒絕的 CVE
        # "noRejected": "true",
    }

    # Header – 這才是 2.0 正規用法
    headers = {
        "Accept": "application/json",
    }
    if api_key:
        headers["apiKey"] = api_key

    # 確保 URL 尾巴有一個 "/"（符合官方範例）
    url = NVD_API_URL.rstrip("/") + "/"

    try:
        resp = requests.get(url, params=params, headers=headers, timeout=30)
        print(
            f"[NVD] keyword='{keyword}' {start.date()}~{end.date()} "
            f"startIndex={start_index} status={resp.status_code}"
        )
        if resp.status_code != 200:
            # 這裡只印前 200 字，避免整個 HTML 灌爆 console
            print(f"[NVD]   ⚠ 非 200 回應（{resp.status_code}）：{resp.text[:200]}")
            return None
        return resp.json()
    except Exception as e:
        print(f"[NVD]   ⚠ 呼叫失敗：{e}")
        return None



# ---------------------------------------------------------------------------
# 4. 將 NVD 回傳的單筆 CVE 寫入 / 更新到 CveLibrary
# ---------------------------------------------------------------------------

def _merge_tag_field(old_value: Optional[str], new_tags: Set[str]) -> str:
    """
    將既有的逗號分隔字串與新的標籤集合合併。
    """
    existing: Set[str] = set()
    if old_value:
        existing = {t.strip() for t in old_value.split(",") if t.strip()}
    combined = existing.union({t for t in new_tags if t})
    return ",".join(sorted(combined)) if combined else ""


def _extract_first_english_description(desc_list: List[Dict]) -> str:
    """
    從 NVD descriptions 陣列中找英文描述；若沒有就取第一筆。
    """
    if not desc_list:
        return ""
    # 先找 lang=en 的
    for d in desc_list:
        if d.get("lang") == "en" and d.get("value"):
            return d["value"]
    # 沒有英文就取第一筆有 value 的
    for d in desc_list:
        if d.get("value"):
            return d["value"]
    return ""


def upsert_cve_from_nvd(
    db: Session,
    item: Dict,
    protocol_tag: Optional[str],
    device_tag: Optional[str],
    brand_tag: Optional[str],
    source_label: str,
) -> None:
    """
    將 NVD vulnerabilities[] 裡的一個 item 轉成 CveLibrary 紀錄。
    """
    try:
        cve = item["cve"]
        cve_id = cve["id"]
    except Exception:
        return

    # 解析描述
    desc_list = cve.get("descriptions") or []
    full_desc = _extract_first_english_description(desc_list)
    summary = (full_desc[:200] + "...") if len(full_desc) > 200 else full_desc

    # 解析 CVSS 分數
    metrics = cve.get("metrics") or {}
    base_score = None

    try:
        if "cvssMetricV31" in metrics:
            base_score = metrics["cvssMetricV31"][0]["cvssData"]["baseScore"]
        elif "cvssMetricV30" in metrics:
            base_score = metrics["cvssMetricV30"][0]["cvssData"]["baseScore"]
        elif "cvssMetricV2" in metrics:
            base_score = metrics["cvssMetricV2"][0]["cvssData"]["baseScore"]
    except Exception:
        base_score = None

    if base_score is not None:
        try:
            base_score = float(base_score)
        except (TypeError, ValueError):
            base_score = None

    severity = cvss_to_severity(base_score)

    # 發布 / 修改時間
    published_date = None
    last_modified_date = None
    try:
        pub_str = cve.get("published") or cve.get("publishedDate")
        if pub_str:
            published_date = datetime.fromisoformat(pub_str.replace("Z", "+00:00"))
    except Exception:
        published_date = None

    try:
        mod_str = cve.get("lastModified") or cve.get("lastModifiedDate")
        if mod_str:
            last_modified_date = datetime.fromisoformat(mod_str.replace("Z", "+00:00"))
    except Exception:
        last_modified_date = None

    # CPE URI 列表（NVD 2.0 有時是 dict，有時是 list）
    cpe_uris: List[str] = []
    configs = cve.get("configurations") or []

    nodes: List[dict] = []

    if isinstance(configs, dict):
        # 常見結構：{"nodes": [ {...}, {...} ]}
        nodes = configs.get("nodes") or []
    elif isinstance(configs, list):
        # 另一種情況：直接就是 nodes list
        nodes = configs
    else:
        nodes = []

    for node in nodes:
        if not isinstance(node, dict):
            continue
        matches = node.get("cpeMatch") or node.get("cpe_match") or []
        for match in matches:
            if not isinstance(match, dict):
                continue
            uri = match.get("criteria") or match.get("cpe23Uri")
            if uri:
                cpe_uris.append(uri)

    cpe_string = "\n".join(sorted(set(cpe_uris))) if cpe_uris else None


    # 從 DB 查是否已存在
    obj: Optional[CveLibrary] = (
        db.query(CveLibrary)
        .filter(CveLibrary.cve_id == cve_id)
        .one_or_none()
    )

    if obj is None:
        obj = CveLibrary(
            cve_id=cve_id,
            summary=summary,
            description=full_desc,
            cvss_base_score=base_score,
            severity=severity,
            published_date=published_date,
            last_modified_date=last_modified_date,
            is_iot=True,
            protocol_tags="",
            device_tags="",
            brand_tags="",
            cpe_uris=cpe_string,
            source_tags=source_label,
        )
        db.add(obj)
    else:
        # 更新欄位（保留比較新的/合理的資料）
        obj.summary = summary or obj.summary
        obj.description = full_desc or obj.description
        obj.cvss_base_score = base_score if base_score is not None else obj.cvss_base_score
        obj.severity = severity or obj.severity
        obj.published_date = published_date or obj.published_date
        obj.last_modified_date = last_modified_date or obj.last_modified_date
        obj.is_iot = True if obj.is_iot is None else obj.is_iot
        if cpe_string:
            # 合併 CPE
            old = obj.cpe_uris or ""
            merged = set(old.splitlines()) if old else set()
            merged.update(cpe_uris)
            obj.cpe_uris = "\n".join(sorted(merged))

        # 合併來源標籤
        obj.source_tags = _merge_tag_field(obj.source_tags, {source_label})

    # 合併 protocol / device / brand 標籤
    if protocol_tag:
        obj.protocol_tags = _merge_tag_field(obj.protocol_tags, {protocol_tag})
    if device_tag:
        obj.device_tags = _merge_tag_field(obj.device_tags, {device_tag})
    if brand_tag:
        obj.brand_tags = _merge_tag_field(obj.brand_tags, {brand_tag})

    obj.updated_at = datetime.utcnow()


# ---------------------------------------------------------------------------
# 5. 批次匯入流程
# ---------------------------------------------------------------------------

def import_by_keyword_group(
    db: Session,
    group_name: str,
    keywords_map: Dict[str, List[str]],
    start_year: int,
    end_year: int,
    api_key: Optional[str],
) -> None:
    """
    針對某一個「維度」（group_name: protocol / device / brand），
    用 keywords_map 的 key 當 tag，value 是實際丟給 NVD 的關鍵字清單。

    例如：
    - group_name = "protocol"
    - keywords_map = PROTOCOL_KEYWORDS
    """
    print(f"\n========== 開始匯入 {group_name} 維度 ==========")

    total_inserted = 0
    date_ranges = list(iter_date_ranges(start_year, end_year))

    for tag, keywords in keywords_map.items():
        print(f"\n---- [{group_name}] tag={tag} ----")
        for kw in keywords:
            print(f"[{group_name}] 關鍵字='{kw}'")
            for (start_dt, end_dt) in date_ranges:
                start_index = 0
                while True:
                    data = call_nvd(kw, start_dt, end_dt, start_index, api_key)
                    if not data:
                        break

                    vulns = data.get("vulnerabilities", [])
                    if not vulns:
                        break

                    for item in vulns:
                        if group_name == "protocol":
                            upsert_cve_from_nvd(
                                db,
                                item,
                                protocol_tag=tag,
                                device_tag=None,
                                brand_tag=None,
                                source_label="protocol",
                            )
                        elif group_name == "device":
                            upsert_cve_from_nvd(
                                db,
                                item,
                                protocol_tag=None,
                                device_tag=tag,
                                brand_tag=None,
                                source_label="device",
                            )
                        elif group_name == "brand":
                            upsert_cve_from_nvd(
                                db,
                                item,
                                protocol_tag=None,
                                device_tag=None,
                                brand_tag=tag,
                                source_label="brand",
                            )
                        total_inserted += 1

                    db.commit()

                    results_per_page = data.get("resultsPerPage", RESULTS_PER_PAGE)
                    total_results = data.get("totalResults", 0)

                    start_index += results_per_page
                    if start_index >= total_results:
                        break

                    # 避免壓爆 NVD
                    time.sleep(REQUEST_SLEEP_SECONDS)

                # 每一段日期結束稍微休息一下
                time.sleep(1)

    print(f"\n========== {group_name} 維度匯入完成，累計處理 {total_inserted} 筆（含重覆更新） ==========")


# ---------------------------------------------------------------------------
# 6. main()
# ---------------------------------------------------------------------------

def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="從 NVD 匯入 IoT 相關 CVE 至本地 cve_library 資料表"
    )
    parser.add_argument("--start-year", type=int, default=DEFAULT_START_YEAR, help="起始年份（預設 2018）")
    parser.add_argument("--end-year", type=int, default=DEFAULT_END_YEAR, help="結束年份（預設今年）")
    parser.add_argument(
        "--dimension",
        type=str,
        choices=["all", "protocol", "device", "brand"],
        default="all",
        help="要匯入的維度（預設 all）",
    )

    args = parser.parse_args()

    start_year = args.start_year
    end_year = args.end_year
    dimension = args.dimension

    if end_year < start_year:
        raise SystemExit("end-year 不可以小於 start-year")

    api_key = os.getenv("NVD_API_KEY")
    if not api_key:
        print("⚠ 注意：未設定 NVD_API_KEY，將以匿名模式呼叫 API，速率限制會非常嚴格，建議申請 API Key。")

    # 建表（包含 cve_library）
    init_db()
    Base.metadata.create_all(bind=engine)

    db = SessionLocal()
    try:
        if dimension in ("all", "protocol"):
            import_by_keyword_group(
                db,
                group_name="protocol",
                keywords_map=PROTOCOL_KEYWORDS,
                start_year=start_year,
                end_year=end_year,
                api_key=api_key,
            )

        if dimension in ("all", "device"):
            import_by_keyword_group(
                db,
                group_name="device",
                keywords_map=DEVICE_TYPE_KEYWORDS,
                start_year=start_year,
                end_year=end_year,
                api_key=api_key,
            )

        if dimension in ("all", "brand"):
            import_by_keyword_group(
                db,
                group_name="brand",
                keywords_map=BRAND_KEYWORDS,
                start_year=start_year,
                end_year=end_year,
                api_key=api_key,
            )

    finally:
        db.close()


if __name__ == "__main__":
    main()
