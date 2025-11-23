# risk/device_fingerprint.py
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class DeviceProfile:
    """
    掃描出來後，對設備做的一個「輪廓描述」。

    role:  大致類型，例如 router / camera / gateway / server / generic_iot
    os_family: 推測作業系統或平台，例如 linux / embedded / windows / unknown
    brand:    推測品牌名稱（若抓不到就 None）
    tags:     補充標籤，用來對 cve_library 的 device_tags / brand_tags 過濾
    """
    role: str
    os_family: str = "unknown"
    brand: Optional[str] = None
    tags: List[str] = field(default_factory=list)


KNOWN_BRANDS = [
    "d-link", "dlink", "tplink", "tp-link", "hikvision", "totolink",
    "netgear", "cisco", "ruckus", "zyxel", "asus", "edimax",
    "ubiquiti", "mikrotik", "huawei"
]


def _guess_os_family(device_info: Dict[str, Any], open_ports: List[Any]) -> str:
    os_field = (device_info.get("os") or "").lower()
    if "linux" in os_field or "ubuntu" in os_field or "debian" in os_field:
        return "linux"
    if "windows" in os_field:
        return "windows"
    if "openwrt" in os_field:
        return "embedded-linux"

    # 從 banner 猜（很粗糙，之後可以再加強）
    for p in open_ports:
        banner = (getattr(p, "banner", None) or "").lower()
        if "linux" in banner or "ubuntu" in banner or "openwrt" in banner:
            return "linux"
        if "win32" in banner or "microsoft" in banner:
            return "windows"

    return "unknown"


def _guess_role(device_info: Dict[str, Any], open_ports: List[Any]) -> str:
    """
    根據：device_type + 開啟的服務，粗略猜測設備扮演的角色。
    """
    dev_type = (device_info.get("device_type") or "").lower()

    ports = {getattr(p, "port", None) for p in open_ports}
    services = {(getattr(p, "service", None) or "").lower() for p in open_ports}

    # 若使用者自己就有標 device_type，可以優先參考
    if any(x in dev_type for x in ["router", "網路閘道", "gateway"]):
        return "router"
    if any(x in dev_type for x in ["camera", "ipcam", "攝影機"]):
        return "camera"
    if "server" in dev_type:
        return "server"

    # 根據開放服務粗略判斷
    if 554 in ports or "rtsp" in services:
        return "camera"
    if 1883 in ports or "mqtt" in services:
        return "gateway"
    if 80 in ports and 3306 in ports:
        return "server"
    if 80 in ports and 23 in ports:
        return "router"

    return "generic_iot"


def _guess_brand(device_info: Dict[str, Any], open_ports: List[Any]) -> Optional[str]:
    """
    從 name / banner 裡面撈出可能的品牌名稱。
    """
    name = (device_info.get("name") or "").lower()
    candidates = []

    for b in KNOWN_BRANDS:
        if b in name:
            candidates.append(b)

    for p in open_ports:
        banner = (getattr(p, "banner", None) or "").lower()
        for b in KNOWN_BRANDS:
            if b in banner:
                candidates.append(b)

    if not candidates:
        return None

    # 最簡單做法：回第一個命中的（你之後可以改成統計次數）
    return candidates[0]


def build_device_profile(
    device_info: Dict[str, Any],
    open_ports: List[Any],
) -> DeviceProfile:
    """
    對單一設備產生 DeviceProfile。

    你可以在 app.py 的掃描流程裡呼叫：
        profile = build_device_profile(device_info, open_ports)
        device_info["device_profile"] = profile
    """
    role = _guess_role(device_info, open_ports)
    os_family = _guess_os_family(device_info, open_ports)
    brand = _guess_brand(device_info, open_ports)

    tags: List[str] = ["iot", role]
    if os_family != "unknown":
        tags.append(os_family)
    if brand:
        tags.append(brand)

    # 若使用者有填 device_type，可以拆幾個關鍵字進來
    dev_type = (device_info.get("device_type") or "").lower()
    for kw in ["router", "camera", "gateway", "sensor", "server"]:
        if kw in dev_type and kw not in tags:
            tags.append(kw)

    return DeviceProfile(
        role=role,
        os_family=os_family,
        brand=brand,
        tags=tags,
    )
