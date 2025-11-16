"""
wifi_checks.py
--------------

此模組為無線介面弱點檢查的占位檔。

許多 IoT 裝置提供無線介面，例如 Wi‑Fi 或低功耗藍牙（BLE）。
若設定不當（例如使用弱加密）、保留預設 SSID／密鑰，或存在協定
漏洞，都可能造成風險。偵測這些問題通常需要與無線電接口互動，
已超出這個簡易掃描器的範疇。本 stub 的存在是為了讓 engine
可以在未來串接無線檢查時保持介面一致。

函式
~~~~~

run_wifi_checks(target_ip: str, open_ports: List[OpenPort]) -> List[Finding]
    評估無線介面潛在弱點。
"""

from typing import List

from .models import Finding, OpenPort  # type: ignore


def run_wifi_checks(target_ip: str, open_ports: List[OpenPort]) -> List[Finding]:
    """
    執行 Wi‑Fi／BLE 相關檢查。

    目前此函式僅回傳空清單。真正的實作可以掃描裝置所
    廣播的 SSID、檢查 WPA 設定，或測試藍牙配對漏洞。
    """
    return []
