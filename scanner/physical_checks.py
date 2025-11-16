"""
physical_checks.py
------------------

此模組是實體介面弱點檢查的占位檔。

實體介面如 UART、JTAG 或外露的除錯針腳可能允許攻擊者繞過軟體防護、讀取韌體或修改裝置設定。全面性的實體安全測試通常需要實際硬體操作，超出此網路型掃描器的能力範圍。本模組存在的目的是提供一致的 API，便於未來擴充。

函式
~~~~~

run_physical_checks(target_ip: str, open_ports: List[OpenPort]) -> List[Finding]
    評估實體安全弱點。
"""

from typing import List

from .models import Finding, OpenPort  # type: ignore


def run_physical_checks(target_ip: str, open_ports: List[OpenPort]) -> List[Finding]:
    """
    執行實體介面安全檢查。

    目前回傳空清單。真正的測試通常會檢查硬體是否有可存取的除錯針腳，並驗證相關的保護措施（例如鎖定的 bootloader）。
    """
    return []
