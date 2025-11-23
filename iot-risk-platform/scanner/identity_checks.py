"""
identity_checks.py
--------------------

身分驗證與密碼安全檢查的占位模組。

IoT 裝置經常出貨時帶有預設憑證或弱密碼政策。
此模組旨在執行額外探測，例如預設或弱密碼、認證繞過，
或缺失帳號鎖定策略等。

目前此模組返回空列表。在實作中，你可以嘗試用已知預設密碼
登入、檢查 HTTP 登入表單是否缺乏 CAPTCHA 或多因素認證，
或者整合外部密碼稽核工具。所有這些動作僅應在具明確授權的環境中進行。

函式
~~~~~

run_identity_checks(target_ip: str, open_ports: List[OpenPort]) -> List[Finding]
    評估與身分驗證及密碼相關的弱點。
"""

from typing import List

from .models import Finding, OpenPort  # type: ignore


def run_identity_checks(target_ip: str, open_ports: List[OpenPort]) -> List[Finding]:
    """
    執行身分／密碼相關檢查。

    此 stub 回傳空清單。擴充此函式可用來測試預設憑證、弱密碼、
    缺少帳號鎖定等機制。

    參數
    ----
    target_ip : str
        被測試裝置的 IP 位址。
    open_ports : List[OpenPort]
        偵測到的開放埠列表。

    回傳
    ----
    List[Finding]
        說明身分／認證問題的 Finding 清單。
    """
    findings: List[Finding] = []
    # Future implementations could be added here
    return findings
