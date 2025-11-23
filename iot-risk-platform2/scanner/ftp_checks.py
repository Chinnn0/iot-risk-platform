"""
ftp_checks.py
----------------

FTP 服務的額外檢查。本模組的目標是進行輕量化的 FTP 服務探測，
以偵測匿名登入並警告明文傳輸問題。它會在可用時使用 Python 的
`ftplib`；若模組缺失或連線失敗，檢查會優雅地降級。

函式
~~~~~

run_ftp_checks(target_ip: str, port: int) -> List[Finding]
    執行 FTP 特定檢查並回傳弱點清單。

注意
~~~~~

FTP 本質上是不安全的協定：認證資料與內容均以明文傳輸。
除非透過外部加密層（例如 FTPS 或 VPN），否則不應在不可信的網路上公開 FTP。
匿名登入更進一步增加資料外洩或濫用的風險。
"""

from typing import List

from .models import Finding

try:
    # ftplib is part of the standard library and should always be
    # available.  Import here to allow for easy mocking in tests.
    import ftplib
except Exception:
    ftplib = None  # type: ignore


def run_ftp_checks(target_ip: str, port: int = 21) -> List[Finding]:
    """
    執行針對指定主機與埠的 FTP 服務檢查。

    參數
    ----
    target_ip: str
        目標裝置的 IPv4 位址。
    port: int, 選用
        預期運行 FTP 服務的 TCP 埠號，預設為 21。

    回傳值
    -------
    List[Finding]
        與 FTP 服務相關的弱點清單。若未檢測到弱點或無法執行檢查，
        則回傳空列表。
    """
    findings: List[Finding] = []
    # Always flag that FTP is plain text
    findings.append(
        Finding(
            severity="medium",
            category="FTP_PLAINTEXT",
            port=port,
            service="ftp",
            description="FTP 為明文傳輸協定，帳號密碼與資料可能被竊聽。",
            evidence=f"{target_ip}:{port} 提供 FTP 服務，FTP 在 TCP {port} 以明文傳送指令與資料。",
            suggestion="建議改用支援 TLS 的 FTPS 或 SFTP 服務，或將 FTP 僅限於可信任的內部網路。",
            source="ftp_checks",
        )
    )

    # 若 ftplib 無法載入就無法進一步測試匿名登入
    if ftplib is None:
        return findings

    # 嘗試匿名登入
    try:
        ftp = ftplib.FTP()
        ftp.connect(host=target_ip, port=port, timeout=5)
        # 若沒帶帳密就登入，ftplib 會使用 'anonymous' / ''
        ftp.login()
        # 若 login() 不拋例外，表示成功匿名登入
        findings.append(
            Finding(
                severity="high",
                category="FTP_ANONYMOUS_LOGIN",
                port=port,
                service="ftp",
                description="FTP 伺服器允許匿名登入，可能導致未授權的檔案存取或濫用。",
                evidence=f"於 {target_ip}:{port} 使用匿名登入成功連線 FTP 伺服器。",
                suggestion="關閉匿名登入功能，並為每個使用者設定強密碼，限制可存取的目錄與權限。",
                source="ftp_checks",
            )
        )
        try:
            ftp.quit()
        except Exception:
            pass
    except Exception:
        # 無法匿名登入，不產生該項 Finding
        pass
    return findings
