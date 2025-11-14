# scanner/http_checks.py
"""
針對 HTTP/HTTPS 管理介面的額外檢查：

目前做的事情：
1. 嘗試對 http(s)://IP:port/ 發送 GET 請求
2. 檢查是否缺少常見安全標頭：
   - Strict-Transport-Security
   - X-Frame-Options
   - X-Content-Type-Options

注意：
- 需要安裝 requests 套件：pip install requests
- 若未安裝 requests，本模組會直接回傳空清單，不會讓系統炸掉
"""

from typing import List

from .models import Finding

try:
    import requests
except ImportError:
    requests = None


def run_http_checks(target_ip: str, port: int, use_https: bool = False) -> List[Finding]:
    """
    給 scanner.engine.run_scan() 呼叫的入口。

    參數：
    - target_ip: 目標設備 IP
    - port:      HTTP/HTTPS 服務所在 port
    - use_https: True 時使用 https://，False 時使用 http://

    回傳：
    - List[Finding]，可能為空列表
    """
    findings: List[Finding] = []

    if requests is None:
        # 沒裝 requests，就不做 HTTP 深度檢查，避免 ImportError
        return findings

    scheme = "https" if use_https else "http"
    url = f"{scheme}://{target_ip}:{port}/"

    try:
        # https 時為了避免自簽憑證造成錯誤，先關掉驗證
        if use_https:
            resp = requests.get(url, timeout=5, verify=False)
        else:
            resp = requests.get(url, timeout=5)
    except Exception:
        # 連線失敗就不產生額外 Finding，避免誤報
        return findings

    # 檢查常見安全標頭是否缺少
    security_headers = [
        "Strict-Transport-Security",
        "X-Frame-Options",
        "X-Content-Type-Options",
    ]
    missing = [h for h in security_headers if h not in resp.headers]

    if missing:
        findings.append(
            Finding(
                severity="low",
                category="HTTP_MISSING_SECURITY_HEADERS",
                port=port,
                service=scheme,
                description=(
                    "HTTP/HTTPS 回應缺少常見安全標頭，可能增加被點擊劫持或 MIME 類型混淆攻擊的風險。"
                ),
                evidence=(
                    f"對 {url} 發出 GET 請求，回應標頭中缺少："
                    + ", ".join(missing)
                    + "。"
                ),
                suggestion=(
                    "建議在 Web 伺服器或反向代理上設定："
                    "Strict-Transport-Security, X-Frame-Options, "
                    "X-Content-Type-Options 等安全標頭，以提升瀏覽器端防護能力。"
                ),
                source="http_checks",
            )
        )

    return findings
