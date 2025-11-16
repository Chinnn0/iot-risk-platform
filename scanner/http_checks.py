# scanner/http_checks.py
"""
針對 HTTP/HTTPS 管理介面的額外檢查：

目前做的事情：
1. 嘗試對 http(s)://IP:port/ 發送 GET 請求
2. 檢查是否缺少常見安全標頭：
   - Strict-Transport-Security
   - X-Frame-Options
   - X-Content-Type-Options
   - Content-Security-Policy
   - Referrer-Policy
   - Permissions-Policy
   - X-XSS-Protection
3. 嘗試判斷是否為登入頁面（有 password 欄位 / login / 登入 關鍵字）
4. 若登入頁面跑在 HTTP（非 HTTPS），標記為「明文登入」高風險
5. 掃描一些常見管理路徑（/admin, /login, /config ...）

注意：
- 需要安裝 requests 套件：pip install requests
- 若未安裝 requests，本模組會直接回傳空清單，不會讓系統炸掉
"""

from typing import List

from .models import Finding

try:
    import requests

    # 關閉 HTTPS 驗證警告（因為在測試環境常會遇到自簽憑證）
    try:
        requests.packages.urllib3.disable_warnings()  # type: ignore[attr-defined]
    except Exception:
        pass
except ImportError:
    requests = None  # type: ignore[assignment]


# 必備安全標頭
REQUIRED_HEADERS = [
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
]

# 建議安全標頭
RECOMMENDED_HEADERS = [
    "content-security-policy",
    "referrer-policy",
    "permissions-policy",
    "x-xss-protection",
]

# 常見管理介面路徑
COMMON_ADMIN_PATHS = [
    "/admin",
    "/login",
    "/manage",
    "/config",
    "/setup",
    "/system",
    "/cgi-bin/",
    "/debug",
]

# 登入／管理介面關鍵字
LOGIN_KEYWORDS = [
    "login",
    "sign in",
    "signin",
    "password",
    "登入",
    "管理介面",
    "管理後台",
]


def _safe_get(url: str, timeout: float = 3.0):
    """
    安全地對指定 URL 發送 GET 請求。
    任何錯誤都吞掉，回傳 None。
    """
    if requests is None:
        return None

    try:
        resp = requests.get(
            url,
            timeout=timeout,
            verify=False,       # 在測試環境常會遇到自簽憑證
            allow_redirects=True,
        )
        return resp
    except Exception:
        return None


def _looks_like_login_page(text: str) -> bool:
    """
    粗略判斷這是否像登入頁面：
    - 有 <input type="password">
    - 或 name="password"
    - 或出現 login/登入 等關鍵字
    """
    lower = text.lower()
    if "type=\"password\"" in lower or "type='password'" in lower:
        return True
    if "name=\"password\"" in lower or "name='password'" in lower:
        return True

    for kw in LOGIN_KEYWORDS:
        if kw.lower() in lower:
            return True

    return False


def run_http_checks(target_ip: str, port: int, use_https: bool = False) -> List[Finding]:
    """
    對 HTTP/HTTPS 管理介面做額外檢查。

    :param target_ip: 目標 IP
    :param port:      目標 Port（80/443/8080/8443...）
    :param use_https: True 則用 https://，False 則用 http://
    """
    findings: List[Finding] = []

    if requests is None:
        # 若環境沒有安裝 requests，就直接跳過 HTTP 檢查
        return findings

    scheme = "https" if use_https else "http"
    base_url = f"{scheme}://{target_ip}:{port}"
    root_url = base_url + "/"

    # 1) 先對根路徑送一個 GET /
    resp = _safe_get(root_url)
    if resp is None:
        # 無法連線就不做後續檢查
        return findings

    # --------------------------------------
    # (A) 檢查安全標頭缺失
    # --------------------------------------
    headers = {k.lower(): v for k, v in resp.headers.items()}

    missing_required = [h for h in REQUIRED_HEADERS if h not in headers]
    missing_recommended = [h for h in RECOMMENDED_HEADERS if h not in headers]

    if missing_required or missing_recommended:
        # 如果是 HTTPS 服務，缺少 HSTS 更值得提醒；HTTP 則可以是 medium
        if use_https:
            severity = "low"
        else:
            severity = "medium"

        evidence_parts = []
        if missing_required:
            evidence_parts.append("缺少必備安全標頭：" + ", ".join(missing_required))
        if missing_recommended:
            evidence_parts.append("缺少建議安全標頭：" + ", ".join(missing_recommended))

        findings.append(
            Finding(
                severity=severity,
                category="HTTP_MISSING_SECURITY_HEADERS",
                port=port,
                service=scheme,
                description="HTTP/HTTPS 回應中缺少部分常見的安全標頭，可能降低瀏覽器端防護能力。",
                evidence=(
                    f"對 {root_url} 發出 GET 請求，"
                    + "；".join(evidence_parts)
                ),
                suggestion=(
                    "建議在 Web 伺服器或反向代理上設定以下安全標頭："
                    "Strict-Transport-Security, X-Frame-Options, X-Content-Type-Options, "
                    "Content-Security-Policy, Referrer-Policy, Permissions-Policy, X-XSS-Protection 等。"
                ),
                source="http_checks",
            )
        )

    # --------------------------------------
    # (B) 偵測是否為登入頁面
    # --------------------------------------
    content_type = headers.get("content-type", "").lower()
    body_text = ""
    try:
        # 避免太長，可以只取前幾萬字
        body_text = resp.text[:20000]
    except Exception:
        body_text = ""

    looks_like_html = "text/html" in content_type or "<html" in body_text.lower()

    is_login = False
    if looks_like_html and body_text:
        is_login = _looks_like_login_page(body_text)

    if is_login:
        findings.append(
            Finding(
                severity="low",
                category="HTTP_LOGIN_INTERFACE_DETECTED",
                port=port,
                service=scheme,
                description="偵測到 Web 登入介面。",
                evidence=(
                    f"對 {root_url} 回應內容中包含 password 欄位或登入相關關鍵字，疑似為管理登入頁面。"
                ),
                suggestion=(
                    "請確認該登入介面僅對授權管理者開放，並搭配強密碼政策、多因素驗證，"
                    "以及適當的存取控制機制。"
                ),
                source="http_checks",
            )
        )

        # 若登入頁面是跑在 HTTP（非 HTTPS），則額外標記為高風險
        if not use_https:
            findings.append(
                Finding(
                    severity="high",
                    category="HTTP_LOGIN_OVER_INSECURE_CHANNEL",
                    port=port,
                    service=scheme,
                    description="偵測到登入介面透過未加密的 HTTP 提供，存在明文傳輸帳號密碼的風險。",
                    evidence=(
                        f"對 {root_url} 的回應內容疑似為登入頁面，但使用 {scheme.upper()} 通訊。"
                    ),
                    suggestion=(
                        "建議將登入介面全程改用 HTTPS，並搭配有效憑證，避免帳號密碼在網路上以明文傳輸。"
                    ),
                    source="http_checks",
                )
            )

    # --------------------------------------
    # (C) 掃描常見管理路徑
    # --------------------------------------
    discovered_paths = []

    for path in COMMON_ADMIN_PATHS:
        url = base_url + path
        sub_resp = _safe_get(url, timeout=2.0)
        if sub_resp is None:
            continue

        status = sub_resp.status_code
        if status in (200, 401, 403):  # 200 正常 / 401 要求登入 / 403 禁止存取
            text = ""
            try:
                text = sub_resp.text[:10000]
            except Exception:
                text = ""

            lower = text.lower()

            # 判斷是否像登入或管理頁面
            login_like = any(kw.lower() in lower for kw in LOGIN_KEYWORDS)
            if login_like or status in (401, 403):
                discovered_paths.append(f"{url} (HTTP {status})")

    if discovered_paths:
        findings.append(
            Finding(
                severity="medium",
                category="HTTP_SENSITIVE_PATH_DISCOVERED",
                port=port,
                service=scheme,
                description="偵測到可能為管理介面或敏感設定頁面的 Web 路徑。",
                evidence=(
                    "掃描常見管理路徑時，以下 URL 回應 200/401/403，"
                    "且內容或狀態碼顯示可能為登入/管理介面：\n"
                    + "\n".join(discovered_paths)
                ),
                suggestion=(
                    "建議僅允許內部管理網段或特定來源 IP 存取這些管理介面，"
                    "並搭配強認證機制與存取控制，避免未授權人員嘗試登入或濫用。"
                ),
                source="http_checks",
            )
        )

    return findings
