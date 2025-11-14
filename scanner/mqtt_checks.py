# scanner/mqtt_checks.py
"""
針對 MQTT 服務的進一步檢查模組。

目前做三件事：
1. 檢查是否允許「匿名連線」（沒帶帳密就能連）
2. 只要發現 1883 port 開著，就標記為「未加密 MQTT」
3. 1883 開著又允許匿名 → 風險更高

注意：
- 這支程式假設是在「自己的測試環境」使用。
- 若要在真實環境用，一定要先取得授權。
"""

from typing import List

from .models import Finding

try:
    import paho.mqtt.client as mqtt  # 需要 pip install paho-mqtt
except ImportError:
    mqtt = None


def _try_anonymous_connect(host: str, port: int, timeout: int = 5) -> bool:
    """
    嘗試用匿名（無帳密）連線到 MQTT broker。
    成功連線就回傳 True，失敗回 False。
    """
    if mqtt is None:
        # 沒裝 paho-mqtt，就當作「不知道」，交給其他檢查
        return False

    connected = False

    def on_connect(client, userdata, flags, rc, properties=None):
        nonlocal connected
        # rc == 0 表示成功
        if rc == 0:
            connected = True

    client = mqtt.Client()
    client.on_connect = on_connect

    try:
        client.connect(host, port, keepalive=timeout)
        # 跑一下 loop 等 on_connect callback
        client.loop_start()
        # 最多等 timeout 秒
        for _ in range(timeout * 10):
            if connected:
                break
            client.loop()
        client.loop_stop()
    except Exception:
        connected = False
    finally:
        try:
            client.disconnect()
        except Exception:
            pass

    return connected


def run_mqtt_checks(target_ip: str, port: int) -> List[Finding]:
    """
    給 engine.run_scan() 呼叫的入口。

    會依序檢查：
    - port 1883：標記為「未加密 MQTT」
    - 匿名連線是否允許：標記為 MQTT_ANONYMOUS_ALLOWED
    """
    findings: List[Finding] = []

    # 1) 未加密 MQTT（1883）
    if port == 1883:
        findings.append(
            Finding(
                severity="medium",
                category="MQTT_NO_ENCRYPTION",
                port=port,
                service="mqtt",
                description="偵測到未加密的 MQTT 服務（port 1883），資料在網路上以明文傳輸。",
                evidence=f"{target_ip}:{port} 開啟 MQTT 服務，使用標準未加密埠 1883。",
                suggestion="建議改用 MQTT over TLS（例如 8883），或將未加密 MQTT 僅限於受保護的內部網路。",
                source="mqtt_checks",
            )
        )

    # 2) 匿名連線檢查（無帳密）
    try:
        can_anonymous = _try_anonymous_connect(target_ip, port, timeout=5)
    except Exception:
        can_anonymous = False

    if can_anonymous:
        findings.append(
            Finding(
                severity="high",
                category="MQTT_ANONYMOUS_ALLOWED",
                port=port,
                service="mqtt",
                description="MQTT broker 允許匿名連線，可能導致未授權的訂閱與發布。",
                evidence=f"在 {target_ip}:{port} 嘗試未帶帳號密碼即可建立 MQTT 連線。",
                suggestion=(
                    "建議關閉匿名連線，啟用帳號密碼或憑證驗證，"
                    "並搭配 ACL 限制不同帳號可訂閱與發布的 Topic。"
                ),
                source="mqtt_checks",
            )
        )

    return findings
