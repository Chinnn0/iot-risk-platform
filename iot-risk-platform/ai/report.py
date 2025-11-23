from typing import List, Dict, Tuple, Optional
import json

# 嘗試建立 OpenAI client，失敗時 _client 會是 None，系統會只用模板版報告
try:
    from openai import OpenAI  # type: ignore
    _client: Optional[OpenAI] = OpenAI(timeout=100)
except Exception:
    _client = None


# ---- 小工具 ----

_SEVERITY_WEIGHT = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}


def _norm_severity(s: Optional[str]) -> str:
    if not s:
        return "medium"
    s = str(s).lower()
    if s in _SEVERITY_WEIGHT:
        return s
    return "medium"


def _normalize_vulns(vulns: List[Dict]) -> List[Dict]:
    """把 DB 撈出來的 Vulnerability 資料整理成統一格式。"""
    normalized: List[Dict] = []
    for v in vulns:
        sev = _norm_severity(v.get("severity"))
        normalized.append(
            {
                "severity": sev,
                "category": (v.get("category") or "").upper(),
                "port": v.get("port"),
                "service": (v.get("service") or "-").lower(),
                "description": v.get("description") or "",
                "suggestion": v.get("suggestion") or "",
                "cve_id": v.get("cve_id"),
                "cvss_base_score": v.get("cvss_base_score"),
                "source": v.get("source"),
            }
        )
    return normalized


def _group_by_port(normalized_vulns: List[Dict]):
    """
    依照 (port, service) 分組，並把同一個 port 下面的弱點再拆成：
    - non_cve：一般弱點（TELNET_OPEN、HTTP_NO_TLS...）
    - cve：CVE 類型弱點
    """
    groups: Dict[Tuple[Optional[int], str], Dict[str, List[Dict]]] = {}
    for v in normalized_vulns:
        key = (v["port"], v["service"])
        if key not in groups:
            groups[key] = {"non_cve": [], "cve": []}
        if v["category"] == "CVE":
            groups[key]["cve"].append(v)
        else:
            groups[key]["non_cve"].append(v)
    return groups


def _count_severity(vulns: List[Dict]) -> Dict[str, int]:
    result = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for v in vulns:
        sev = _norm_severity(v.get("severity"))
        if sev in result:
            result[sev] += 1
    return result


def _pick_top_cves(cve_vulns: List[Dict], max_items: int = 2) -> List[Dict]:
    """
    從某個 port 相關的 CVE 清單挑出幾個代表案例：
    1) 先看 severity，再看 cvss_base_score
    2) 只取前 N 個，避免報告太長
    """
    def sort_key(v):
        sev = _SEVERITY_WEIGHT.get(_norm_severity(v.get("severity")), 2)
        score = v.get("cvss_base_score") or 0.0
        # 先依 severity 重量，再依 CVSS 分數排序
        return (-sev, -float(score))

    ordered = sorted(cve_vulns, key=sort_key)
    return ordered[:max_items]


# ---- LLM 協助產生 TOP3 / 後續建議（可選） ----

def _llm_top3_and_followup(
    device: Dict,
    scan: Dict,
    grouped: Dict,
) -> Tuple[Optional[List[str]], Optional[List[str]]]:
    """
    用 LLM 幫忙寫「優先修補建議 TOP 3」與「後續建議」。
    若 _client 為 None 或呼叫失敗，就回傳 (None, None)。
    """
    if _client is None:
        return None, None

    try:
        # 準備一個乾淨的 context 給 LLM
        safe_scan = {
            "risk_score": scan.get("risk_score"),
            "risk_level": scan.get("risk_level"),
            "vuln_critical": scan.get("vuln_critical"),
            "vuln_high": scan.get("vuln_high"),
            "vuln_medium": scan.get("vuln_medium"),
            "vuln_low": scan.get("vuln_low"),
        }
        # 只給每個 port 第一條 non_cve 簡化 context，避免 token 太長
        compact_ports = []
        for (port, service), data in grouped.items():
            item = {
                "port": port,
                "service": service,
                "non_cve_examples": [],
                "cve_stats": _count_severity(data["cve"]),
            }
            for nv in data["non_cve"][:2]:
                item["non_cve_examples"].append(
                    {
                        "severity": nv["severity"],
                        "category": nv["category"],
                        "description": nv["description"],
                    }
                )
            compact_ports.append(item)

        prompt = (
            "你是一位資安顧問，現在有一份 IoT 弱點掃描結果，"
            "請用繁體中文列出「優先修補建議 TOP 3」以及「後續建議」。\n\n"
            f"設備資訊：{json.dumps(device, ensure_ascii=False)}\n"
            f"掃描摘要：{json.dumps(safe_scan, ensure_ascii=False)}\n"
            f"各服務/Port 弱點摘要：{json.dumps(compact_ports, ensure_ascii=False)}\n\n"
            "輸出格式：\n"
            "TOP3：每一點一行，前面加「- 」\n"
            "FOLLOWUP：每一點一行，前面加「- 」\n"
        )

        resp = _client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[
                {"role": "system", "content": "你是專精於 IoT 資安的顧問。"},
                {"role": "user", "content": prompt},
            ],
            temperature=0.4,
        )
        content = resp.choices[0].message.content or ""
        # 很簡單地拆兩段：用 "FOLLOWUP：" 當分隔
        top_part, *rest = content.split("FOLLOWUP：", 1)
        top_lines = [ln.strip() for ln in top_part.splitlines() if ln.strip().startswith("- ")]
        follow_lines: List[str] = []
        if rest:
            follow_lines = [
                ln.strip()
                for ln in rest[0].splitlines()
                if ln.strip().startswith("- ")
            ]

        return (top_lines or None, follow_lines or None)
    except Exception:
        return None, None


# ---- 主模板 ----

def build_text_report(
    device: Dict,
    scan: Dict,
    vulns: List[Dict],
) -> str:
    """
    對外給 api.app 用的函式：
    - 將弱點依「Port/Service」分組
    - 將 CVE 整併成每個 Port 下面的「統計 + 代表案例」
    """
    normalized_vulns = _normalize_vulns(vulns)
    normalized_vulns.sort(
        key=lambda v: _SEVERITY_WEIGHT.get(v["severity"], 2),
        reverse=True,
    )

    total_vulns = len(normalized_vulns)
    sev_counts = _count_severity(normalized_vulns)
    grouped = _group_by_port(normalized_vulns)

    dev_name = device.get("name") or "未命名設備"
    dev_ip = device.get("ip_address") or "-"
    dev_type = device.get("device_type") or "-"
    dev_loc = device.get("location") or "-"
    dev_crit = device.get("criticality") or "-"

    risk_score = scan.get("risk_score")
    risk_level = (scan.get("risk_level") or "").lower() or "unknown"

    # 叫 LLM 幫忙寫 TOP3 / 後續建議（若可用）
    top3_llm, follow_llm = _llm_top3_and_followup(device, scan, grouped)

    lines: List[str] = []

    # ---- 1. 摘要 ----
    lines.append(f"# IoT 弱點掃描與風險評估報告")
    lines.append("")
    lines.append("## 1. 評估摘要")
    lines.append("")
    lines.append(f"- 評估設備：{dev_name} ({dev_ip})")
    lines.append(f"- 設備類型：{dev_type}，部署位置：{dev_loc or '未標註'}")
    lines.append(f"- 設備重要度：{dev_crit}")
    lines.append(f"- 本次風險分數：{risk_score} / 100（風險等級：{risk_level}）")
    lines.append(
        f"- 本次共發現弱點 {total_vulns} 項，其中 "
        f"critical：{sev_counts['critical']}、"
        f"high：{sev_counts['high']}、"
        f"medium：{sev_counts['medium']}、"
        f"low：{sev_counts['low']}"
    )
    lines.append("")

    # ---- 2. 風險總覽（簡化版矩陣說明） ----
    lines.append("## 2. 風險總覽與解讀")
    lines.append("")
    lines.append(
        "本次評估依弱點嚴重度（critical / high / medium / low）與設備重要度，"
        "計算出 0–100 的整體風險分數。分數越高代表越需要優先處理。"
    )
    lines.append("")
    lines.append("- 70–100：高風險（需儘速修補或採取補救措施）")
    lines.append("- 40–69：中風險（建議在可接受時程內完成修補）")
    lines.append("- 20–39：低風險（可排入例行維護）")
    lines.append("- 0–19：目前未發現明顯弱點（仍建議定期覆掃）")
    lines.append("")

    # ---- 3. 依 Port / Service 分類的弱點列表（CVE 被整併） ----
    lines.append("## 3. 依服務 / Port 分類的弱點與 CVE 概況")
    lines.append("")
    lines.append(
        "下列說明將所有弱點依「服務 / Port」分組，"
        "同一個 Port 相關的 CVE 不再逐條列出，而是彙整為統計與少數代表案例，"
        "避免報告過於冗長。"
    )
    lines.append("")

    if not grouped:
        lines.append("目前未偵測到與開放服務相關的明顯弱點。")
    else:
        idx = 1
        for (port, service), data in sorted(
            grouped.items(),
            key=lambda kv: (kv[0][0] is None, kv[0][0] or 0),
        ):
            port_label = port if port is not None else "-"
            svc_label = service or "-"
            lines.append(f"### 3.{idx} Port {port_label} / {svc_label}")
            lines.append("")

            non_cve = data["non_cve"]
            cve_vulns = data["cve"]

            # 3.x.1 一般弱點
            if non_cve:
                lines.append("**(1) 開放服務風險（非 CVE 類型）**")
                for i, v in enumerate(non_cve, start=1):
                    lines.append(
                        f"{i}. [{v['severity']}] {v['category']}：{v['description']}"
                    )
                    if v["suggestion"]:
                        lines.append(f"   - 建議：{v['suggestion']}")
                lines.append("")
            else:
                lines.append("**(1) 開放服務風險（非 CVE 類型）**")
                lines.append("目前未針對此服務偵測到額外規則型弱點。")
                lines.append("")

            # 3.x.2 CVE 彙整
            if cve_vulns:
                cve_counts = _count_severity(cve_vulns)
                total_cve = len(cve_vulns)
                lines.append("**(2) 已知 CVE 概況（依 NVD / 靜態對照）**")
                lines.append(
                    f"- 相關 CVE 共 {total_cve} 個，其嚴重度分布為："
                    f"critical：{cve_counts['critical']}、"
                    f"high：{cve_counts['high']}、"
                    f"medium：{cve_counts['medium']}、"
                    f"low：{cve_counts['low']}"
                )

                top_cves = _pick_top_cves(cve_vulns, max_items=2)
                if top_cves:
                    lines.append("- 代表性案例：")
                    for c in top_cves:
                        cid = c.get("cve_id") or "未標註編號"
                        sev = c.get("severity")
                        score = c.get("cvss_base_score")
                        desc = c.get("description") or ""
                        extra = ""
                        if score is not None:
                            extra = f"(CVSS {score})"
                        lines.append(f"  - [{cid}] {desc} {extra}（嚴重度：{sev}）")
                lines.append(
                    "- 建議：優先確認設備實際韌體版本與廠商公告，"
                    "若設備版本落在上述 CVE 影響範圍內，應儘速更新或採取額外存取控制。"
                )
                lines.append("")
            else:
                lines.append("**(2) 已知 CVE 概況**")
                lines.append("- 目前尚未對此服務建立對應的 CVE 資料。")
                lines.append("")

            idx += 1

    # ---- 4. 優先修補建議 TOP 3 ----
    lines.append("## 4. 優先修補建議 TOP 3")
    lines.append("")
    if top3_llm:
        lines.extend(top3_llm)
    else:
        # 若沒有 LLM，就給一個泛用版參考
        lines.append(
            "- 優先關閉或限制高風險服務（如 Telnet、未加密的 HTTP/MQTT），"
            "若必須對外提供，需搭配強度足夠的認證與加密機制。"
        )
        lines.append(
            "- 依照風險分數與嚴重度，先處理 critical / high 弱點，"
            "例如可被遠端利用的 RCE、未授權存取影像或控制指令。"
        )
        lines.append(
            "- 針對管理介面（Web、API），補上必要的安全設定與存取控管，"
            "包含強制 HTTPS、限制來源 IP、關閉預設帳號等。"
        )
    lines.append("")

    # ---- 5. 後續改善建議 ----
    lines.append("## 5. 後續改善建議與營運流程")
    lines.append("")
    if follow_llm:
        lines.extend(follow_llm)
        lines.append("")
    else:
        lines.append(
            "- 建立固定的弱點掃描週期（例如每月一次），"
            "並在新設備上線或重要變更後執行額外掃描。"
        )
        lines.append(
            "- 將本次弱點與 CVE 結果納入資產與維護清單，"
            "為每台設備建立「負責人」與「處理期限」。"
        )
        lines.append(
            "- 完成修補後，安排覆測以確認風險已實際降低，"
            "並持續關注設備廠商與 NVD 公告的新 CVE。"
        )
        lines.append("")

    # ---- 6. IoT 風險評估流程說明（簡述版） ----
    lines.append("## 6. IoT 風險評估流程（簡述）")
    lines.append("")
    lines.append("- 資產識別：盤點所有連網設備，包含設備類型、用途與網路位置。")
    lines.append("- 威脅與脆弱性識別：透過弱點掃描與設定檢查找出高風險服務與弱點。")
    lines.append("- 現有控制措施評估：確認是否已部署防火牆、存取控制、加密等措施。")
    lines.append("- 後果分析：評估裝置被入侵後對營運、資料與隱私可能造成的影響。")
    lines.append("- 風險等級評估：綜合發生機率與影響程度，給予可量化的風險分數。")
    lines.append("- 改善與殘餘風險：規劃修補與補償性控制，並確認殘餘風險是否可接受。")
    lines.append("")

    return "\n".join(lines)
