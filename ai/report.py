from typing import List, Dict
import json

# 嘗試建立 OpenAI client，失敗時 _client 會是 None，系統會只用模板版報告
try:
    from openai import OpenAI
    _client = OpenAI(timeout=100)  # 有 timeout 避免卡死
except Exception:
    _client = None


def _build_template_report(
    device: Dict,
    scan: Dict,
    vulns: List[Dict],
) -> str:
    """
    混合版報告產生器：
    - 重要結構與關鍵數字（摘要、風險總覽、弱點列表、風險評分說明）使用固定模板，輸出穩定。
    - 「優先修補建議 TOP 3」與「後續建議」如果有 LLM，就請 LLM 產生文字；沒有的話用預設模板。
    """

    name = device.get("name") or "未命名設備"
    ip = device.get("ip_address") or "未知 IP"

    # ---- 設備類型：把 "string"、空值等都統一成「未填寫」 ----
    raw_dev_type = str(device.get("device_type") or "").strip()
    if not raw_dev_type or raw_dev_type.lower() in {"string", "unknown", "none", "null"}:
        dev_type = "未填寫"
    else:
        dev_type = raw_dev_type

    criticality = (device.get("criticality") or "medium").lower()

    # ---- 部署位置／網路角色：也做一次清洗 ----
    raw_location = str(device.get("location") or "").strip()
    if not raw_location or raw_location.lower() in {"string", "unknown", "none", "null"}:
        location = "未填寫"
    else:
        location = raw_location

    score = float(scan.get("risk_score") or 0.0)
    level = (scan.get("risk_level") or "none").lower()

    level_map = {
        "high": "高（High）",
        "medium": "中（Medium）",
        "low": "低（Low）",
        "none": "無明顯弱點",
    }
    level_display = level_map.get(level, level)

    criticality_map = {
        "high": "高（關鍵設備）",
        "medium": "中（一般設備）",
        "low": "低（次要設備）",
    }
    criticality_display = criticality_map.get(criticality, criticality)

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    severity_weight = {"critical": 0, "high": 1, "medium": 2, "low": 3}

    normalized_vulns: List[Dict] = []
    for v in vulns:
        sev = (v.get("severity") or "medium").lower()
        if sev not in counts:
            sev = "medium"
        counts[sev] += 1

        normalized_vulns.append(
            {
                "severity": sev,
                "category": v.get("category") or "-",
                "port": v.get("port"),
                "service": v.get("service") or "-",
                "description": v.get("description") or "",
                "suggestion": v.get("suggestion") or "",
                "cve_id": v.get("cve_id"),
                "cvss_base_score": v.get("cvss_base_score"),
                "source": v.get("source"),
            }
        )

    total_vulns = len(normalized_vulns)
    normalized_vulns.sort(
        key=lambda v: severity_weight.get(v["severity"], 2)
    )

    lines: List[str] = []

    # 1. 摘要（固定模板）
    lines.append("【摘要】")
    if total_vulns == 0 or level == "none":
        lines.append(
            f"本次針對設備「{name}」（IP：{ip}，類型：{dev_type}）進行弱點掃描，"
            f"整體風險分數為 {round(score, 1)} 分，風險等級為「{level_display}」，"
            "本次掃描未發現已知弱點或僅有資訊性項目。"
        )
    else:
        lines.append(
            f"本次針對設備「{name}」（IP：{ip}，類型：{dev_type}）進行弱點掃描，"
            f"整體風險分數為 {round(score, 1)} 分，風險等級為「{level_display}」。"
        )
        lines.append(
            "共發現弱點 {} 項，其中 critical：{} 項、high：{} 項、medium：{} 項、low：{} 項。".format(
                total_vulns,
                counts["critical"],
                counts["high"],
                counts["medium"],
                counts["low"],
            )
        )
    lines.append("")

    # 2. 風險總覽（固定模板）
    lines.append("【風險總覽】")
    lines.append(f"設備名稱：{name} (IP：{ip})")
    lines.append(f"設備類型：{dev_type}")
    lines.append(f"設備重要度：{criticality_display}")
    # 移除原本「假設位於家用或小型企業內網」的推測，只呈現實際欄位
    lines.append(f"部署位置／網路角色：{location}")
    lines.append("")
    lines.append(f"本次評估風險分數：{round(score, 1)} 分（滿分 100）")
    lines.append(f"本次評估風險等級：{level_display}")
    lines.append(
        "弱點統計：critical：{} / high：{} / medium：{} / low：{}".format(
            counts["critical"],
            counts["high"],
            counts["medium"],
            counts["low"],
        )
    )
    lines.append("")

    if total_vulns > 0:
        lines.append("若此設備遭到成功入侵，可能影響包括：")
        lines.append("－ 可能被用作跳板，攻擊同一網段的其他設備")
        lines.append("－ 造成影像或資料外洩，影響隱私與營運")
        lines.append("－ 被納入殭屍網路或用於發動對外攻擊")
        lines.append("")
    else:
        lines.append("本次評估未發現明顯弱點，風險主要來自未來可能出現的新弱點或設定變更。")
        lines.append("")

    # 3. 弱點列表（依嚴重度排序，固定模板）
    lines.append("【弱點列表（依嚴重度排序）】")
    if total_vulns == 0:
        lines.append("本次掃描未發現已知弱點。")
    else:
        for idx, v in enumerate(normalized_vulns, start=1):
            sev = v["severity"].upper()
            cat = v["category"]
            port = v["port"]
            svc = v["service"]

            if port is not None:
                port_str = f"Port {port}"
            else:
                port_str = "Port -"

            extra = []
            if v.get("cve_id"):
                extra.append(f"CVE：{v['cve_id']}")
            if v.get("cvss_base_score") is not None:
                extra.append(f"CVSS 基礎分數：{v['cvss_base_score']}")
            extra_str = f"（{'；'.join(extra)}）" if extra else ""

            lines.append(f"{idx}. [{sev}] {cat} - {port_str} / {svc}{extra_str}")
            if v["description"]:
                lines.append(f"   描述：{v['description']}")
            if v["suggestion"]:
                lines.append(f"   修補建議：{v['suggestion']}")
            lines.append("")

    # ----- 從這裡開始：嘗試交給 LLM 產生建議文字 -----
    top3_llm_lines = None
    followup_llm_lines = None

    if total_vulns > 0:
        top3 = normalized_vulns[:3]
        try:
            top3_llm_lines, followup_llm_lines = _llm_top3_and_followup(
                {
                    "name": name,
                    "ip_address": ip,
                    "device_type": dev_type,
                    "criticality": criticality,
                    "location": location,
                },
                {
                    "risk_score": score,
                    "risk_level": level,
                    "vuln_counts": counts,
                },
                top3,
                counts,
            )
        except Exception as e:
            print("【DEBUG】呼叫 _llm_top3_and_followup 失敗：", repr(e))
            top3_llm_lines, followup_llm_lines = None, None

    # 4. 優先修補建議 TOP 3
    lines.append("【優先修補建議 TOP 3】")
    if total_vulns == 0:
        lines.append("目前未發現需立即處理之弱點，建議持續監控與定期覆測。")
    else:
        if top3_llm_lines:
            # 有 LLM 產出的內容：直接列成條列
            for line in top3_llm_lines:
                lines.append(f"－ {line}")
        else:
            # 沒有 LLM 或解析失敗：使用原本固定模板
            top3 = normalized_vulns[:3]
            for idx, v in enumerate(top3, start=1):
                sev = v["severity"].upper()
                cat = v["category"]
                port = v["port"]
                svc = v["service"]
                if port is not None:
                    target_str = f"Port {port} / {svc}"
                else:
                    target_str = svc

                if v["severity"] in ("critical", "high"):
                    reason = "嚴重度較高，可能直接導致服務被入侵或敏感資料外洩，建議優先處理。"
                else:
                    reason = "雖嚴重度較低，但仍可能被攻擊者利用，建議在高風險項目處理後儘早修補。"

                lines.append(f"{idx}. 優先處理 [{sev}] {cat}（{target_str}）")
                lines.append(f"   原因：{reason}")
                if v["suggestion"]:
                    lines.append(f"   建議做法：{v['suggestion']}")
                lines.append("")

    # 5. 後續建議
    lines.append("【後續建議】")
    if followup_llm_lines:
        for line in followup_llm_lines:
            lines.append(f"－ {line}")
    else:
        # 沒有 LLM 或解析失敗時，使用原本的簡單建議模板
        if level == "high":
            lines.append("－ 建議立即安排修補作業，並在完成修補後再次進行完整掃描，確認風險已明顯下降。")
        elif level == "medium":
            lines.append("－ 建議在近期維運排程中納入修補計畫，避免弱點長期存在成為攻擊入口。")
        elif level == "low":
            lines.append("－ 建議持續監控，並將弱點修補納入例行維護與韌體／軟體更新策略中。")
        else:
            lines.append("－ 雖然本次未發現明顯弱點，仍建議定期重新掃描以及留意新出現的漏洞資訊。")

    # 6. 風險評分與法規限制說明（固定模板）
    lines.append("【風險評分與法規限制說明】")
    lines.append("－ 本系統的風險分數係整合技術弱點嚴重度與設備重要度，分數僅供相對比較與風險排序之用。")
    lines.append("－ 風險等級區間範例：0 分無明顯弱點、1–39 分低風險、40–69 分中風險、70–100 分高風險。")
    lines.append("－ 本報告聚焦於技術性弱點與基本設定風險，僅作為風險管理與維運決策之參考。")
    lines.append("－ 並未涵蓋完整的組織資安政策或法規遵循稽核，不等同於 ETSI EN 303 645、ISO/IEC 62443 等標準之正式符合性聲明。")

    return "\n".join(lines)


def _llm_top3_and_followup(device: Dict, scan: Dict, top3_vulns: List[Dict], counts: Dict):
    """
    使用 LLM 產生「優先修補建議 TOP 3」與「後續建議」的文字內容。
    僅產生建議文字，不改動主體章節結構與分數描述。
    回傳 (top3_lines, followup_lines)，任一失敗則回傳 (None, None)。
    """
    if _client is None:
        return None, None

    payload = {
        "device": device,
        "scan": scan,
        "top3_vulnerabilities": top3_vulns,
        "vuln_stats": counts,
    }

    system_prompt = (
        "你是一位專門協助撰寫 IoT 弱點掃描報告的資安顧問。"
        "現在不要產生完整報告，只需要根據輸入資料，幫忙寫出："
        "1) 優先修補的前三項建議內容；2) 整體後續建議。"
        "這些內容會被放入既有的報告模板中，因此不需要重複說明分數或章節標題。"
    )

    user_prompt = (
        "請根據以下 JSON 資料，產生兩組建議文字，並且只輸出 JSON 物件，"
        "格式嚴格為：\n"
        "{\n"
        "  \"top3\": [\"建議 1\", \"建議 2\", \"建議 3\"],\n"
        "  \"followup\": [\"後續建議 1\", \"後續建議 2\"]\n"
        "}\n"
        "不要加入任何多餘的說明文字、註解或 Markdown，只能輸出符合 JSON 格式的內容。\n\n"
        "撰寫要求：\n"
        "- top3 每一條為一句話，描述「要做什麼」以及簡短的理由，例如：\n"
        "  \"針對開啟的 Telnet 服務，建議立即停用並改用 SSH，避免帳號密碼在區網中被竊聽\"。\n"
        "- followup 為較中長期的建議，例如建立定期掃描流程、維護設備清冊、統一密碼策略等。\n"
        "- 不要重複輸出風險分數與等級，這些已在其他章節說明。\n\n"
        "以下是 JSON 資料：\n\n"
        f"{json.dumps(payload, ensure_ascii=False, indent=2)}"
    )

    try:
        response = _client.chat.completions.create(
            model="gpt-5",
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        )
    except Exception as e:
        print("【DEBUG】_llm_top3_and_followup 呼叫 LLM 失敗：", repr(e))
        return None, None

    content = None
    try:
        content = response.choices[0].message.content
    except Exception as e:
        print("【DEBUG】_llm_top3_and_followup 讀取 content 失敗：", repr(e))
        return None, None

    if not content:
        return None, None

    # 嘗試直接解析 JSON；若失敗，再從字串中擷取 JSON 片段
    try:
        data = json.loads(content)
    except Exception:
        try:
            start = content.index("{")
            end = content.rindex("}") + 1
            json_str = content[start:end]
            data = json.loads(json_str)
        except Exception as e:
            print("【DEBUG】_llm_top3_and_followup 解析 JSON 失敗：", repr(e))
            return None, None

    top3_lines = [str(x).strip() for x in data.get("top3", []) if str(x).strip()]
    followup_lines = [str(x).strip() for x in data.get("followup", []) if str(x).strip()]

    if not top3_lines and not followup_lines:
        return None, None

    return (top3_lines or None, followup_lines or None)


def build_text_report(
    device: Dict,
    scan: Dict,
    vulns: List[Dict],
) -> str:
    """
    對外給 api.app 用的函式：
    - 固定使用模板產生主要結構與重要數字
    - 若有 LLM，僅用於「優先修補建議 TOP 3」與「後續建議」兩個區塊
    """
    return _build_template_report(device, scan, vulns)
