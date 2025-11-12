from typing import List, Dict
import json

# 嘗試建立 OpenAI client，失敗時 _client 會是 None，系統會 fallback 到模板版報告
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
    模板版（非 LLM）報告，當 GPT-5 無法使用時的後備方案。
    結構：摘要 / 風險總覽 / 弱點列表 / TOP3 / 後續建議 / 限制說明
    """

    name = device.get("name") or "未命名設備"
    ip = device.get("ip_address") or "未知 IP"
    dev_type = device.get("device_type") or "未填寫"
    criticality = (device.get("criticality") or "medium").lower()
    location = device.get("location") or "未填寫"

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
            }
        )

    total_vulns = len(normalized_vulns)
    normalized_vulns.sort(
        key=lambda v: severity_weight.get(v["severity"], 2)
    )

    lines: List[str] = []

    # 1. 摘要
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

    # 2. 風險總覽
    lines.append("【風險總覽】")
    lines.append(f"設備名稱：{name} (IP：{ip})")
    lines.append(f"設備類型：{dev_type}")
    lines.append(f"設備重要度：{criticality_display}")
    lines.append(f"部署位置／網路角色：{location}（假設位於家用或小型企業內網，經由路由器對外連線）")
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

    # 3. 弱點列表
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

            lines.append(f"{idx}. [{sev}] {cat} - {port_str} / {svc}")
            if v["description"]:
                lines.append(f"   描述：{v['description']}")
            if v["suggestion"]:
                lines.append(f"   修補建議：{v['suggestion']}")
            lines.append("")

    # 4. 優先修補建議 TOP 3
    lines.append("【優先修補建議 TOP 3】")
    if total_vulns == 0:
        lines.append("目前未發現需立即處理之弱點，建議持續監控與定期覆測。")
    else:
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

    # 5. 後續建議與限制
    lines.append("【後續建議】")
    if level == "high":
        lines.append("－ 建議立即安排修補作業，並在完成修補後再次進行完整掃描，確認風險已明顯下降。")
    elif level == "medium":
        lines.append("－ 建議在近期維運排程中納入修補計畫，避免弱點長期存在成為攻擊入口。")
    elif level == "low":
        lines.append("－ 建議持續監控，並將弱點修補納入例行維護與韌體／軟體更新策略中。")
    else:
        lines.append("－ 雖然本次未發現明顯弱點，仍建議定期重新掃描以及留意新出現的漏洞資訊。")

    lines.append("【風險評分與法規限制說明】")
    lines.append("－ 本系統的風險分數係整合技術弱點嚴重度與設備重要度，分數僅供相對比較與風險排序之用。")
    lines.append("－ 風險等級區間範例：0–19 無明顯弱點、20–39 低風險、40–69 中風險、70–100 高風險。")
    lines.append("－ 本報告聚焦於技術性弱點與基本設定風險，僅作為風險管理與維運決策之參考。")
    lines.append("－ 並未涵蓋完整的組織資安政策或法規遵循稽核，不等同於 ETSI EN 303 645、ISO/IEC 62443 等標準之正式符合性聲明。")

    return "\n".join(lines)


def _build_llm_report(
    device: Dict,
    scan: Dict,
    vulns: List[Dict],
) -> str:
    """
    使用 GPT-5（chat.completions）依據結構化資料產生完整報告。
    """

    if _client is None:
        raise RuntimeError("OpenAI client 未初始化（可能沒裝 openai 或沒設 OPENAI_API_KEY）。")

    payload = {
        "device": device,
        "scan": scan,
        "vulnerabilities": vulns,
    }

    # 專業版 system prompt：定義角色與寫作風格
    system_prompt = (
        "你是一位專門協助撰寫「IoT 弱點掃描與風險評估報告」的資安顧問，同時熟悉 CVSS、"
        "IoT 資安標準（例如 ETSI EN 303 645、ISO/IEC 62443），以及常見的弱點管理流程。\n"
        "請遵守以下原則：\n"
        "1. 報告對象為具有基本 IT 背景但不一定是資安專家的老師或管理者。\n"
        "2. 使用繁體中文，文字專業但避免過度學術，盡量搭配簡單說明。\n"
        "3. 優先使用條列與短段落，讓讀者可以快速掃描重點。\n"
        "4. 建議應該具體且可操作，例如關閉特定 Port、啟用 HTTPS、修改預設帳號密碼、限制管理介面僅能由內網存取等。\n"
        "5. 風險分數概念：結合技術弱點嚴重度與設備重要度，不等同原始 CVSS 分數，而是簡化後的風險指標。\n"
        "6. 分數區間對應：0–19 無明顯弱點、20–39 低風險、40–69 中風險、70–100 高風險，可在報告中用自然語言解釋。\n"
        "7. 在適當段落可提及標準風險管理流程：事前規劃（設備盤點、資產清冊、風險分析）、事中維運（弱點掃描、演練與通報）、"
        "事後改善（缺失追蹤、覆測與持續監控），並說明本系統主要涵蓋的是其中的「弱點掃描與風險分級」。\n"
        "8. 描述 IoT 風險時，可適度提及：大量且分散的設備、更新不易、預設憑證、明文協定（HTTP、Telnet、未加密 MQTT）、"
        "對外暴露的管理介面等典型問題。\n"
        "9. 報告的首要目標是讓讀者一眼看出「哪些風險比較嚴重、為什麼、應該先做什麼」。\n"
    )

    # User prompt：說明要的章節與如何使用 JSON
    user_prompt = (
        "以下是從一個 IoT 弱點評估系統輸出的 JSON 結構化資料，包含：\n"
        "- device：設備的基本資料（名稱、IP、類型、位置、重要度等）。\n"
        "- scan：本次掃描的總體結果（風險分數、風險等級、統計資訊）。\n"
        "- vulnerabilities：本次發現的弱點清單（嚴重度、服務/Port、描述、建議等）。\n\n"
        "... 若 JSON 中某些欄位為空值或顯示為 'string'、'unknown' 等預設字樣，"
        "請在報告中改以「未填寫」或略過，不要直接印出這些字樣。\n"
        "請依據這些資料，撰寫一份完整的「IoT 弱點掃描與風險評估報告」。\n\n"
        "報告必須使用以下章節與標題（全形中括號）：\n"
        "1. 【摘要】\n"
        "2. 【風險總覽】\n"
        "3. 【弱點列表（依嚴重度排序）】\n"
        "4. 【優先修補建議 TOP 3】\n"
        "5. 【後續建議】\n"
        "6. 【風險評分與法規限制說明】\n\n"
        "各章節內容要求如下：\n"
        "【摘要】：\n"
        "- 用 1 至 2 個短段落說明設備角色、本次風險分數與等級、弱點數量，以及一句總體建議（例如立即修補、短期內改善或風險可接受但需監控）。\n\n"
        "【風險總覽】：\n"
        "- 條列設備名稱、IP、設備類型、部署位置與設備重要度。\n"
        "- 說明本次評估可視為風險管理流程中「事前建檔與盤點 → 事中弱點掃描 → 事後修補與覆測」的一環。\n"
        "- 說明本次評估聚焦在網路面弱點掃描與風險分級，尚未涵蓋原始碼掃描、完整滲透測試或政策面稽核。\n"
        "- 用一段話描述若此設備遭入侵，對隱私、營運或其他設備可能造成的影響。\n\n"
        "【弱點列表（依嚴重度排序）】：\n"
        "- 依嚴重度順序列出所有弱點（critical→high→medium→low）。\n"
        "- 每一項弱點包含：\n"
        "  - 標題列：[嚴重度] 類別名稱 - Port / Service，例如：[HIGH] HTTP 明文管理介面 - Port 80 / http。\n"
        "  - 為什麼會有風險（攻擊者可以做什麼）。\n"
        "  - 可能造成的影響（例如帳號被竊取、設備被遠端控制或成為殭屍網路一部分等）。\n"
        "  - 具體修補建議（例如關閉不必要的服務或對外管理介面、啟用 HTTPS/TLS、修改預設帳號與密碼、更新韌體、限制只能內網存取等）。\n"
        "- 若弱點清單為空，請清楚說明本次未發現已知弱點，但仍建議定期更新與重新掃描。\n\n"
        "【優先修補建議 TOP 3】：\n"
        "- 從所有弱點中挑出最需要優先處理的最多三項（優先選 critical與high）。\n"
        "- 對每一項說明為何需要優先處理，以及建議的修補步驟或短期權宜措施。\n\n"
        "【後續建議】：\n"
        "- 提出中長期可執行的做法，例如定期重新掃描與評估、新增或變更設備時納入掃描流程、\n"
        "  建立設備資產清冊與維護紀錄、對同類型設備套用一致的安全設定基線等。\n\n"
        "【風險評分與法規限制說明】：\n"
        "- 用簡單易懂的文字說明風險分數設計概念：先依弱點嚴重度給予權重，加總形成技術嚴重度分數，\n"
        "  再依設備重要度（high／medium／low）加權形成最終風險分數。\n"
        "- 說明風險等級區間：0–19 無明顯弱點、20–39 低風險、40–69 中風險、70–100 高風險。\n"
        "- 明確提醒本次評估僅針對技術面弱點與設定風險，不等同完整合規性審查，\n"
        "  並指出如需確認是否符合 ETSI EN 303 645、ISO/IEC 62443 等 IoT 資安標準，仍需搭配政策、流程與管理面之額外稽核。\n\n"
        "文字風格請保持專業但易懂，段落不要過長，善用條列，且不要輸出任何 JSON 或程式碼，只輸出純文字報告內容。\n\n"
        "以下是 JSON 資料：\n\n"
        f"{json.dumps(payload, ensure_ascii=False, indent=2)}"
    )

    print("【DEBUG】進到 LLM 版報告，準備呼叫 GPT-5 (chat.completions)")

    response = _client.chat.completions.create(
        model="gpt-5-mini",  # 這裡就是你要的 GPT-5 模型，小型版
        messages=[
            {
                "role": "system",
                "content": system_prompt,
            },
            {
                "role": "user",
                "content": user_prompt,
            },
        ],
        # GPT-5 這個路線不接受非預設 temperature，這裡就不要傳
    )

    # debug：看 raw response
    print("【DEBUG】OpenAI raw response =", repr(response))

    content = None
    try:
        content = response.choices[0].message.content
    except Exception as e:
        print("【DEBUG】讀取 message.content 出錯：", e)

    if not content:
        content = "（模型沒有產生任何文字內容，請檢查模型名稱、API 呼叫方式與輸入格式。）"

    print("【DEBUG】LLM content 前 100 字 =", repr(str(content)[:100]))

    return str(content).strip()


def build_text_report(
    device: Dict,
    scan: Dict,
    vulns: List[Dict],
) -> str:
    """
    對外給 api.app 用的函式：
    1. 優先嘗試用 GPT-5 產生報告
    2. 如果失敗（沒 key、連不上、參數錯等），就退回模板版，系統不會整個爆掉
    """
    try:
        print("【DEBUG】build_text_report：準備呼叫 LLM")
        text = _build_llm_report(device, scan, vulns)
        print("【DEBUG】build_text_report：LLM 回傳長度 =", len(text) if text else 0)
        return text
    except Exception as e:
        print("【DEBUG】build_text_report：LLM 失敗，改用模板版。錯誤為：", repr(e))
        return _build_template_report(device, scan, vulns)
