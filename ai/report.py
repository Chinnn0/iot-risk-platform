from typing import List, Dict
import json

# 嘗試載入 OpenAI SDK，失敗的話 _client 會是 None（之後會自動 fallback）
try:
    from openai import OpenAI
    _client = OpenAI()  # 會自動讀取環境變數 OPENAI_API_KEY
except Exception:
    _client = None


def _build_template_report(
    device: Dict,
    scan: Dict,
    vulns: List[Dict],
) -> str:
    """
    這是「純模板版」的報告（沒有呼叫 LLM），
    結構固定：摘要 / 風險總覽 / 弱點列表 / TOP3 / 限制說明。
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
    lines.append(f"部署位置／網路角色：{location}（假設位於家用／小型企業內網，經由路由器對外連線）")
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
    lines.append("【後續建議與限制】")
    if level == "high":
        lines.append("－ 建議立即安排修補作業，並在完成修補後再次進行完整掃描，確認風險已明顯下降。")
    elif level == "medium":
        lines.append("－ 建議在近期維運排程中納入修補計畫，避免弱點長期存在成為攻擊入口。")
    elif level == "low":
        lines.append("－ 建議持續監控，並將弱點修補納入例行維護與韌體／軟體更新策略中。")
    else:
        lines.append("－ 雖然本次未發現明顯弱點，仍建議定期重新掃描以及留意新出現的漏洞資訊。")

    lines.append("－ 本報告聚焦於技術性弱點掃描結果，僅作為風險管理與維運決策之參考。")
    lines.append("－ 並未涵蓋完整的組織資安政策或法規遵循稽核，不等同於 ETSI EN 303 645、ISO/IEC 62443 等標準之正式符合性聲明。")

    return "\n".join(lines)


def _build_llm_report(
    device: Dict,
    scan: Dict,
    vulns: List[Dict],
) -> str:
    """
    使用 OpenAI Chat Completions，請 LLM 幫忙根據結構化資料寫一份報告。
    """

    if _client is None:
        raise RuntimeError("OpenAI client 未初始化（可能沒裝 openai 或沒設 OPENAI_API_KEY）。")

    payload = {
        "device": device,
        "scan": scan,
        "vulnerabilities": vulns,
    }

    # 給模型看的指令（system + user），請它照我們要的章節輸出
    user_prompt = (
        "你是一位專門評估 IoT 設備的資安顧問，請依照以下 JSON 資料撰寫一份繁體中文的弱點評估報告。\n"
        "報告請包含以下章節，並用全形【】當作標題：\n"
        "1. 【摘要】：簡短說明設備角色、本次整體風險分數與等級，弱點數量以及一句建議。\n"
        "2. 【風險總覽】：列出設備基本資料（名稱、IP、類型、重要度）、本次風險分數與等級，\n"
        "   並用一兩段話說明在家用／小型企業或小型企業環境中的角色與可能影響。請在此處或鄰近段落，\n"
        "   簡要描述本次評估流程，例如「事前進行設備建檔與資產盤點，事中透過弱點掃描蒐集結果，事後依據結果產生報告並安排覆測」。\n"
        "3. 【弱點列表（依嚴重度排序）】：針對每一條弱點，說明名稱／原因／影響／修補建議。\n"
        "4. 【優先修補建議 TOP 3】：挑出最需要先處理的三項弱點，說明為何優先。\n"
        "5. 【後續建議】：給出後續掃描頻率、監控與維運上的建議。\n"
        "6. 【風險評分與法規限制說明】：\n"
        "   - 說明本系統的風險評分概念：先依弱點嚴重度給予權重（例如 critical=40、high=25、medium=10、low=3）加總，\n"
        "     作為「技術嚴重度分數」，再依設備重要度（high／medium／low）分別乘上約 1.5／1.0／0.7 形成最終分數。\n"
        "   - 說明風險等級區間範例：0–19 無明顯弱點、20–39 低風險、40–69 中風險、70–100 高風險，使用自然語言描述即可，無需寫成公式。\n"
        "   - 至少包含一句「本次評估僅針對技術弱點，不等同完整合規性稽核」，並可提醒讀者，如需完整符合 ETSI EN 303 645、\n"
        "     ISO/IEC 62443 等 IoT 資安標準，仍需搭配額外的政策與流程稽核。\n"
        "請根據下列 JSON 內容撰寫上述章節（不要再輸出 JSON，只輸出純文字報告）：\n\n"
        f"{json.dumps(payload, ensure_ascii=False, indent=2)}"
    )

    response = _client.chat.completions.create(
        # 你可以換成有權限使用的模型名稱，例如 "gpt-4o" 或 "gpt-4o-mini"
        model="gpt-4o-mini",
        messages=[
            {
                "role": "system",
                "content": "你是一位專門協助撰寫 IoT 弱點掃描報告的資安顧問，請使用繁體中文回答。",
            },
            {
                "role": "user",
                "content": user_prompt,
            },
        ],
        temperature=0.3,
    )

    return response.choices[0].message.content.strip()


def build_text_report(
    device: Dict,
    scan: Dict,
    vulns: List[Dict],
) -> str:
    """
    對外給 api.app 用的函式：
    1. 優先嘗試用 LLM 產生報告
    2. 如果失敗（沒 key、連不上、超時等），就退回模板版，系統不會整個爆掉
    """
    try:
        return _build_llm_report(device, scan, vulns)
    except Exception:
        # 這裡你可以加 logging，把錯誤印出來方便 debug
        return _build_template_report(device, scan, vulns)
