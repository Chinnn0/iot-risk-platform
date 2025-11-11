from typing import List, Dict


def build_text_report(
    device: Dict,
    scan: Dict,
    vulns: List[Dict],
) -> str:
    """
    根據設備資訊、掃描結果與弱點清單，產出一份文字風險報告。
    """

    name = device.get("name") or "未命名設備"
    ip = device.get("ip_address") or "未知 IP"
    dev_type = device.get("device_type") or "未填寫"
    criticality = device.get("criticality") or "medium"

    score = scan.get("risk_score", 0)
    level = scan.get("risk_level", "none")

    # 統計各嚴重度數量
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for v in vulns:
        sev = (v.get("severity") or "medium").lower()
        if sev not in counts:
            sev = "medium"
        counts[sev] += 1

    total_vulns = len(vulns)

    # 1. 基本資料
    lines: list[str] = []
    lines.append(f"設備名稱：{name} (IP: {ip})")
    lines.append(f"設備類型：{dev_type}")
    lines.append(f"設備重要度：{criticality}")
    lines.append("")

    # 2. 分數與風險等級
    lines.append(f"本次評估風險分數：{round(score, 1)} 分（滿分 100）")
    lines.append(f"本次評估風險等級：{level}")
    lines.append("")

    # 3. 弱點統計摘要
    if total_vulns == 0:
        lines.append("本次掃描未發現已知弱點。")
    else:
        lines.append(
            "本次共發現弱點 {} 項（critical: {} / high: {} / medium: {} / low: {}）".format(
                total_vulns,
                counts["critical"],
                counts["high"],
                counts["medium"],
                counts["low"],
            )
        )
        lines.append("以下為重點弱點摘要：")

        for i, v in enumerate(vulns, start=1):
            sev = v.get("severity", "").upper()
            cat = v.get("category") or "-"
            port = v.get("port")
            svc = v.get("service") or "-"

            port_str = f"Port {port}" if port is not None else "Port -"

            lines.append(f"{i}. [{sev}] {cat} - {port_str} / {svc}")
            desc = v.get("description") or ""
            sug = v.get("suggestion") or ""
            if desc:
                lines.append(f"   描述：{desc}")
            if sug:
                lines.append(f"   建議：{sug}")
            lines.append("")

    # 4. 整體建議（依風險等級）
    lines.append("整體建議：")
    if level == "high":
        lines.append("－ 本次評估風險等級為「高」，建議立即優先處理嚴重與高風險弱點，並在修補後重新進行一次完整評估。")
    elif level == "medium":
        lines.append("－ 本次評估風險等級為「中」，建議在近期維運排程中安排修補，避免弱點長期存在。")
    elif level == "low":
        lines.append("－ 本次評估風險等級為「低」，建議持續監控，並將弱點修補納入例行維護。")
    else:
        lines.append("－ 本次評估未發現明顯風險，仍建議定期重新進行風險評估，以確保環境安全。")

    return "\n".join(lines)
