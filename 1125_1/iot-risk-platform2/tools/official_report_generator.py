from __future__ import annotations

import datetime
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Tuple, Optional

from jinja2 import Environment, FileSystemLoader, select_autoescape


def _default_db_path() -> str:
    """
    回傳預設的 SQLite DB 路徑（專案根目錄下的 iot_risk_final.db）
    """
    current_dir = Path(__file__).resolve().parent  # tools/
    project_root = current_dir.parent              # 專案根目錄
    db_path = project_root / "iot_risk_final.db"
    return str(db_path)


def get_scan_context(scan_id: int, db_path: str | None = None) -> Dict[str, Any]:
    """
    從 SQLite 資料庫撈取指定 scan_id 的資料，組成報告用的 context dict。

    目前假設資料表結構：
      - scan_tasks(id, device_id, started_at, finished_at, status,
                   risk_score, risk_level, vuln_critical, vuln_high,
                   vuln_medium, vuln_low, ...)
      - devices(id, name, ip_address, device_type, criticality, ...)
      - vulnerabilities(id, scan_id, device_id, severity, category,
                        description, cve_id, ...)

    若找不到指定掃描，會拋 ValueError。
    """
    if db_path is None:
        db_path = _default_db_path()

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    # 1) 撈 scan_tasks
    scan_row = cur.execute(
        "SELECT * FROM scan_tasks WHERE id = ?",
        (scan_id,),
    ).fetchone()
    if scan_row is None:
        conn.close()
        raise ValueError(f"Scan with id {scan_id} not found")

    scan = dict(scan_row)

    # 2) 撈對應的 device
    device_row = cur.execute(
        "SELECT * FROM devices WHERE id = ?",
        (scan.get("device_id"),),
    ).fetchone()

    device: Dict[str, Any] = dict(device_row) if device_row is not None else {}

    # === 一、一般資訊 ===
    target = (
        device.get("name")
        or device.get("ip_address")
        or "未命名設備"
    )
    scan_date = scan.get("started_at") or ""
    scope = device.get("ip_address") or ""
    version = "IoT Risk Platform"

    context: Dict[str, Any] = {
        "date": datetime.date.today().isoformat(),  # 評估日期
        "target": target,                           # 目標設備
        "scan_date": scan_date,                     # 掃描日期
        "scope": scope,                             # 掃描範圍（這邊先用 IP）
        "version": version,                         # 掃描工具版本（簡單寫死）
    }

    # === 二、資產清單（本次掃描關聯的設備） ===
    assets: List[Dict[str, Any]] = []
    if device:
        assets.append(
            {
                "name": device.get("name"),
                "type": device.get("device_type"),
                "criticality": device.get("criticality"),
            }
        )
    context["assets"] = assets
    context["asset_count"] = len(assets)

    # === 三、弱點清單 ===
    # 這邊不用 cves table，直接從 vulnerabilities + devices join 出設備名稱與 cve_id
    vuln_rows = cur.execute(
        """
        SELECT
            v.*,
            d.name AS asset_name
        FROM vulnerabilities v
        LEFT JOIN devices d ON v.device_id = d.id
        WHERE v.scan_id = ?
        """,
        (scan_id,),
    ).fetchall()

    vulnerabilities: List[Dict[str, Any]] = []
    critical = high = medium = low = 0

    for vuln_row in vuln_rows:
        row = dict(vuln_row)

        sev = (row.get("severity") or "").lower()
        if sev == "critical":
            critical += 1
        elif sev == "high":
            high += 1
        elif sev == "medium":
            medium += 1
        else:
            low += 1

        vulnerabilities.append(
            {
                # 資產名稱
                "asset": row.get("asset_name") or target,
                # 弱點類型：優先用 category，沒有就用 description
                "vuln_type": row.get("category") or row.get("description"),
                # CVE 名稱：直接用 cve_id 即可（你有說「不要太多文字，只要看到 CVE 名稱」）
                "cve": row.get("cve_id") or "",
                # 建議：先放一個通用句，之後可以依 category 去對應更細緻的建議
                "recommendation": "請依弱點類型套用對應的修補建議，優先處理高風險項目。",
            }
        )

    context["vulnerabilities"] = vulnerabilities
    context["vuln_count"] = len(vulnerabilities)
    context["critical_count"] = critical
    context["high_count"] = high
    context["medium_count"] = medium
    context["low_count"] = low

    conn.close()
    return context


def render_report(
    context: Dict[str, Any],
    template_name: str,
    output_html: str,
    output_pdf: Optional[str] = None,
) -> Tuple[str, Optional[str]]:
    """
    使用 Jinja2 範本產出報告 HTML，必要時也產出 PDF（若已安裝 weasyprint）。

    template_name 會到 專案根目錄下的 templates/ 去找，
    例如： templates/risk_report_template.html
    """
    current_dir = Path(__file__).resolve().parent
    templates_dir = current_dir.parent / "templates"

    env = Environment(
        loader=FileSystemLoader(str(templates_dir)),
        autoescape=select_autoescape(["html"]),
    )
    template = env.get_template(template_name)

    # 渲染 HTML
    html = template.render(**context)

    # 寫入 HTML 檔
    output_html_path = Path(output_html)
    output_html_path.parent.mkdir(parents=True, exist_ok=True)
    output_html_path.write_text(html, encoding="utf-8")

    pdf_path: Optional[str] = None
    if output_pdf is not None:
        try:
            from weasyprint import HTML  # type: ignore[import-not-found]

            HTML(string=html).write_pdf(output_pdf)
            pdf_path = output_pdf
        except ImportError:
            # 如果沒安裝 weasyprint，就略過 PDF 產生
            pdf_path = None

    return str(output_html_path), pdf_path
