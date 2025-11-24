import os
import pdfkit
import socket
import smtplib
import asyncio

from datetime import datetime, timedelta, timezone
from typing import Optional, Literal, List, Dict
from zoneinfo import ZoneInfo
from email.mime.text import MIMEText
from email.header import Header
from fastapi import FastAPI, Depends, HTTPException, Response, Request, Query, BackgroundTasks, Form
from fastapi.responses import RedirectResponse
from pydantic import BaseModel
from sqlalchemy import func, case, text
from sqlalchemy.orm import Session
from fastapi.templating import Jinja2Templates
from fastapi.responses import HTMLResponse, FileResponse
from collections import Counter
from etl.database import SessionLocal  # 或你原本用的路徑
from etl.schema import Device, ScanTask, Vulnerability  # 你的 ORM model

from etl.database import SessionLocal, init_db
from etl.schema import Device as DeviceModel, ScanTask, Vulnerability, AIReport
from risk.scoring import compute_risk, compute_device_risk_score
from ai.report import build_text_report
from scanner.engine import run_scan
from risk.cve_enricher import enrich_findings_with_cves  # ★ 新增：CVE enrichment
from risk.device_fingerprint import build_device_profile   # ★ 新增：設備指紋
from risk.threat_modeling import build_threat_scenarios, aggregate_threats  # ★ 新增：威脅建模
from risk.risk_tebc import TEBCEvaluateRequest, TEBCEvaluateResponse, evaluate_tebc
app = FastAPI(title="IoT Risk Platform")
templates = Jinja2Templates(directory="templates")

WKHTMLTOPDF_CMD = r"C:\Program Files\wkhtmltopdf\bin\wkhtmltopdf.exe"
PDFKIT_CONFIG = pdfkit.configuration(wkhtmltopdf=WKHTMLTOPDF_CMD)

def html_to_pdf_with_pdfkit(html_str: str, output_path: str) -> str:
    options = {
        "encoding": "UTF-8",
        "page-size": "A4",
        "margin-top": "10mm",
        "margin-right": "10mm",
        "margin-bottom": "10mm",
        "margin-left": "10mm",
    }
    pdfkit.from_string(
        html_str,
        output_path,
        configuration=PDFKIT_CONFIG,
        options=options,
    )
    return output_path

# 啟動時建立資料表
init_db()

# ---------- DB 連線 Dependency ----------
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ---------- Pydantic 模型（請求 / 回應用） ----------
class DeviceCreate(BaseModel):
    name: str
    ip_address: str
    device_type: Optional[str] = None
    os: Optional[str] = None
    location: Optional[str] = None
    criticality: Optional[str] = "medium"  # high / medium / low
    asset_group: Optional[str] = None      # 設備分類（例如：生產設備 / 實驗室）
    asset_tags: Optional[str] = None       # 資產標籤（逗號分隔）

    class Config:
        extra = "ignore"  # 多的欄位直接忽略，避免 422

class DeviceRiskEvaluateInput(BaseModel):
    """
    給 /risk-assessment/devices/{device_id}/evaluate 用的輸入。
    """
    scan_id: Optional[int] = None  # 若沒給，就用最新一筆 completed 掃描
    existing_controls: str = ""
    planned_measures: str = ""
    residual_risk_strategy: Literal["accept", "reduce", "avoid", "transfer"] = "reduce"
    residual_risk_note: str = ""
    control_strength: Literal["weak", "normal", "good", "strong"] = "weak"

class Device(BaseModel):
    id: int
    name: str
    ip_address: str
    device_type: Optional[str] = None
    os: Optional[str] = None
    location: Optional[str] = None
    criticality: Optional[str] = None
    asset_group: Optional[str] = None
    asset_tags: Optional[str] = None
    status: Optional[str] = None
    last_risk_score: Optional[float] = None
    last_risk_level: Optional[str] = None
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True  # 讓 Pydantic 可以從 ORM 物件建立


class DeviceUpdate(BaseModel):
    name: Optional[str] = None
    device_type: Optional[str] = None
    os: Optional[str] = None
    location: Optional[str] = None
    criticality: Optional[str] = None  # high / medium / low
    asset_group: Optional[str] = None
    asset_tags: Optional[str] = None

class ScanCreate(BaseModel):
    scan_type: str = "full"  # 之後你可以支援 full / custom


class ScanHandlingUpdate(BaseModel):
    handling_status: Literal["unhandled", "in_progress", "resolved", "accepted"]
    handled_by: Optional[str] = None
    handled_note: Optional[str] = None


# ---------- 測試用 ----------
@app.get("/health")
def health():
    return {"status": "ok"}

# ---------- 首頁導向 ----------
# 讓使用者直接進入儀表板總覽頁
@app.get("/", include_in_schema=False)
def root_redirect():
    """根路由導向至前端總覽頁，避免使用者看到空白頁或 API 說明。"""
    return RedirectResponse(url="/ui/summary")


# ---------- IoT 資安概論 / 說明 ----------
@app.get("/iot-overview")
def iot_overview():
    return {
        "title": "IoT 資安概論（家用／小型企業環境）",
        "description": (
            "本系統專門用來評估家用與小型企業環境中的 IoT 資安風險。"
            "透過自動化掃描與風險評分，盤點路由器後方的各種設備（如 IP 攝影機、智慧插座、NAS、手機等），"
            "找出常見問題，例如對外開放的管理介面、預設帳號密碼、未加密 HTTP／MQTT 與老舊韌體等，"
            "並以量化分數與 AI 報告協助使用者了解哪些設備風險較高、應優先修補。"
        ),
        "architecture": [
            "Internet → 路由器／閘道器 → 內網設備（PC／手機／IoT 裝置）",
            "IoT 裝置多半位於路由器後方內網，透過 NAT 對外上網",
        ],
        "attack_surface": [
            "對外開放的管理介面與服務（HTTP、Telnet、RTSP 等）",
            "預設帳號密碼或弱密碼，長期未變更",
            "未加密的通訊協定（HTTP、未受保護的 MQTT）",
            "長期未更新的韌體與服務版本，包含已知 CVE 弱點",
        ],
    }


# ---------- 設備 CRUD ----------
@app.get("/ui/devices/{device_id}/risk", response_class=HTMLResponse)
def device_risk_page(
    request: Request,
    device_id: int,
    db: Session = Depends(get_db),
):
    """
    單一設備風險概況頁（UI 用）
    - 顯示設備基本資料
    - 顯示該設備最近一次完成掃描的風險分數與嚴重度分布
    - 列出最近幾次掃描分數
    - 列出本次掃描的重要弱點列表
    """
    device = db.query(DeviceModel).filter(DeviceModel.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="找不到此設備")

    # 取得該設備所有已完成掃描，最新在前
    scans = (
        db.query(ScanTask)
        .filter(
            ScanTask.device_id == device_id,
            ScanTask.status == "completed",
        )
        .order_by(ScanTask.finished_at.desc())
        .all()
    )

    latest_scan = scans[0] if scans else None

    # 預設統計
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    category_counts = {}
    vuln_rows = []

    if latest_scan:
        vulns = (
            db.query(Vulnerability)
            .filter(Vulnerability.scan_id == latest_scan.id)
            .all()
        )

        for v in vulns:
            # 嚴重度統計
            sev = (v.severity or "medium").lower()
            if sev not in severity_counts:
                sev = "medium"
            severity_counts[sev] += 1

            # 類別統計
            cat = v.category or "未分類"
            category_counts[cat] = category_counts.get(cat, 0) + 1

            # 弱點清單資料列
            vuln_rows.append(
                {
                    "id": v.id,
                    "severity": v.severity,
                    "category": v.category,
                    "port": v.port,
                    "service": v.service,
                    "title": v.title,
                    "description": v.description,
                    "cve_id": v.cve_id,
                }
            )

    category_list = [
        {"category": cat, "count": cnt}
        for cat, cnt in sorted(category_counts.items(), key=lambda x: (-x[1], x[0]))
    ]

    # 取最近 5 次掃描當作趨勢用
    last_scans = []
    for s in scans[:5]:
        last_scans.append(
            {
                "id": s.id,
                "scan_type": s.scan_type,
                "finished_at": s.finished_at,
                "risk_score": s.risk_score,
                "risk_level": s.risk_level,
                "total_open_ports": s.total_open_ports,
                "vuln_critical": s.vuln_critical,
                "vuln_high": s.vuln_high,
                "vuln_medium": s.vuln_medium,
                "vuln_low": s.vuln_low,
            }
        )

    context = {
        "request": request,
        "device": device,
        "latest_scan": latest_scan,
        "severity_counts": severity_counts,
        "category_list": category_list,
        "last_scans": last_scans,
        "vuln_rows": vuln_rows,
    }
    return templates.TemplateResponse("device_risk.html", context)

@app.get("/devices", response_model=List[Device])
def list_devices(db: Session = Depends(get_db)):
    devices = db.query(DeviceModel).all()
    return devices


@app.post("/devices", response_model=Device)
def create_device(payload: "DeviceCreate", db: Session = Depends(get_db)):
    # 檢查 IP 是否已存在
    exists = (
        db.query(DeviceModel)
        .filter(DeviceModel.ip_address == payload.ip_address)
        .first()
    )
    if exists:
        raise HTTPException(status_code=400, detail="IP 已存在，請勿重複新增")

    new_dev = DeviceModel(
        name=payload.name,
        ip_address=payload.ip_address,
        device_type=payload.device_type,
        os=payload.os,
        location=payload.location,
        criticality=payload.criticality,
        asset_group=payload.asset_group,
        asset_tags=payload.asset_tags,
    )
    db.add(new_dev)
    db.commit()
    db.refresh(new_dev)
    return new_dev


@app.get("/devices/{device_id}", response_model=Device)
def get_device(device_id: int, db: Session = Depends(get_db)):
    device = db.query(DeviceModel).filter(DeviceModel.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="找不到該設備")
    return device


@app.patch("/devices/{device_id}", response_model=Device)
def update_device(
    device_id: int,
    payload: DeviceUpdate,
    db: Session = Depends(get_db),
):
    device = db.query(DeviceModel).filter(DeviceModel.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="找不到該設備")

    data = payload.dict(exclude_unset=True)
    for field, value in data.items():
        setattr(device, field, value)

    db.commit()
    db.refresh(device)
    return device


@app.delete("/devices/{device_id}")
def delete_device(device_id: int, db: Session = Depends(get_db)):
    device = db.query(DeviceModel).filter(DeviceModel.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="找不到該設備")

    scans = db.query(ScanTask).filter(ScanTask.device_id == device_id).all()

    for scan in scans:
        db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).delete()
        db.query(AIReport).filter(AIReport.scan_id == scan.id).delete()

    db.query(ScanTask).filter(ScanTask.device_id == device_id).delete()

    db.delete(device)
    db.commit()

    return {"detail": "設備與相關掃描/報告已刪除"}


# ---------- 掃描紀錄 ----------

@app.get("/scans")
def list_scans(db: Session = Depends(get_db)):
    scans = db.query(ScanTask).all()
    return scans

@app.get("/scans/export-pdf")
def export_scans_pdf(
    request: Request,
    scan_id: Optional[List[int]] = Query(default=None, alias="scan_id"),
    db: Session = Depends(get_db),
):
    """
    匯出掃描紀錄成 PDF。
    - 有帶 ?scan_id=1&scan_id=2 就匯出選取的那幾筆
    - 沒帶就匯出全部掃描
    """
    ids = scan_id or []

    q = (
        db.query(ScanTask, DeviceModel)
        .join(DeviceModel, DeviceModel.id == ScanTask.device_id)
        .order_by(ScanTask.started_at.desc())
    )
    if ids:
        q = q.filter(ScanTask.id.in_(ids))

    rows = q.all()
    if not rows:
        raise HTTPException(status_code=400, detail="沒有符合條件的掃描可以匯出")

    tz_tw = ZoneInfo("Asia/Taipei")

    def to_tw(dt: Optional[datetime]) -> Optional[str]:
        if not dt:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(tz_tw).strftime("%Y/%m/%d %H:%M:%S")

    scans_for_tpl = []
    devices_map: dict[int, dict] = {}

    total_scores: List[float] = []
    total_vuln_high = total_vuln_medium = total_vuln_low = 0
    no_score_scans = 0

    for s, dev in rows:
        score = s.risk_score
        if score is not None:
            total_scores.append(score)
        else:
            no_score_scans += 1

        vh = s.vuln_high or 0
        vm = s.vuln_medium or 0
        vl = s.vuln_low or 0
        total_vuln_high += vh
        total_vuln_medium += vm
        total_vuln_low += vl

        scans_for_tpl.append(
            {
                "id": s.id,
                "device_name": dev.name if dev else f"Device {s.device_id}",
                "device_ip": dev.ip_address if dev else "",
                "started_at_tw": to_tw(s.started_at),
                "finished_at_tw": to_tw(s.finished_at),
                "risk_score": score,
                "risk_level": s.risk_level,
                "status": s.status,
                "vuln_high": vh,
                "vuln_medium": vm,
                "vuln_low": vl,
            }
        )

        if dev:
            d = devices_map.get(dev.id)
            finished_at = s.finished_at or s.started_at
            finished_tw = to_tw(finished_at)
            if not d:
                devices_map[dev.id] = {
                    "name": dev.name,
                    "ip": dev.ip_address,
                    "location": dev.location,
                    "criticality": dev.criticality,
                    "scan_count": 1,
                    "max_score": score or 0,
                    "last_scan_tw": finished_tw,
                    "vuln_high": vh,
                    "vuln_medium": vm,
                    "vuln_low": vl,
                    "summary": "",
                }
            else:
                d["scan_count"] += 1
                if score is not None:
                    d["max_score"] = max(d["max_score"], score)
                d["last_scan_tw"] = finished_tw
                d["vuln_high"] += vh
                d["vuln_medium"] += vm
                d["vuln_low"] += vl

    devices_for_tpl = list(devices_map.values())

    max_score = max(total_scores) if total_scores else 0
    avg_score = round(sum(total_scores) / len(total_scores), 1) if total_scores else 0.0

    overall = {
        "total_scans": len(scans_for_tpl),
        "total_devices": len(devices_for_tpl),
        "max_score": max_score,
        "avg_score": avg_score,
        "vuln_high": total_vuln_high,
        "vuln_medium": total_vuln_medium,
        "vuln_low": total_vuln_low,
        "no_score_scans": no_score_scans,
    }

    filters = {"status": None, "risk_level": None, "keyword": ""}

    recommendations = {
        "top3": [
            "優先處理風險分數最高的設備，追蹤其修補進度。",
            "關閉或加強保護未加密的管理介面與高風險通訊協定。",
            "針對高風險設備安排韌體更新與密碼強化。",
        ],
        "followup": [
            "建立固定的掃描排程，定期更新本報告。",
            "將 IoT 設備依重要性分區，降低單一設備遭入侵時的影響範圍。",
        ],
    }

    context = {
        "generated_at": datetime.now(tz_tw).strftime("%Y/%m/%d %H:%M:%S"),
        "generated_by": "系統帳號",
        "filters": filters,
        "overall": overall,
        "scans": scans_for_tpl,
        "devices": devices_for_tpl,
        "recommendations": recommendations,
    }

    template = templates.env.get_template("scan_history_export.html")
    html_str = template.render(**context)

    tmp_dir = os.path.abspath(os.path.join(os.getcwd(), "tmp_reports"))
    os.makedirs(tmp_dir, exist_ok=True)

    filename = f"scan_history_export_{datetime.now(tz_tw).strftime('%Y%m%d_%H%M%S')}.pdf"
    pdf_path = os.path.join(tmp_dir, filename)

    html_to_pdf_with_pdfkit(html_str, pdf_path)

    return FileResponse(
        pdf_path,
        media_type="application/pdf",
        filename=filename,
    )

@app.get("/scans/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="找不到此掃描紀錄")
    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan_id).all()
    return {"scan": scan, "vulnerabilities": vulns}



@app.patch("/scans/{scan_id}/handling")
def update_scan_handling(
    scan_id: int,
    body: ScanHandlingUpdate,
    db: Session = Depends(get_db),
):
    scan = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="找不到該掃描紀錄")

    scan.handling_status = body.handling_status
    scan.handled_by = body.handled_by
    scan.handled_note = body.handled_note

    if body.handling_status in ("resolved", "accepted"):
        scan.handled_at = datetime.utcnow()

    db.commit()
    db.refresh(scan)
    return scan

@app.delete("/scans/{scan_id}")
def delete_scan(scan_id: int, db: Session = Depends(get_db)):
    """
    刪除單一掃描紀錄，並一併移除該次掃描的弱點資料與 AI 報告。
    不會刪除設備本身。
    """
    scan = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="找不到此掃描紀錄")

    # 刪除弱點與 AI 報告
    db.query(Vulnerability).filter(Vulnerability.scan_id == scan_id).delete()
    db.query(AIReport).filter(AIReport.scan_id == scan_id).delete()

    db.delete(scan)
    db.commit()

    return {"detail": "掃描紀錄已刪除"}

# ---------- 對設備發起掃描（含 CVE enrichment） ----------

@app.post("/devices/{device_id}/scan-init")
def init_scan_task(
    device_id: int,
    body: ScanCreate,
    db: Session = Depends(get_db),
):
    device = db.query(DeviceModel).filter(DeviceModel.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="設備不存在")

    scan = ScanTask(
        device_id=device.id,
        scan_type=body.scan_type,
        started_at=datetime.utcnow(),
        status="pending",
        progress=0,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    return {"scan_id": scan.id}

@app.post("/scans/{scan_id}/run")
def run_scan_job(
    scan_id: int,
    db: Session = Depends(get_db),
):
    # 0) 取出既有的 ScanTask 與對應設備
    scan = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="找不到此掃描任務")

    device = db.query(DeviceModel).filter(DeviceModel.id == scan.device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="設備不存在")

    started = datetime.utcnow()

    try:
        # 1) 標記掃描開始，progress = 5%
        scan.started_at = started
        scan.status = "running"
        scan.progress = 5
        db.commit()

        # 2) 執行掃描（用你的 Python engine）
        open_ports, findings = run_scan(
            target_ip=device.ip_address,
            scan_type=scan.scan_type or "full",
        )
        scan.total_open_ports = len(open_ports)
        scan.progress = 35      # 掃 port / 初步 finding 完成
        db.commit()

        vulns: List[Vulnerability] = []

        # 3) 存原本掃描出的弱點
        for f in findings:
            vuln = Vulnerability(
                scan_id=scan.id,
                device_id=device.id,
                severity=f.severity,
                category=f.category,
                port=f.port,
                service=f.service,
                description=f.description,
                evidence=f.evidence,
                suggestion=f.suggestion,
                cve_id=getattr(f, "cve_id", None),
                cvss_base_score=getattr(f, "cvss_base_score", None),
                source=getattr(f, "source", None),
            )
            db.add(vuln)
            vulns.append(vuln)

        db.commit()
        scan.progress = 55      # 弱點寫入 DB 完成
        db.commit()

        # 4) 呼叫 NVD / 本地 DB 做 CVE enrichment（不讓失敗影響主要流程）
        try:
            device_info = {
                "id": device.id,
                "name": device.name,
                "ip_address": device.ip_address,
                "device_type": device.device_type,
                "location": device.location,
                "criticality": device.criticality,
                "os": device.os,
                "cpe": device.cpe,
            }
            # 利用 open_ports + 上面資訊做設備指紋
            profile = build_device_profile(device_info, open_ports)
            device_info["device_profile"] = profile  # 傳給 cve_enricher 用

            cve_vuln_dicts = enrich_findings_with_cves(device_info, findings)

            for cv in cve_vuln_dicts:
                cve_vuln = Vulnerability(
                    scan_id=scan.id,
                    device_id=device.id,
                    severity=cv["severity"],
                    category=cv["category"],  # 一般會是 "CVE"
                    port=cv["port"],
                    service=cv["service"],
                    description=cv["description"],
                    evidence=None,  # NVD / 本地 CVE 不會有你的實際封包證據
                    suggestion=cv["suggestion"],
                    cve_id=cv.get("cve_id"),
                    cvss_base_score=cv.get("cvss_base_score"),
                    source=cv.get("source", "nvd_api"),
                )
                db.add(cve_vuln)
                vulns.append(cve_vuln)

            db.commit()
        except Exception as e:
            print("【DEBUG】CVE enrichment 失敗：", repr(e))
            db.rollback()

        scan.progress = 80      # CVE enrichment 結束
        db.commit()

        # 5) 用「全部 vulns（含 CVE）」算風險分數
        risk_score, risk_level, counts = compute_risk(
            device_criticality=device.criticality,
            vulns=vulns,
        )

        # 5-1) 拆分「弱點項目」與「CVE 數量」
        # 6) 統計弱點嚴重度與類別（排除 CVE 參考，CVE 另計）
        non_cve_vulns = [v for v in vulns if not v.cve_id]
        cve_vulns     = [v for v in vulns if v.cve_id]

        scan.risk_score = risk_score
        scan.risk_level = risk_level
        scan.vuln_critical = counts.get("critical", 0)
        scan.vuln_high = counts.get("high", 0)
        scan.vuln_medium = counts.get("medium", 0)
        scan.vuln_low = counts.get("low", 0)
        scan.finished_at = datetime.utcnow()
        scan.status = "completed"
        scan.progress = 100     # ✅ 完成

        # 6) 更新 Device 的最後風險資訊（dashboard 用）
        device.last_risk_score = risk_score
        device.last_risk_level = risk_level or "none"
        if risk_level == "high":
            device.status = "critical"
        elif risk_level == "medium":
            device.status = "warning"
        elif risk_level in ("low", "none"):
            device.status = "online"
        else:
            device.status = "unknown"

        db.commit()
        db.refresh(scan)
        db.refresh(device)

        # 這支 API 主要是給後端跑掃描用，前端狀態用 /scans/{id}/status 取得
        return {"message": "掃描完成", "scan_id": scan.id}

    except Exception as e:
        db.rollback()
        scan.status = "failed"
        scan.progress = 0
        scan.finished_at = datetime.utcnow()
        db.commit()
        print("【ERROR】run_scan_job 失敗：", repr(e))
        raise


@app.get("/devices/{device_id}/scans")
def list_device_scans(device_id: int, db: Session = Depends(get_db)):
    device = db.query(DeviceModel).filter(DeviceModel.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="找不到該設備")

    scans = (
        db.query(ScanTask)
        .filter(ScanTask.device_id == device_id)
        .order_by(ScanTask.started_at.asc())
        .all()
    )

    return scans


@app.get("/devices/{device_id}/scan-trend")
def get_device_scan_trend(device_id: int, db: Session = Depends(get_db)):
    device = db.query(DeviceModel).filter(DeviceModel.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="找不到該設備")

    scans = (
        db.query(ScanTask)
        .filter(ScanTask.device_id == device_id)
        .order_by(ScanTask.started_at.asc())
        .all()
    )

    trend = []
    prev_score: Optional[float] = None

    for s in scans:
        delta = None
        if prev_score is not None and s.risk_score is not None:
            delta = s.risk_score - prev_score

        trend.append(
            {
                "scan_id": s.id,
                "started_at": s.started_at,
                "finished_at": s.finished_at,
                "risk_score": s.risk_score,
                "risk_level": s.risk_level,
                "delta_from_prev": delta,
                "vuln_critical": s.vuln_critical,
                "vuln_high": s.vuln_high,
                "vuln_medium": s.vuln_medium,
                "vuln_low": s.vuln_low,
            }
        )
        prev_score = s.risk_score

    return {
        "device_id": device.id,
        "device_name": device.name,
        "trend": trend,
    }

@app.get("/scans/{scan_id}/status")
def get_scan_status(scan_id: int, db: Session = Depends(get_db)):
    scan = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="找不到此掃描任務")

    # 先準備基本欄位
    result = {
        "scan_id": scan.id,
        "device_id": scan.device_id,
        "status": scan.status,
        "progress": scan.progress or 0,
        "risk_score": scan.risk_score,
        "risk_level": scan.risk_level,
        "vulnerability_count": 0,
        "cve_count": 0,
        "open_ports": [],
    }

    # 還在 pending / running 的時候，可能還沒任何弱點資料，可以直接回傳
    if scan.status in ("pending", "running"):
        return result

    # 已完成或失敗：計算弱點統計 & 開放 Port
    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).all()

    non_cve = [v for v in vulns if (v.category or "").upper() != "CVE"]
    cves = [v for v in vulns if (v.category or "").upper() == "CVE"]
    result["vulnerability_count"] = len(non_cve)
    result["cve_count"] = len(cves)

    # 由 vulnerabilities 推回 Port 清單（依 port 分組）
    port_map = {}
    for v in vulns:
        if v.port is None:
            continue
        if v.port not in port_map:
            port_map[v.port] = v.service or ""

    result["open_ports"] = [
        {"port": p, "service": svc}
        for p, svc in sorted(port_map.items(), key=lambda x: x[0])
    ]

    return result

# ---------- 設備輕量監控與告警 ----------

class DeviceMonitorResult(BaseModel):
    device_id: int
    device_name: str
    ip_address: str

    online: bool
    baseline_scan_id: Optional[int] = None
    baseline_ports: List[int] = []
    current_open_ports: List[int] = []
    new_open_ports: List[int] = []
    closed_ports: List[int] = []

    has_change: bool = False


class MonitorAlertOut(BaseModel):
    id: int
    device_id: int
    device_name: str
    level: str
    message: str
    created_at: str
    is_read: bool = False

def _ensure_monitor_alerts_table(db: Session) -> None:
    """
    確保 monitor_alerts 表存在，並至少有 is_read 欄位。
    """
    # 建表（若表已存在，這裡不會改變原本欄位）
    db.execute(
        text(
            """
            CREATE TABLE IF NOT EXISTS monitor_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id INTEGER NOT NULL,
                level TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL,
                is_read INTEGER NOT NULL DEFAULT 0
            );
            """
        )
    )
    db.commit()

    # 舊版資料庫可能沒有 is_read 欄位，再補上（已存在就會丟錯，直接忽略）
    try:
        db.execute(
            text(
                "ALTER TABLE monitor_alerts "
                "ADD COLUMN is_read INTEGER NOT NULL DEFAULT 0;"
            )
        )
        db.commit()
    except Exception:
        db.rollback()



def _create_monitor_alert(db: Session, device_id: int, level: str, message: str) -> bool:
    """
    寫入一筆監控告警事件。
    回傳 True 代表真的新增了一筆（狀態有改變）
    回傳 False 代表上一筆告警內容一樣，直接略過。
    """
    _ensure_monitor_alerts_table(db)

    # 先抓這個 device 的上一筆告警
    last_row = db.execute(
        text(
            """
            SELECT id, level, message, created_at
            FROM monitor_alerts
            WHERE device_id = :device_id
            ORDER BY created_at DESC
            LIMIT 1
            """
        ),
        {"device_id": device_id},
    ).fetchone()

    if last_row is not None:
        _, last_level, last_msg, _ = last_row
        if last_level == level and last_msg == message:
            # 狀態與上一筆完全相同 → 閉嘴
            return False

    created_at = datetime.now(timezone.utc).isoformat()
    db.execute(
        text(
            """
            INSERT INTO monitor_alerts (device_id, level, message, created_at)
            VALUES (:device_id, :level, :message, :created_at)
            """
        ),
        {
            "device_id": device_id,
            "level": level,
            "message": message,
            "created_at": created_at,
        },
    )
    db.commit()

    # 只有第一次出現這種狀態時才會印 log
    print(f"[MONITOR][ALERT] device_id={device_id}, level={level}, message={message}, at={created_at}")
    return True


def _get_recent_monitor_alerts(
    db: Session,
    limit: int = 50,
    device_id: Optional[int] = None,
):
    """
    取出最近的監控告警列表，給前端「告警列表」使用。
    可以指定 device_id 只看單一設備。
    """
    _ensure_monitor_alerts_table(db)

    if device_id is not None:
        rows = db.execute(
            text(
                """
                SELECT id, device_id, level, message, created_at, is_read
                FROM monitor_alerts
                WHERE device_id = :device_id
                ORDER BY created_at DESC
                LIMIT :limit
                """
            ),
            {"device_id": device_id, "limit": limit},
        ).fetchall()
    else:
        rows = db.execute(
            text(
                """
                SELECT id, device_id, level, message, created_at, is_read
                FROM monitor_alerts
                ORDER BY created_at DESC
                LIMIT :limit
                """
            ),
            {"limit": limit},
        ).fetchall()

    return rows


def _get_baseline_ports_for_device(
    db: Session,
    device_id: int,
) -> tuple[List[int], Optional[ScanTask]]:
    """
    以最近一筆 completed 掃描當作基準：
    - 從該次掃描的 Vulnerability 裡，把有 port 的都當成「當時偵測到的開放服務」
    - 若完全沒有 port 資訊，就 fallback 幾個常見 port
    """
    scan = (
        db.query(ScanTask)
        .filter(
            ScanTask.device_id == device_id,
            ScanTask.status == "completed",
        )
        .order_by(ScanTask.finished_at.desc())
        .first()
    )
    if not scan:
        return [], None

    vulns = (
        db.query(Vulnerability)
        .filter(Vulnerability.scan_id == scan.id)
        .all()
    )

    ports: set[int] = set()
    for v in vulns:
        if v.port is not None:
            ports.add(v.port)

    # 如果掃描結果裡沒有帶任何 port，就給幾個常見服務當作輕量探測目標
    if not ports:
        ports.update([21, 22, 23, 80, 1883, 3306])

    return sorted(ports), scan


def _probe_ports(ip: str, ports: List[int], timeout: float = 1.0) -> dict[int, bool]:
    """
    簡單的 TCP connect 探測：
    - 能連上 → True
    - 連不上 → False
    """
    results: dict[int, bool] = {}
    for p in sorted(set(ports)):
        try:
            with socket.create_connection((ip, p), timeout=timeout):
                results[p] = True
        except OSError:
            results[p] = False
    return results


def _monitor_single_device(
    db: Session,
    device: DeviceModel,
) -> DeviceMonitorResult:
    """
    對單一設備執行一次「輕量監控」：

    重新設計重點：
    - 每次監控都算出一個「目前狀態訊息」：
        - 離線：warning + 離線訊息
        - port 有變化：warning + 變化內容
        - 沒有變化且在線：info +「設備狀態已恢復正常」
    - 每次都呼叫 _create_monitor_alert：
        - 若和上一筆 (level, message) 一樣 → _create_monitor_alert 會略過，不寫入
        - 若不同 → 新增一筆 alert（代表狀態真的改變了）
    - 這樣就可以：
        - 關掉 1883 時出一次 warning
        - 再開回 1883 時出一次 info「恢復正常」
        - 同一種狀態不會一直重複寫入
    """

    # 1) 取得「基準掃描」的 port 列表
    baseline_ports, latest_scan = _get_baseline_ports_for_device(db, device.id)

    if not baseline_ports:
        # 沒有任何完成掃描 → 仍然進行「在線檢查」，但不做 new_open / closed 比較
        baseline_ports = [21, 22, 23, 80, 1883, 3306]
        latest_scan_id = None
    else:
        latest_scan_id = latest_scan.id if latest_scan else None

    # 2) 輕量探測目前開放 port
    probe_result = _probe_ports(device.ip_address, baseline_ports)
    current_open_ports = sorted([p for p, ok in probe_result.items() if ok])

    # 視為「在線」：至少有一個 port 有回應
    online = len(current_open_ports) > 0

    # 3) 若有基準掃描，就比對差異；沒有則 new_open / closed 都是空
    if latest_scan_id is not None:
        baseline_set = set(baseline_ports)
        current_set = set(current_open_ports)

        new_open = sorted(list(current_set - baseline_set))
        closed = sorted(list(baseline_set - current_set))
    else:
        new_open = []
        closed = []

    # 4) 決定這次的「狀態等級」與「訊息」
    if not online:
        # 完全沒回應 → 異常
        level = "warning"
        message = "設備目前疑似離線（所有監控 port 無回應）"
    elif new_open or closed:
        # 有新開或關閉的 port → 異常
        level = "warning"
        parts: List[str] = []
        if new_open:
            parts.append(f"新增開放 port：{new_open}")
        if closed:
            parts.append(f"關閉的 port：{closed}")
        message = "；".join(parts)
    else:
        # 在線且與 baseline ports 相同 → 視為「恢復正常」
        level = "info"
        message = "設備狀態已恢復正常"

    # 5) 每次都交給告警系統處理：
    #    - 若狀態跟上一筆一模一樣 → _create_monitor_alert 會直接 return False
    #    - 若狀態不同 → 新增一筆 alert，回傳 True
    created = _create_monitor_alert(
        db,
        device_id=device.id,
        level=level,
        message=message,
    )

    # has_change：對外來說，只要不是 info（正常）都算「有異常」
    has_change = level != "info"

    # 只有在「真的新增一筆 alert」而且是異常時，才印出 CHANGE log，避免洗版
    if created and has_change:
        print(
            f"[MONITOR][CHANGE] device_id={device.id}, name={device.name}, "
            f"ip={device.ip_address}, online={online}, "
            f"new_open={new_open}, closed={closed}, msg={message}"
        )

    return DeviceMonitorResult(
        device_id=device.id,
        device_name=device.name,
        ip_address=device.ip_address,
        online=online,
        baseline_scan_id=latest_scan_id,
        baseline_ports=baseline_ports,
        current_open_ports=current_open_ports,
        new_open_ports=new_open,
        closed_ports=closed,
        has_change=has_change,
    )



@app.post("/devices/{device_id}/monitor-once", response_model=DeviceMonitorResult)
def monitor_device_once(
    device_id: int,
    db: Session = Depends(get_db),
):
    """
    手動針對單一設備執行一次輕量監控：
    - 有異常時會寫入 monitor_alerts 表（但若狀態跟上一筆相同，就不會重複寫入）
    """
    device = db.query(DeviceModel).filter(DeviceModel.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="找不到該設備")

    result = _monitor_single_device(db, device)
    return result


@app.get("/alerts/recent", response_model=List[MonitorAlertOut])
def get_recent_alerts(
    device_id: Optional[int] = Query(None, description="若指定則只顯示該設備的告警"),
    limit: int = Query(50, ge=1, le=200, description="最多回傳幾筆告警"),
    db: Session = Depends(get_db),
):
    """
    取得最近的監控告警列表（系統內提示用）。
    之後可以在前端做「🔔 告警」按鈕來呼叫這支 API。
    """
    rows = _get_recent_monitor_alerts(db, limit=limit, device_id=device_id)
    alerts: List[MonitorAlertOut] = []

    device_ids = {r[1] for r in rows}
    devices = (
        db.query(DeviceModel)
        .filter(DeviceModel.id.in_(device_ids))
        .all()
        if device_ids
        else []
    )
    device_map = {d.id: d for d in devices}

    for r in rows:
        alert_id, dev_id, level, message, created_at, is_read = r
        dev = device_map.get(dev_id)
        device_name = dev.name if dev else f"Device {dev_id}"
        alerts.append(
            MonitorAlertOut(
                id=alert_id,
                device_id=dev_id,
                device_name=device_name,
                level=level,
                message=message,
                created_at=created_at,
                is_read=bool(is_read),
            )
        )
    return alerts

@app.post("/alerts/{alert_id}/read")
def mark_alert_read(alert_id: int, db: Session = Depends(get_db)):
    """
    將單一告警標記為已讀。
    """
    _ensure_monitor_alerts_table(db)
    db.execute(
        text("UPDATE monitor_alerts SET is_read = 1 WHERE id = :id"),
        {"id": alert_id},
    )
    db.commit()
    return {"status": "ok"}


@app.post("/alerts/read-all")
def mark_all_alerts_read(
    device_id: Optional[int] = Query(
        None, description="若指定則只標記該設備的告警為已讀"
    ),
    db: Session = Depends(get_db),
):
    """
    將全部（或指定設備）的告警標記為已讀。
    給前端「清除告警 / 全部已讀」使用。
    """
    _ensure_monitor_alerts_table(db)
    if device_id is not None:
        db.execute(
            text(
                "UPDATE monitor_alerts "
                "SET is_read = 1 WHERE device_id = :device_id"
            ),
            {"device_id": device_id},
        )
    else:
        db.execute(text("UPDATE monitor_alerts SET is_read = 1"))
    db.commit()
    return {"status": "ok"}

async def _monitor_all_devices_loop(interval_seconds: int = 300):
    """
    背景排程：
    - 伺服器啟動後，每隔 interval_seconds 秒（預設 300 秒 = 5 分鐘）
      對所有設備做一次輕量監控，有異常就寫入告警。
    - 測試時你可以把 interval_seconds 改成 3 秒，方便觀察。
    """
    # 稍微等伺服器啟動穩定
    await asyncio.sleep(5)

    while True:
        db = SessionLocal()
        try:
            devices = db.query(DeviceModel).all()
            for device in devices:
                try:
                    _monitor_single_device(db, device)
                except Exception as e:
                    print(f"[MONITOR] 監控設備 {device.id} 發生錯誤：{e}")
        finally:
            db.close()

        await asyncio.sleep(interval_seconds)


@app.on_event("startup")
async def start_monitor_background_task():
    """
    伺服器啟動時，自動開一個背景任務跑 _monitor_all_devices_loop，
    也就是「每五分鐘自動監控所有設備」。
    """
    asyncio.create_task(_monitor_all_devices_loop())


# ---------- AI 報告 ----------

@app.post("/scans/{scan_id}/ai-report")
def generate_ai_report(scan_id: int, db: Session = Depends(get_db)):
    scan = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="找不到此掃描紀錄")

    device = db.query(DeviceModel).filter(DeviceModel.id == scan.device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="找不到相關設備")

    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan_id).all()

    device_dict = {
        "name": device.name,
        "ip_address": device.ip_address,
        "device_type": device.device_type,
        "criticality": device.criticality,
        "location": device.location,
    }
    scan_dict = {
        "risk_score": scan.risk_score,
        "risk_level": scan.risk_level,
    }
    vulns_list = [
        {
            "severity": v.severity,
            "category": v.category,
            "port": v.port,
            "service": v.service,
            "description": v.description,
            "suggestion": v.suggestion,
            "cve_id": v.cve_id,
            "cvss_base_score": v.cvss_base_score,
            "source": v.source,
        }
        for v in vulns
    ]

    text = build_text_report(device_dict, scan_dict, vulns_list)

    existing = db.query(AIReport).filter(AIReport.scan_id == scan_id).first()

    if existing:
        existing.report_text = text
    else:
        existing = AIReport(
            scan_id=scan_id,
            device_id=device.id,
            report_text=text,
        )
        db.add(existing)

    db.commit()
    db.refresh(existing)

    return {
        "ai_report_id": existing.id,
        "scan_id": scan_id,
        "device_id": device.id,
        "report_text": text,
    }


@app.get("/ai-reports")
def list_ai_reports(db: Session = Depends(get_db)):
    reports = db.query(AIReport).all()
    return reports


@app.get("/ai-reports/{report_id}/text")
def get_ai_report_text(report_id: int, db: Session = Depends(get_db)):
    report = db.query(AIReport).filter(AIReport.id == report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="找不到報告")

    return Response(
        content=report.report_text,
        media_type="text/plain; charset=utf-8",
    )


@app.get("/ai-reports/{report_id}")
def get_ai_report(report_id: int, db: Session = Depends(get_db)):
    report = db.query(AIReport).filter(AIReport.id == report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="找不到 AI 報告")

    scan = db.query(ScanTask).filter(ScanTask.id == report.scan_id).first()
    device = db.query(DeviceModel).filter(DeviceModel.id == report.device_id).first()

    return {
        "id": report.id,
        "scan_id": report.scan_id,
        "device_id": report.device_id,
        "device_name": device.name if device else None,
        "device_ip": device.ip_address if device else None,
        "risk_score": scan.risk_score if scan else None,
        "risk_level": scan.risk_level if scan else None,
        "report_text": report.report_text,
        "created_at": report.created_at,
        "updated_at": report.updated_at,
    }


@app.get("/scans/{scan_id}/ai-report")
def get_ai_report_by_scan(scan_id: int, db: Session = Depends(get_db)):
    report = db.query(AIReport).filter(AIReport.scan_id == scan_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="此掃描尚未產生 AI 報告")

    return {
        "ai_report_id": report.id,
        "scan_id": report.scan_id,
        "device_id": report.device_id,
        "report_text": report.report_text,
    }


# ---------- 儀表板總覽 ----------

@app.get("/dashboard/summary")
def dashboard_summary(db: Session = Depends(get_db)):
    total_devices = db.query(func.count(DeviceModel.id)).scalar() or 0

    critical_devices = (
        db.query(func.count(DeviceModel.id))
        .filter(DeviceModel.last_risk_level == "high")
        .scalar()
        or 0
    )
    warning_devices = (
        db.query(func.count(DeviceModel.id))
        .filter(DeviceModel.last_risk_level == "medium")
        .scalar()
        or 0
    )
    low_devices = (
        db.query(func.count(DeviceModel.id))
        .filter(DeviceModel.last_risk_level == "low")
        .scalar()
        or 0
    )
    scanned_device_count = (
        db.query(func.count(func.distinct(ScanTask.device_id)))
        .filter(ScanTask.status == "completed")
        .scalar()
        or 0
    )
    # 總設備數 - 有掃描紀錄的設備 = 未掃描設備數
    never_scanned = max(0, total_devices - scanned_device_count)

    last_scan_time = (
        db.query(ScanTask.finished_at)
        .filter(ScanTask.status == "completed")
        .order_by(ScanTask.finished_at.desc())
        .limit(1)
        .scalar()
    )

    top_devices_orm = (
        db.query(DeviceModel)
        .order_by(DeviceModel.last_risk_score.desc())
        .limit(5)
        .all()
    )

    top_devices = [
        {
            "id": d.id,
            "name": d.name,
            "ip_address": d.ip_address,
            "last_risk_score": d.last_risk_score,
            "last_risk_level": d.last_risk_level,
            "status": d.status,
        }
        for d in top_devices_orm
    ]

    return {
        "total_devices": total_devices,
        "critical_devices": critical_devices,
        "warning_devices": warning_devices,
        "low_devices": low_devices,
        "never_scanned": never_scanned,
        "last_scan_time": last_scan_time,
        "top_devices": top_devices,
    }

@app.get("/dashboard/trends")
def dashboard_trends(
    limit: int = 20,
    device_id: Optional[int] = None,
    db: Session = Depends(get_db),
):
    """回傳最近多次掃描的弱點趨勢，用於 Dashboard 折線圖。"""

    q = (
        db.query(ScanTask)
        .filter(ScanTask.status == "completed")
        .order_by(ScanTask.finished_at.desc())
    )
    if device_id is not None:
        q = q.filter(ScanTask.device_id == device_id)

    scans = q.limit(limit).all()
    if not scans:
        return {"points": []}

    scan_ids = [s.id for s in scans]

    stats = (
        db.query(
            Vulnerability.scan_id,
            func.sum(case((Vulnerability.severity == "critical", 1), else_=0)).label("critical"),
            func.sum(case((Vulnerability.severity == "high", 1), else_=0)).label("high"),
            func.sum(case((Vulnerability.severity == "medium", 1), else_=0)).label("medium"),
            func.sum(case((Vulnerability.severity == "low", 1), else_=0)).label("low"),
        )
        .filter(Vulnerability.scan_id.in_(scan_ids))
        .group_by(Vulnerability.scan_id)
        .all()
    )

    stat_map = {row.scan_id: row for row in stats}

    points = []
    # 依時間由舊到新排序
    for s in reversed(scans):
        st = stat_map.get(s.id)
        device = s.device
        points.append(
            {
                "scan_id": s.id,
                "device_id": s.device_id,
                "device_name": device.name if device else f"Device {s.device_id}",
                "finished_at": s.finished_at or s.started_at,
                "risk_score": s.risk_score,
                "critical": int(getattr(st, "critical", 0)) if st else 0,
                "high": int(getattr(st, "high", 0)) if st else 0,
                "medium": int(getattr(st, "medium", 0)) if st else 0,
                "low": int(getattr(st, "low", 0)) if st else 0,
            }
        )

    return {"points": points}

@app.get("/scans/{scan_id}/html-report", response_class=HTMLResponse)
def get_html_report(scan_id: int, request: Request, db: Session = Depends(get_db)):
    # 1) 抓掃描與設備
    scan = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="找不到此掃描紀錄")

    device = db.query(DeviceModel).filter(DeviceModel.id == scan.device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="找不到相關設備")

    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan_id).all()

    # 依嚴重度排序：critical > high > medium > low
    severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    vulns_sorted = sorted(
        vulns,
        key=lambda v: severity_order.get((v.severity or "medium").lower(), 0),
        reverse=True,
    )

    # ✅ 拆成「非 CVE 弱點項目」與「CVE 類型」
    non_cve_vulns = [v for v in vulns_sorted if (v.category or "").upper() != "CVE"]
    cve_vulns = [v for v in vulns_sorted if (v.category or "").upper() == "CVE"]

    # 2) 做統計資料（只看非 CVE 的弱點項目）
    sev_counts = Counter((v.severity or "medium").lower() for v in non_cve_vulns)
    stats = {
        # ✅ 弱點項目數：不包含 CVE
        "total": len(non_cve_vulns),
        "critical": sev_counts.get("critical", 0),
        "high": sev_counts.get("high", 0),
        "medium": sev_counts.get("medium", 0),
        "low": sev_counts.get("low", 0),
        # ✅ 額外回傳 CVE 數量，給報告抬頭顯示
        "cve_total": len(cve_vulns),
        "has_pentest": any((v.source or "").startswith("pentest") for v in vulns_sorted),
    }


    # 3) 渲染 templates/scan_report.html
    return templates.TemplateResponse(
        "scan_report.html",
        {
            "request": request,
            "device": device,
            "scan": scan,
            "stats": stats,
            "vulns": vulns_sorted,
        },
    )


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(request: Request):
    return templates.TemplateResponse("dashboard.html", {"request": request})



"""
此模組定義了一個最小化的 FastAPI 應用程序，其中包含一個用於產生給定掃描的官方物聯網風險評估報告的端點。
當呼叫此端點時，應用程式會透過 `tools/official_report_generator.py` 中
定義的 `get_scan_context` 函數從資料庫中取得上下文數據，
然後使用位於 `templates/` 目錄中的 Jinja2 範本渲染 HTML 報表。
如果可選的依賴項 `weasyprint` 可用，應用程式也可以選擇將該 HTML 轉換為 PDF。
要在本地運行此應用程序，請執行：
uvicorn api.app:app --reload
有關如何從資料庫組裝上下文的詳細信息，請參閱 `tools/official_report_generator.py` 模組。
報表模板儲存在 `templates/risk_report_template.html` 中。
"""

# 重複定義 FastAPI 實例會覆蓋前面的路由，這裡移除多餘的定義，統一使用頂部宣告的 app


@app.get("/scans/{scan_id}/official-report")
async def official_report(
    scan_id: int,
    format: str = Query(
        default="html",
        pattern="^(html|pdf)$",
        description="Desired output format: 'html' or 'pdf'",
    ),
):
    try:
        from tools.official_report_generator import (  # type: ignore
            get_scan_context,
            render_report,
        )
    except ImportError as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Report generation module could not be imported: {exc}",
        ) from exc

    tmp_dir = os.path.abspath(os.path.join(os.getcwd(), "tmp_reports"))
    os.makedirs(tmp_dir, exist_ok=True)

    html_filename = os.path.join(tmp_dir, f"report_{scan_id}.html")
    pdf_filename = os.path.join(tmp_dir, f"report_{scan_id}.pdf")

    try:
        context = get_scan_context(scan_id)
    except Exception as exc:
        raise HTTPException(
            status_code=404,
            detail=f"Unable to generate report for scan {scan_id}: {exc}",
        ) from exc

    # ---- 這段是新加的：把日期都轉成台灣時間字串 ----
    tz_tw = ZoneInfo("Asia/Taipei")

    def to_tw_string(value):
        if value is None:
            return None

        # 先把 value 轉成 datetime
        if isinstance(value, datetime):
            dt = value
        else:
            s = str(value)
            try:
                if s.endswith("Z"):
                    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
                else:
                    dt = datetime.fromisoformat(s)
            except Exception:
                # 解析失敗就直接回傳原字串
                return s

        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)

        return dt.astimezone(tz_tw).strftime("%Y/%m/%d %H:%M:%S")

    # 保留原本的欄位，同時增加 *_tw 供模板使用
    context["date_tw"] = to_tw_string(context.get("date", datetime.utcnow()))
    context["scan_date_tw"] = to_tw_string(context.get("scan_date"))

    # ---- 繼續原本流程 ----
    try:
        generated_html, generated_pdf = render_report(
            context,
            template_name="risk_report_template.html",
            output_html=html_filename,
            output_pdf=pdf_filename,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Error rendering report: {exc}",
        ) from exc

    if format == "pdf" and generated_pdf is not None and os.path.exists(generated_pdf):
        return FileResponse(
            generated_pdf,
            media_type="application/pdf",
            filename=os.path.basename(generated_pdf),
        )
    return FileResponse(
        generated_html,
        media_type="text/html",
        filename=os.path.basename(generated_html),
    )


# ---------- 前端頁面路由 ----------

@app.get("/ui/summary", response_class=HTMLResponse)
def ui_summary(request: Request):
    return templates.TemplateResponse("summary.html", {"request": request})

@app.get("/ui/devices", response_class=HTMLResponse)
def ui_devices(request: Request):
    return templates.TemplateResponse("devices.html", {"request": request})

@app.get("/ui/scans", response_class=HTMLResponse)
def ui_scans(request: Request):
    return templates.TemplateResponse("scans.html", {"request": request})

@app.get("/ui/device-risk", response_class=HTMLResponse)
def ui_device_risk_overview(request: Request):
    return templates.TemplateResponse("device_risk_overview.html", {"request": request})

@app.get("/ui/scan", response_class=HTMLResponse)
def ui_scan(request: Request):
    return templates.TemplateResponse("scan.html", {"request": request})

@app.get("/ui/risk", response_class=HTMLResponse)
def ui_risk(request: Request):
    return templates.TemplateResponse("risk.html", {"request": request})

@app.get("/ui/monitor", response_class=HTMLResponse)
def ui_monitor(request: Request):
    return templates.TemplateResponse("monitor.html", {"request": request})


@app.get("/risk-analysis/summary")
def risk_analysis_summary(
    db: Session = Depends(get_db),
    scan_ids: Optional[str] = Query(
        None,
        description="以逗號分隔的掃描紀錄 ID 列表，例如：1,2,3。若為空則統計全部掃描。"
    ),
    device_ids: Optional[str] = Query(
        None,
        description="以逗號分隔的設備 ID 列表，例如：1,5。若為空則不以設備篩選。"
    ),
):
    """
    提供風險分析的概要統計，包括弱點總數、嚴重度分布以及各類別弱點數量。
    可以選擇性指定 scan_ids / device_ids 只統計部分範圍。
    """
    query = db.query(Vulnerability)

    # 解析 scan_ids
    selected_scan_ids: List[int] = []
    if scan_ids:
        selected_scan_ids = [
            int(s) for s in scan_ids.split(",") if s.strip().isdigit()
        ]
        if selected_scan_ids:
            query = query.filter(Vulnerability.scan_id.in_(selected_scan_ids))

    # 解析 device_ids
    selected_device_ids: List[int] = []
    if device_ids:
        selected_device_ids = [
            int(d) for d in device_ids.split(",") if d.strip().isdigit()
        ]
        if selected_device_ids:
            query = query.filter(Vulnerability.device_id.in_(selected_device_ids))

    vulns = query.all()

    # 只把 scanner 規則產生的弱點拿來做統計；CVE 當成額外參考
    non_cve_vulns = [v for v in vulns if (v.category or "").upper() != "CVE"]
    cve_vulns = [v for v in vulns if (v.category or "").upper() == "CVE"]

    # 弱點總數：只算非 CVE
    total = len(non_cve_vulns)

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    category_counts: dict[str, int] = {}

    for v in non_cve_vulns:
        sev = (v.severity or "medium").lower()
        if sev in severity_counts:
            severity_counts[sev] += 1
        else:
            severity_counts["medium"] += 1

        cat = v.category or "未知類別"
        category_counts[cat] = category_counts.get(cat, 0) + 1


    category_list = [
        {"category": cat, "count": cnt}
        for cat, cnt in sorted(category_counts.items(), key=lambda x: (-x[1], x[0]))
    ]

    return {
        "total_vulnerabilities": total,
        "severity_counts": severity_counts,
        "category_counts": category_list,
        "cve_total": len(cve_vulns),
        "scope": {
            "scan_ids": selected_scan_ids,
            "device_ids": selected_device_ids,
            "filtered": bool(selected_scan_ids or selected_device_ids),
        },
    }

@app.get("/risk-assessment/devices/{device_id}")
def get_device_risk_context(
    device_id: int,
    db: Session = Depends(get_db),
):
    """
    以「設備」為中心，取得風險評估所需的上下文：
    - 設備基本資訊
    - 最近一次完成掃描
    - 該次掃描的弱點列表與統計
    - 依照 compute_device_risk_score 算出的初步風險分數（控制係數先視為 weak）
    """
    device = db.query(DeviceModel).filter(DeviceModel.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="找不到該設備")

    # 找最近一筆完成的掃描
    scan = (
        db.query(ScanTask)
        .filter(
            ScanTask.device_id == device_id,
            ScanTask.status == "completed",
        )
        .order_by(ScanTask.finished_at.desc())
        .first()
    )
    if not scan:
        # 沒有掃描紀錄時，只回傳設備資訊
        return {
            "device": {
                "id": device.id,
                "name": device.name,
                "ip_address": device.ip_address,
                "device_type": device.device_type,
                "location": device.location,
                "criticality": device.criticality,
            },
            "has_scan": False,
            "scan": None,
            "vulnerabilities": [],
            "severity_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "initial_risk_score": 0.0,
            "initial_risk_level": "none",
        }

    vulns = (
        db.query(Vulnerability)
        .filter(Vulnerability.scan_id == scan.id)
        .all()
    )

    # 使用設備風險模型計算一次「初步」分數（控制視為 weak）
    risk_score, risk_level, severity_counts = compute_device_risk_score(
        device_criticality=device.criticality,
        vulns=vulns,
        control_strength="weak",
    )

    # 整理可以給前端用的弱點摘要（避免一次丟超多欄位）
    vuln_rows = [
        {
            "id": v.id,
            "severity": v.severity,
            "category": v.category,
            "port": v.port,
            "service": v.service,
            "description": v.description,
            "cve_id": v.cve_id,
            "cvss_base_score": v.cvss_base_score,
            "source": v.source,
        }
        for v in vulns
    ]

    return {
        "device": {
            "id": device.id,
            "name": device.name,
            "ip_address": device.ip_address,
            "device_type": device.device_type,
            "location": device.location,
            "criticality": device.criticality,
        },
        "has_scan": True,
        "scan": {
            "id": scan.id,
            "started_at": scan.started_at,
            "finished_at": scan.finished_at,
            "risk_score": scan.risk_score,
            "risk_level": scan.risk_level,
        },
        "vulnerabilities": vuln_rows,
        "severity_counts": severity_counts,
        "initial_risk_score": risk_score,
        "initial_risk_level": risk_level,
    }

@app.post("/risk-assessment/devices/{device_id}/evaluate")
def evaluate_device_risk(
    device_id: int,
    body: DeviceRiskEvaluateInput,
    db: Session = Depends(get_db),
):
    """
    單一設備風險評估 + 威脅建模摘要
    """
    # 1) 找設備
    device = db.query(DeviceModel).filter(DeviceModel.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="找不到該設備")

    # 2) 找要用哪一筆掃描
    if body.scan_id is not None:
        scan = (
            db.query(ScanTask)
            .filter(
                ScanTask.id == body.scan_id,
                ScanTask.device_id == device_id,
            )
            .first()
        )
        if not scan:
            raise HTTPException(status_code=404, detail="找不到指定掃描紀錄")
    else:
        scan = (
            db.query(ScanTask)
            .filter(
                ScanTask.device_id == device_id,
                ScanTask.status == "completed",
            )
            .order_by(ScanTask.finished_at.desc())
            .first()
        )
        if not scan:
            raise HTTPException(
                status_code=400,
                detail="此設備尚未有完成的掃描紀錄，無法進行風險評估。",
            )

    # 3) 把這次掃描的弱點全部抓出來
    vulns = (
        db.query(Vulnerability)
        .filter(Vulnerability.scan_id == scan.id)
        .all()
    )

    # 4) 風險分數 + 等級
    risk_score, risk_level, severity_counts = compute_device_risk_score(
        device_criticality=device.criticality,
        vulns=vulns,
        control_strength=body.control_strength,
    )

    # 5) 威脅建模（單一設備）
    threat_modeling = build_threat_scenarios(device=device, vulns=vulns)

    # 6) 回傳給前端
    return {
        "device": {
            "id": device.id,
            "name": device.name,
            "ip_address": device.ip_address,
            "device_type": device.device_type,
            "location": device.location,
            "criticality": device.criticality,
        },
        "scan": {
            "id": scan.id,
            "started_at": scan.started_at,
            "finished_at": scan.finished_at,
        },
        "severity_counts": severity_counts,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "threat_modeling": threat_modeling,
        "inputs": {
            "existing_controls": body.existing_controls,
            "planned_measures": body.planned_measures,
            "residual_risk_strategy": body.residual_risk_strategy,
            "residual_risk_note": body.residual_risk_note,
            "control_strength": body.control_strength,
        },
    }

# ===== TEBC 風險指標計算工具 =====

class TEBCEvaluateRequest(BaseModel):
    factor_t: int
    factor_e: int
    factor_b: int
    factor_c: int


class TEBCEvaluateResponse(BaseModel):
    index: int
    level: str
    badge_class: str
    box_class: str
    text: str


def evaluate_tebc(factor_t: int, factor_e: int, factor_b: int, factor_c: int) -> TEBCEvaluateResponse:
    # 保險一點，強制在 1~3 之間，避免前端亂傳
    t = max(1, min(3, factor_t))
    e = max(1, min(3, factor_e))
    b = max(1, min(3, factor_b))
    c = max(1, min(3, factor_c))

    index = t + e + b + c

    # 這裡的文案、等級跟你原本 risk.html 完全一樣
    if index >= 10:
        level = "高風險"
        badge_class = "badge-critical"
        text = "屬於需優先處理的高風險項目，建議儘速完成修補與風險控管。"
        box_class = "risk-high"
    elif index >= 7:
        level = "中風險"
        badge_class = "badge-high"
        text = "屬於建議修正的中風險，可排入近期維運或專案進行處理。"
        box_class = "risk-medium"
    else:
        level = "低風險"
        badge_class = "badge-success"
        text = "屬於可接受或延後處理的低風險，建議維持監控與定期檢視。"
        box_class = "risk-low"

    return TEBCEvaluateResponse(
        index=index,
        level=level,
        badge_class=badge_class,
        box_class=box_class,
        text=text,
    )

@app.post("/risk-analysis/tebc-preview", response_model=TEBCEvaluateResponse)
async def tebc_preview(payload: TEBCEvaluateRequest):
    """
    依據前端送來的 T/E/B/C 等級，計算風險指標與建議。
    - 風險分析頁右側卡片即時更新用
    - 未來也可以給其它前端頁面共用
    """
    return evaluate_tebc(
        factor_t=payload.factor_t,
        factor_e=payload.factor_e,
        factor_b=payload.factor_b,
        factor_c=payload.factor_c,
    )
    return result
@app.post("/risk-analysis/report", response_class=HTMLResponse)
def risk_assessment_report(
    request: Request,
    db: Session = Depends(get_db),
    scan_ids: str = Form(""),
    existing_controls: str = Form(""),
    planned_measures: str = Form(""),
    residual_risk_strategy: str = Form("reduce"),  # reduce / accept / avoid / transfer
    residual_risk_note: str = Form(""),
    factor_t: int = Form(1),
    factor_e: int = Form(1),
    factor_b: int = Form(1),
    factor_c: int = Form(1),
):
    """
    依照前端選取的掃描紀錄與人工填寫內容，產生一份「多設備風險評估報告」。

    本版本以「掃描結果」為中心進行統計：
      - 彙總選取掃描的風險分數、嚴重度分布與弱點類別。
      - 透過 aggregate_threats() 產出整體的威脅建模摘要（STRIDE / DREAD / 攻擊情境）。
    """
    # 1) 取得時區與生成時間
    tz = ZoneInfo("Asia/Taipei")
    now_tw = datetime.now(tz)

    # 2) 將 scan_ids (以逗號分隔的字串) 轉換為整數列表
    selected_ids: List[int] = []
    if scan_ids:
        for part in scan_ids.split(","):
            part = part.strip()
            if not part:
                continue
            try:
                selected_ids.append(int(part))
            except ValueError:
                continue

    # 3) 查詢掃描紀錄
    scan_query = db.query(ScanTask).filter(ScanTask.status == "completed")
    if selected_ids:
        scan_query = scan_query.filter(ScanTask.id.in_(selected_ids))

    scans: List[ScanTask] = scan_query.order_by(ScanTask.finished_at.desc()).all()
    if not scans:
        raise HTTPException(status_code=400, detail="沒有可用的掃描紀錄，請先執行掃描或調整範圍。")

    # 4) 根據掃描列表取出所有相關弱點
    scan_id_list = [s.id for s in scans]
    vulns: List[Vulnerability] = (
        db.query(Vulnerability)
        .filter(Vulnerability.scan_id.in_(scan_id_list))
        .all()
    )

    # 5) 計算風險 KPI：平均分數、最高分等
    scores = [s.risk_score for s in scans if s.risk_score is not None]
    avg_score = round(sum(scores) / len(scores), 1) if scores else 0.0
    max_score_overall = max(scores) if scores else 0.0

    # 簡易 Scope 說明：列出設備數量與掃描數量
    device_ids = {s.device_id for s in scans if s.device_id is not None}
    scope_desc = f"本報告共涵蓋 {len(device_ids)} 台設備、{len(scans)} 筆掃描紀錄。"

    # 6) 統計弱點嚴重度與類別
    # 6) 統計弱點嚴重度與類別（排除 CVE，CVE 另計）
    non_cve_vulns = [v for v in vulns if (v.category or "").upper() != "CVE"]
    cve_vulns = [v for v in vulns if (v.category or "").upper() == "CVE"]

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    category_counts: Dict[str, int] = {}

    for v in non_cve_vulns:
        sev = (v.severity or "medium").lower()
        if sev not in severity_counts:
            sev = "medium"
        severity_counts[sev] += 1

        cat = v.category or "未知類別"
        category_counts[cat] = category_counts.get(cat, 0) + 1

    category_list = [
        {"category": cat, "count": cnt}
        for cat, cnt in sorted(category_counts.items(), key=lambda x: (-x[1], x[0]))
    ]

    # 弱點總數：只算非 CVE；CVE 另統計
    total_vulns = len(non_cve_vulns)
    cve_total = len(cve_vulns)

    # 7) 組成「掃描列表」供模板使用
    scan_rows: List[dict] = []
    for s in scans:
        raw_score = s.risk_score

        # 若資料庫中已有 risk_level 就優先使用；否則依分數計算
        if s.risk_level:
            level = s.risk_level
        else:
            if raw_score is None:
                level = "none"
            elif raw_score >= 60:
                level = "high"
            elif raw_score >= 30:
                level = "medium"
            elif raw_score > 0:
                level = "low"
            else:
                level = "none"

        device = s.device  # 透過 ORM 關聯
        scan_rows.append(
            {
                "id": s.id,
                "device_name": getattr(device, "name", f"ID {s.device_id}"),
                "ip_address": getattr(device, "ip_address", None),
                "scan_type": s.scan_type,
                "finished_at": s.finished_at,
                "risk_score": raw_score,
                "risk_level": level,
                "total_open_ports": s.total_open_ports,
                "vuln_critical": s.vuln_critical,
                "vuln_high": s.vuln_high,
                "vuln_medium": s.vuln_medium,
                "vuln_low": s.vuln_low,
            }
        )

    # 8) 威脅建模：彙總多掃描的威脅情境
    threat_summary = aggregate_threats(vulns)
    tebc_result = evaluate_tebc(
        factor_t=factor_t,
        factor_e=factor_e,
        factor_b=factor_b,
        factor_c=factor_c,
    )

    # === 新增：整體風險分數 / 等級（給報告第 5 節用） ===
    overall_risk_score = None
    overall_risk_level = None
    risk_level_comment = None

    if tebc_result is not None:
        # T+E+B+C 的總和，和前端 Step3 顯示的分數一致
        overall_risk_score = tebc_result.index

        total = tebc_result.index
        if total >= 10:
            overall_risk_level = "high"
        elif total >= 7:
            overall_risk_level = "medium"
        else:
            overall_risk_level = "low"

        # 直接沿用 T/E/B/C 評估文字當作補充說明
        risk_level_comment = tebc_result.text

    context = {
        "request": request,
        "generated_at": now_tw,
        "scope_desc": scope_desc,
        "scan_count": len(scans),
        "avg_score": avg_score,
        "max_score": max_score_overall,
        "vuln_total": total_vulns,
        "severity_counts": severity_counts,
        "category_counts": category_list,
        "scan_rows": scan_rows,

        "existing_controls": existing_controls,
        "planned_measures": planned_measures,
        "residual_risk_strategy": residual_risk_strategy,
        "residual_risk_note": residual_risk_note,

        "threat_stride_counts": threat_summary.get("stride_counts", {}),
        "threat_dread": threat_summary.get("dread_average", {}),
        "threat_scenarios": threat_summary.get("scenarios", []),
        "cve_total": cve_total,
        "tebc": tebc_result,
        "factor_t": factor_t,
        "factor_e": factor_e,
        "factor_b": factor_b,
        "factor_c": factor_c,

        # 給 risk_assessment_report.html 用的三個變數
        "overall_risk_score": overall_risk_score,
        "overall_risk_level": overall_risk_level,
        "risk_level_comment": risk_level_comment,
    }

    return templates.TemplateResponse("risk_assessment_report.html", context)


@app.get("/ui/risk", response_class=HTMLResponse)
def ui_risk(request: Request):
    """風險分析頁：說明風險矩陣與改善建議。"""
    return templates.TemplateResponse("risk.html", {"request": request})