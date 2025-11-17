import os

from datetime import datetime, timedelta, timezone
from typing import Optional, Literal, List
from zoneinfo import ZoneInfo

from fastapi import FastAPI, Depends, HTTPException, Response, Request, Query
from fastapi.responses import RedirectResponse
from pydantic import BaseModel
from sqlalchemy import func, case
from sqlalchemy.orm import Session
from fastapi.templating import Jinja2Templates
from fastapi.responses import HTMLResponse, FileResponse
from collections import Counter
from etl.database import SessionLocal  # 或你原本用的路徑
from etl.schema import Device, ScanTask, Vulnerability  # 你的 ORM model

from etl.database import SessionLocal, init_db
from etl.schema import Device as DeviceModel, ScanTask, Vulnerability, AIReport
from risk.scoring import compute_risk
from ai.report import build_text_report
from scanner.engine import run_scan
from risk.cve_enricher import enrich_findings_with_cves  # ★ 新增：CVE enrichment
from risk.device_fingerprint import build_device_profile   # ★ 新增：設備指紋

app = FastAPI(title="IoT Risk Platform")
templates = Jinja2Templates(directory="templates")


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


# ---------- 對設備發起掃描（含 CVE enrichment） ----------

@app.post("/devices/{device_id}/scan")
def run_device_scan(
    device_id: int,
    body: ScanCreate,
    db: Session = Depends(get_db),
):
    device = db.query(DeviceModel).filter(DeviceModel.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="設備不存在")

    started = datetime.utcnow()

    # 1) 執行掃描（目前用自家 Python engine）
    open_ports, findings = run_scan(
        target_ip=device.ip_address,
        scan_type=body.scan_type,
    )

    # 2) 建立 ScanTask 紀錄（先標註 running）
    scan = ScanTask(
        device_id=device.id,
        scan_type=body.scan_type,
        started_at=started,
        status="running",
        total_open_ports=len(open_ports),
    )
    db.add(scan)
    db.flush()  # 讓 scan.id 產生出來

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

    # 4) 呼叫 NVD API 做 CVE enrichment（不讓失敗影響主要流程）
    try:
        device_info = {
        "id": device.id,
        "name": device.name,
        "ip_address": device.ip_address,
        "device_type": device.device_type,
        "location": device.location,
        "criticality": device.criticality,
        "os": device.os,
        "cpe": device.cpe,   # 🔹 新增這行
        }
        # ★ 利用 open_ports + 上面資訊做設備指紋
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
                evidence=None,  # NVD 不會有你的實際封包證據
                suggestion=cv["suggestion"],
                cve_id=cv.get("cve_id"),
                cvss_base_score=cv.get("cvss_base_score"),
                source=cv.get("source", "nvd_api"),
            )
            db.add(cve_vuln)
            vulns.append(cve_vuln)
    except Exception as e:
        print("【DEBUG】CVE enrichment 失敗：", repr(e))

    # 5) 用「全部 vulns（含 CVE）」算風險分數
    risk_score, risk_level, counts = compute_risk(
        device_criticality=device.criticality,
        vulns=vulns,
    )

    scan.risk_score = risk_score
    scan.risk_level = risk_level
    scan.vuln_critical = counts.get("critical", 0)
    scan.vuln_high = counts.get("high", 0)
    scan.vuln_medium = counts.get("medium", 0)
    scan.vuln_low = counts.get("low", 0)
    scan.finished_at = datetime.utcnow()
    scan.status = "completed"

    # 6) 更新 Device 的最後風險資訊（dashboard 用）
    device.last_risk_score = risk_score
    device.last_risk_level = risk_level
    if risk_level == "high":
        device.status = "critical"
    elif risk_level == "medium":
        device.status = "warning"
    elif risk_level == "low":
        device.status = "online"
    else:
        device.status = "unknown"

    db.commit()
    db.refresh(scan)
    db.refresh(device)

    return {
        "message": "掃描完成",
        "scan_id": scan.id,
        "device_id": device.id,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "vulnerability_count": len(vulns),  # 包含 CVE 在內
        "open_ports": [
            {"port": p.port, "service": p.service}
            for p in open_ports
        ],
    }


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
    never_scanned = (
        db.query(func.count(DeviceModel.id))
        .filter(DeviceModel.last_risk_level == "none")
        .scalar()
        or 0
    )

    last_scan_time = (
        db.query(ScanTask.finished_at)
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

    # 2) 做統計資料（用排序後的列表也可以）
    sev_counts = Counter((v.severity or "medium").lower() for v in vulns_sorted)
    stats = {
        "total": len(vulns_sorted),
        "critical": sev_counts.get("critical", 0),
        "high": sev_counts.get("high", 0),
        "medium": sev_counts.get("medium", 0),
        "low": sev_counts.get("low", 0),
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
# 為了使「總覽、設備管理、掃描歷史、報告下載、威脅建模、風險分析」分別呈現於不同頁面，
# 在 /ui 前綴下新增多個 HTML 路由。這些路由僅渲染模板，實際資料將由各模板內的
# JavaScript 透過 API 端點（例如 /dashboard/summary、/devices、/scans）取得。

@app.get("/ui/summary", response_class=HTMLResponse)
def ui_summary(request: Request):
    """儀表板總覽頁：顯示 KPI 數據與 Top 5 高風險設備。"""
    return templates.TemplateResponse("summary.html", {"request": request})


@app.get("/ui/devices", response_class=HTMLResponse)
def ui_devices(request: Request):
    """設備管理頁：列出所有設備並提供新增、掃描、刪除功能。"""
    return templates.TemplateResponse("devices.html", {"request": request})


@app.get("/ui/scans", response_class=HTMLResponse)
def ui_scans(request: Request):
    """掃描歷史頁：顯示最近掃描任務與其風險分數、報告連結。"""
    return templates.TemplateResponse("scans.html", {"request": request})


@app.get("/ui/reports", response_class=HTMLResponse)
def ui_reports(request: Request):
    """報告下載頁：列出掃描報告下載連結。"""
    return templates.TemplateResponse("reports.html", {"request": request})

@app.get("/ui/scan", response_class=HTMLResponse)
def ui_scan(request: Request):
    """
    弱點掃描頁：可選擇設備、啟動掃描並即時看到結果。
    """
    return templates.TemplateResponse("scan.html", {"request": request})



# 移除威脅建模頁，改為在風險分析中納入簡易威脅評估

@app.get("/risk-analysis/summary")
def risk_analysis_summary(db: Session = Depends(get_db)):
    """
    提供風險分析的概要統計，包括弱點總數、嚴重度分布以及各類別弱點數量。

    回傳格式範例：
    {
        "total_vulnerabilities": 20,
        "severity_counts": {"critical": 3, "high": 6, "medium": 8, "low": 3},
        "category_counts": [
            {"category": "TELNET_OPEN", "count": 2},
            {"category": "HTTP_NO_TLS", "count": 3},
            ...
        ]
    }
    """
    vulns = db.query(Vulnerability).all()
    total = len(vulns)
    # 初始化嚴重度計數
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    category_counts: dict[str, int] = {}
    for v in vulns:
        sev = (v.severity or "medium").lower()
        if sev in severity_counts:
            severity_counts[sev] += 1
        else:
            # 將未知嚴重度歸類為 medium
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
    }


@app.get("/ui/risk", response_class=HTMLResponse)
def ui_risk(request: Request):
    """風險分析頁：說明風險矩陣與改善建議。"""
    return templates.TemplateResponse("risk.html", {"request": request})