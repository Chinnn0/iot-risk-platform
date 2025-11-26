import os
import pdfkit
import socket
import smtplib
import asyncio
import subprocess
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
from etl.database import SessionLocal
from etl.schema import Device, ScanTask, Vulnerability
from etl.database import SessionLocal, init_db
from etl.schema import Device as DeviceModel, ScanTask, Vulnerability, AIReport
from risk.scoring import compute_risk, compute_device_risk_score
from ai.report import build_text_report
from scanner.engine import run_scan, IOT_PORTS
from risk.cve_enricher import enrich_findings_with_cves
from risk.device_fingerprint import build_device_profile
from risk.threat_modeling import build_threat_scenarios, aggregate_threats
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
    pdfkit.from_string(html_str, output_path, configuration=PDFKIT_CONFIG, options=options)
    return output_path
init_db()
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
class DeviceCreate(BaseModel):
    name: str
    ip_address: str
    device_type: Optional[str] = None
    os: Optional[str] = None
    location: Optional[str] = None
    criticality: Optional[str] = "medium"
    asset_group: Optional[str] = None
    asset_tags: Optional[str] = None
    class Config:
        extra = "ignore"
class DeviceRiskEvaluateInput(BaseModel):
    scan_id: Optional[int] = None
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

    # 監控在線狀態（最近一次檢查結果）
    is_online: Optional[bool] = None
    last_online_check_at: Optional[datetime] = None

    # 掃描相關狀態（非資料表欄位，由 API 計算填入）
    # scan_status:
    #   - "not_scanned"             → 尚未掃描
    #   - "scannable"               → 最近掃描有偵測到可掃描服務
    #   - "temporarily_unscannable" → 最近掃描未偵測到可掃描服務
    scan_status: Optional[str] = None
    latest_scan_finished_at: Optional[datetime] = None

    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True  # 讓 Pydantic 可以從 ORM 物件建立


class DeviceUpdate(BaseModel):
    name: Optional[str] = None
    device_type: Optional[str] = None
    os: Optional[str] = None
    location: Optional[str] = None
    criticality: Optional[str] = None
    asset_group: Optional[str] = None
    asset_tags: Optional[str] = None
class ScanCreate(BaseModel):
    scan_type: str = "full"
class ScanHandlingUpdate(BaseModel):
    handling_status: Literal["unhandled", "in_progress", "resolved", "accepted"]
    handled_by: Optional[str] = None
    handled_note: Optional[str] = None
@app.get("/health")
def health():
    return {"status": "ok"}
@app.get("/", include_in_schema=False)
def root_redirect():
    return RedirectResponse(url="/ui/summary")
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
@app.get("/ui/devices/{device_id}/risk", response_class=HTMLResponse)
def device_risk_page(request: Request, device_id: int, db: Session = Depends(get_db)):
    device = db.query(DeviceModel).filter(DeviceModel.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="找不到此設備")
    scans = (
        db.query(ScanTask)
        .filter(ScanTask.device_id == device_id, ScanTask.status == "completed")
        .order_by(ScanTask.finished_at.desc())
        .all()
    )
    latest_scan = scans[0] if scans else None
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    category_counts = {}
    vuln_rows = []
    if latest_scan:
        vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == latest_scan.id).all()
        for v in vulns:
            sev = (v.severity or "medium").lower()
            if sev not in severity_counts:
                sev = "medium"
            severity_counts[sev] += 1
            cat = v.category or "未分類"
            category_counts[cat] = category_counts.get(cat, 0) + 1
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
    """
    取得設備清單，同時帶出：
      - 監控在線狀態（is_online, last_online_check_at）
      - 掃描狀態（scan_status, latest_scan_finished_at）
    """
    devices = db.query(DeviceModel).all()
    # 為每台設備補上掃描狀態，讓前端在詳細資訊中顯示
    for d in devices:
        scan_status, latest_finished = _get_scan_status_for_device(db, d.id)
        # 這兩個欄位不是資料表欄位，由 Pydantic Device 額外接收
        d.scan_status = scan_status
        d.latest_scan_finished_at = latest_finished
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

    # 建立設備資料（純寫 DB，不做任何掃描）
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

    # 這裡先不判斷是否在線，讓前端馬上拿到新增成功結果
    device_out = Device.from_orm(new_dev)
    # is_online 先保持 None，表示尚未檢查
    device_out.is_online = None
    return device_out

@app.get("/devices/{device_id}", response_model=Device)
def get_device(device_id: int, db: Session = Depends(get_db)):
    device = db.query(DeviceModel).filter(DeviceModel.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="找不到該設備")

    # 同 list_devices，一併帶出掃描狀態
    scan_status, latest_finished = _get_scan_status_for_device(db, device.id)
    device.scan_status = scan_status
    device.latest_scan_finished_at = latest_finished

    return device

class DeviceOnlineStatus(BaseModel):
    device_id: int
    is_online: Optional[bool] = None


@app.get("/devices/{device_id}/online", response_model=DeviceOnlineStatus)
def check_device_online(device_id: int, db: Session = Depends(get_db)):
    # 找出設備
    device = db.query(DeviceModel).filter(DeviceModel.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="找不到該設備")

    try:
        # 改用 ping 來判斷是否在線
        is_online = _ping_host(device.ip_address, timeout=0.3)
    except Exception:
        # 探測本身出錯，狀態就先給 None（前端可以顯示「未知」）
        is_online = None

    # ★ 新增這一段：把結果寫回資料庫，避免和背景監控不同步
    if is_online is not None:
        device.is_online = is_online
        device.last_online_check_at = datetime.utcnow()
        db.commit()
        # 如果你後面還會用到 device 的欄位，可以加這行
        # db.refresh(device)

    return DeviceOnlineStatus(device_id=device.id, is_online=is_online)


@app.patch("/devices/{device_id}", response_model=Device)
def update_device(device_id: int, payload: DeviceUpdate, db: Session = Depends(get_db)):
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
@app.get("/scans")
def list_scans(db: Session = Depends(get_db)):
    scans = db.query(ScanTask).all()
    return scans
@app.get("/scans/export-pdf")
def export_scans_pdf(request: Request, scan_id: Optional[List[int]] = Query(default=None, alias="scan_id"), db: Session = Depends(get_db)):
    ids = scan_id or []
    q = db.query(ScanTask, DeviceModel).join(DeviceModel, DeviceModel.id == ScanTask.device_id).order_by(ScanTask.started_at.desc())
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
    return FileResponse(pdf_path, media_type="application/pdf", filename=filename)
@app.get("/scans/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="找不到此掃描紀錄")
    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan_id).all()
    return {"scan": scan, "vulnerabilities": vulns}
@app.patch("/scans/{scan_id}/handling")
def update_scan_handling(scan_id: int, body: ScanHandlingUpdate, db: Session = Depends(get_db)):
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
    scan = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="找不到此掃描紀錄")
    db.query(Vulnerability).filter(Vulnerability.scan_id == scan_id).delete()
    db.query(AIReport).filter(AIReport.scan_id == scan_id).delete()
    db.delete(scan)
    db.commit()
    return {"detail": "掃描紀錄已刪除"}
@app.post("/devices/{device_id}/scan-init")
def init_scan_task(device_id: int, body: ScanCreate, db: Session = Depends(get_db)):
    device = db.query(DeviceModel).filter(DeviceModel.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="設備不存在")
    scan = ScanTask(device_id=device.id, scan_type=body.scan_type, started_at=datetime.utcnow(), status="pending", progress=0)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return {"scan_id": scan.id}
@app.post("/scans/{scan_id}/run")
def run_scan_job(scan_id: int, db: Session = Depends(get_db)):
    scan = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="找不到此掃描任務")
    device = db.query(DeviceModel).filter(DeviceModel.id == scan.device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="設備不存在")
    started = datetime.utcnow()
    try:
        scan.started_at = started
        scan.status = "running"
        scan.progress = 5
        db.commit()
        open_ports, findings = run_scan(target_ip=device.ip_address, scan_type=scan.scan_type or "full")
        scan.total_open_ports = len(open_ports)
        scan.progress = 35
        db.commit()
        vulns: List[Vulnerability] = []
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
        scan.progress = 55
        db.commit()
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
            profile = build_device_profile(device_info, open_ports)
            device_info["device_profile"] = profile
            cve_vuln_dicts = enrich_findings_with_cves(device_info, findings)
            for cv in cve_vuln_dicts:
                cve_vuln = Vulnerability(
                    scan_id=scan.id,
                    device_id=device.id,
                    severity=cv["severity"],
                    category=cv["category"],
                    port=cv["port"],
                    service=cv["service"],
                    description=cv["description"],
                    evidence=None,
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
        scan.progress = 80
        db.commit()

        # 5) 先拆分「非 CVE 弱點」與「CVE 參考」
        non_cve_vulns = [v for v in vulns if not v.cve_id]
        cve_vulns     = [v for v in vulns if v.cve_id]

        # 5-1) 風險分數只用「非 CVE 類弱點」計算
        risk_score, risk_level, counts = compute_risk(
            device_criticality=device.criticality,
            vulns=non_cve_vulns,
        )

        # 5-2) 把結果寫回 ScanTask
        scan.risk_score = risk_score
        scan.risk_level = risk_level or "none"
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

        # 對應到設備狀態：
        # - critical / high  → status = "critical"
        # - medium           → status = "warning"
        # - low / none       → status = "normal"
        # - 其他（異常字串） → status = "unknown"
        if risk_level in ("critical", "high"):
            device.status = "critical"
        elif risk_level == "medium":
            device.status = "warning"
        elif risk_level in ("low", "none"):
            device.status = "normal"
        else:
            device.status = "unknown"

        db.commit()

        db.refresh(scan)
        db.refresh(device)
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
    if scan.status in ("pending", "running"):
        return result
    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).all()
    non_cve = [v for v in vulns if (v.category or "").upper() != "CVE"]
    cves = [v for v in vulns if (v.category or "").upper() == "CVE"]
    result["vulnerability_count"] = len(non_cve)
    result["cve_count"] = len(cves)
    port_map = {}
    for v in vulns:
        if v.port is None:
            continue
        if v.port not in port_map:
            port_map[v.port] = v.service or ""
    result["open_ports"] = [{"port": p, "service": svc} for p, svc in sorted(port_map.items(), key=lambda x: x[0])]
    return result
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
    _ensure_monitor_alerts_table(db)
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
    print(f"[MONITOR][ALERT] device_id={device_id}, level={level}, message={message}, at={created_at}")
    return True
def _get_recent_monitor_alerts(db: Session, limit: int = 50, device_id: Optional[int] = None):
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
def _get_scan_status_for_device(db: Session, device_id: int) -> tuple[str, Optional[datetime]]:
    """
    根據最近一次完成的掃描結果，推導設備目前的「掃描狀態」。

    回傳:
      - scan_status: "not_scanned" / "scannable" / "temporarily_unscannable"
      - latest_finished_at: 最近一次完成掃描的時間（若無則為 None）
    """
    scan = (
        db.query(ScanTask)
        .filter(ScanTask.device_id == device_id, ScanTask.status == "completed")
        .order_by(ScanTask.finished_at.desc())
        .first()
    )
    if not scan:
        return "not_scanned", None

    # total_open_ports 可能為 None，先轉成整數再判斷
    total_open = scan.total_open_ports or 0
    if total_open > 0:
        return "scannable", scan.finished_at
    else:
        # 有完成掃描，但未偵測到可供本系統使用的開放服務
        return "temporarily_unscannable", scan.finished_at

def _get_baseline_ports_for_device(db: Session, device_id: int) -> tuple[List[int], Optional[ScanTask]]:
    scan = (
        db.query(ScanTask)
        .filter(ScanTask.device_id == device_id, ScanTask.status == "completed")
        .order_by(ScanTask.finished_at.desc())
        .first()
    )
    if not scan:
        return [], None
    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).all()
    ports: set[int] = set()
    for v in vulns:
        if v.port is not None:
            ports.add(v.port)
    if not ports:
        ports.update(IOT_PORTS)
    return sorted(ports), scan
def _ping_host(ip: str, timeout: float = 0.3, count: int = 1) -> bool:
    """使用系統 ping 指令檢查主機是否在線。

    會根據作業系統自動選擇參數：
    - Windows: ping -n <count> -w <timeout_ms>
    - Linux/macOS: ping -c <count> -W <timeout_s>
    """
    if not ip:
        return False

    # Windows 與類 Unix 的 ping 參數不同
    if os.name == "nt":
        # -w 的單位是毫秒
        cmd = ["ping", "-n", str(count), "-w", str(int(timeout * 1000)), ip]
    else:
        # -W 的單位是秒（整數），-c 是封包數
        cmd = ["ping", "-c", str(count), "-W", str(int(timeout)), ip]

    try:
        result = subprocess.run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return result.returncode == 0
    except Exception:
        return False

def _probe_ports(ip: str, ports: List[int], timeout: float = 1.0) -> dict[int, bool]:
    results: dict[int, bool] = {}
    for p in sorted(set(ports)):
        try:
            with socket.create_connection((ip, p), timeout=timeout):
                results[p] = True
        except OSError:
            results[p] = False
    return results
def _monitor_single_device(db: Session, device: DeviceModel) -> DeviceMonitorResult:
    baseline_ports, latest_scan = _get_baseline_ports_for_device(db, device.id)
    if not baseline_ports:
        baseline_ports = IOT_PORTS
        latest_scan_id = None
    else:
        latest_scan_id = latest_scan.id if latest_scan else None

    # 1) 先用 ping 判斷是否在線
    online = _ping_host(device.ip_address, timeout=0.3)

    # 2) 若在線，再輕量探測目前開放 port（用來偵測 port 變化）
    if online:
        probe_result = _probe_ports(device.ip_address, baseline_ports)
        current_open_ports = sorted([p for p, ok in probe_result.items() if ok])
    else:
        probe_result = {}
        current_open_ports = []

    # 更新設備當前在線狀態與最後檢查時間，讓 /devices 可以直接帶出結果
    device.is_online = online
    device.last_online_check_at = datetime.utcnow()
    db.commit()

    # 3) 比對 baseline 與目前開放 port：只有在線時才有意義
    if latest_scan_id is not None:
        baseline_set = set(baseline_ports)
        current_set = set(current_open_ports)
        new_open = sorted(list(current_set - baseline_set))
        closed = sorted(list(baseline_set - current_set))
    else:
        new_open = []
        closed = []

    # 4) 根據在線狀態與 port 變化決定告警內容
    if not online:
        level = "warning"
        message = "設備目前疑似離線"
    elif new_open or closed:
        level = "warning"
        parts: List[str] = []
        if new_open:
            parts.append(f"新增開放 port：{new_open}")
        if closed:
            parts.append(f"關閉的 port：{closed}")
        message = "；".join(parts)
    else:
        level = "info"
        message = "設備狀態已恢復正常"

    created = _create_monitor_alert(db, device_id=device.id, level=level, message=message)
    has_change = level != "info"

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
def monitor_device_once(device_id: int, db: Session = Depends(get_db)):
    device = db.query(DeviceModel).filter(DeviceModel.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="找不到該設備")
    result = _monitor_single_device(db, device)
    return result
@app.get("/alerts/recent", response_model=List[MonitorAlertOut])
def get_recent_alerts(device_id: Optional[int] = Query(None, description="若指定則只顯示該設備的告警"), limit: int = Query(50, ge=1, le=200, description="最多回傳幾筆告警"), db: Session = Depends(get_db)):
    rows = _get_recent_monitor_alerts(db, limit=limit, device_id=device_id)
    alerts: List[MonitorAlertOut] = []
    device_ids = {r[1] for r in rows}
    devices = db.query(DeviceModel).filter(DeviceModel.id.in_(device_ids)).all() if device_ids else []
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
    _ensure_monitor_alerts_table(db)
    db.execute(text("UPDATE monitor_alerts SET is_read = 1 WHERE id = :id"), {"id": alert_id})
    db.commit()
    return {"status": "ok"}
@app.post("/alerts/read-all")
def mark_all_alerts_read(device_id: Optional[int] = Query(None, description="若指定則只標記該設備的告警為已讀"), db: Session = Depends(get_db)):
    _ensure_monitor_alerts_table(db)
    if device_id is not None:
        db.execute(text("UPDATE monitor_alerts SET is_read = 1 WHERE device_id = :device_id"), {"device_id": device_id})
    else:
        db.execute(text("UPDATE monitor_alerts SET is_read = 1"))
    db.commit()
    return {"status": "ok"}
def _monitor_all_devices_once():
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
async def _monitor_all_devices_loop(interval_seconds: int = 3):
    await asyncio.sleep(5)
    while True:
        await asyncio.to_thread(_monitor_all_devices_once)
        await asyncio.sleep(interval_seconds)
@app.on_event("startup")
async def start_monitor_background_task():
    asyncio.create_task(_monitor_all_devices_loop())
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
    scan_dict = {"risk_score": scan.risk_score, "risk_level": scan.risk_level}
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
    text_report = build_text_report(device_dict, scan_dict, vulns_list)
    existing = db.query(AIReport).filter(AIReport.scan_id == scan_id).first()
    if existing:
        existing.report_text = text_report
    else:
        existing = AIReport(scan_id=scan_id, device_id=device.id, report_text=text_report)
        db.add(existing)
    db.commit()
    db.refresh(existing)
    return {
        "ai_report_id": existing.id,
        "scan_id": scan_id,
        "device_id": device.id,
        "report_text": text_report,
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
    return Response(content=report.report_text, media_type="text/plain; charset=utf-8")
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
@app.get("/dashboard/summary")
def dashboard_summary(db: Session = Depends(get_db)):
    total_devices = db.query(func.count(DeviceModel.id)).scalar() or 0
    critical_devices = db.query(func.count(DeviceModel.id)).filter(DeviceModel.last_risk_level == "high").scalar() or 0
    warning_devices = db.query(func.count(DeviceModel.id)).filter(DeviceModel.last_risk_level == "medium").scalar() or 0
    low_devices = db.query(func.count(DeviceModel.id)).filter(DeviceModel.last_risk_level == "low").scalar() or 0
    scanned_device_count = (
        db.query(func.count(func.distinct(ScanTask.device_id)))
        .filter(ScanTask.status == "completed")
        .scalar()
        or 0
    )
    never_scanned = max(0, total_devices - scanned_device_count)
    last_scan_time = (
        db.query(ScanTask.finished_at)
        .filter(ScanTask.status == "completed")
        .order_by(ScanTask.finished_at.desc())
        .limit(1)
        .scalar()
    )
    top_devices_orm = db.query(DeviceModel).order_by(DeviceModel.last_risk_score.desc()).limit(5).all()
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
def dashboard_trends(limit: int = 20, device_id: Optional[int] = None, db: Session = Depends(get_db)):
    q = db.query(ScanTask).filter(ScanTask.status == "completed").order_by(ScanTask.finished_at.desc())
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
    scan = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="找不到此掃描紀錄")
    device = db.query(DeviceModel).filter(DeviceModel.id == scan.device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="找不到相關設備")
    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan_id).all()
    severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    vulns_sorted = sorted(vulns, key=lambda v: severity_order.get((v.severity or "medium").lower(), 0), reverse=True)
    non_cve_vulns = [v for v in vulns_sorted if (v.category or "").upper() != "CVE"]
    cve_vulns = [v for v in vulns_sorted if (v.category or "").upper() == "CVE"]
    sev_counts = Counter((v.severity or "medium").lower() for v in non_cve_vulns)
    stats = {
        "total": len(non_cve_vulns),
        "critical": sev_counts.get("critical", 0),
        "high": sev_counts.get("high", 0),
        "medium": sev_counts.get("medium", 0),
        "low": sev_counts.get("low", 0),
        "cve_total": len(cve_vulns),
        "has_pentest": any((v.source or "").startswith("pentest") for v in vulns_sorted),
    }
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
@app.get("/scans/{scan_id}/official-report")
async def official_report(scan_id: int, format: str = Query(default="html", pattern="^(html|pdf)$", description="Desired output format: 'html' or 'pdf'")):
    try:
        from tools.official_report_generator import get_scan_context, render_report
    except ImportError as exc:
        raise HTTPException(status_code=500, detail=f"Report generation module could not be imported: {exc}") from exc
    tmp_dir = os.path.abspath(os.path.join(os.getcwd(), "tmp_reports"))
    os.makedirs(tmp_dir, exist_ok=True)
    html_filename = os.path.join(tmp_dir, f"report_{scan_id}.html")
    pdf_filename = os.path.join(tmp_dir, f"report_{scan_id}.pdf")
    try:
        context = get_scan_context(scan_id)
    except Exception as exc:
        raise HTTPException(status_code=404, detail=f"Unable to generate report for scan {scan_id}: {exc}") from exc
    tz_tw = ZoneInfo("Asia/Taipei")
    def to_tw_string(value):
        if value is None:
            return None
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
                return s
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(tz_tw).strftime("%Y/%m/%d %H:%M:%S")
    context["date_tw"] = to_tw_string(context.get("date", datetime.utcnow()))
    context["scan_date_tw"] = to_tw_string(context.get("scan_date"))
    try:
        generated_html, generated_pdf = render_report(context, template_name="risk_report_template.html", output_html=html_filename, output_pdf=pdf_filename)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error rendering report: {exc}") from exc
    if format == "pdf" and generated_pdf is not None and os.path.exists(generated_pdf):
        return FileResponse(generated_pdf, media_type="application/pdf", filename=os.path.basename(generated_pdf))
    return FileResponse(generated_html, media_type="text/html", filename=os.path.basename(generated_html))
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
def risk_analysis_summary(db: Session = Depends(get_db), scan_ids: Optional[str] = Query(None, description="以逗號分隔的掃描紀錄 ID 列表，例如：1,2,3。若為空則統計全部掃描。"), device_ids: Optional[str] = Query(None, description="以逗號分隔的設備 ID 列表，例如：1,5。若為空則不以設備篩選。")):
    query = db.query(Vulnerability)
    selected_scan_ids: List[int] = []
    if scan_ids:
        selected_scan_ids = [int(s) for s in scan_ids.split(",") if s.strip().isdigit()]
        if selected_scan_ids:
            query = query.filter(Vulnerability.scan_id.in_(selected_scan_ids))
    selected_device_ids: List[int] = []
    if device_ids:
        selected_device_ids = [int(d) for d in device_ids.split(",") if d.strip().isdigit()]
        if selected_device_ids:
            query = query.filter(Vulnerability.device_id.in_(selected_device_ids))
    vulns = query.all()
    non_cve_vulns = [v for v in vulns if (v.category or "").upper() != "CVE"]
    cve_vulns = [v for v in vulns if (v.category or "").upper() == "CVE"]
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
    category_list = [{"category": cat, "count": cnt} for cat, cnt in sorted(category_counts.items(), key=lambda x: (-x[1], x[0]))]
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
def get_device_risk_context(device_id: int, db: Session = Depends(get_db)):
    device = db.query(DeviceModel).filter(DeviceModel.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="找不到該設備")
    scan = (
        db.query(ScanTask)
        .filter(ScanTask.device_id == device_id, ScanTask.status == "completed")
        .order_by(ScanTask.finished_at.desc())
        .first()
    )
    if not scan:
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
    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).all()
    risk_score, risk_level, severity_counts = compute_device_risk_score(device_criticality=device.criticality, vulns=vulns, control_strength="weak")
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
    # 1) 找設備
    device = db.query(DeviceModel).filter(DeviceModel.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="找不到該設備")

    # 2) 選擇要評估的掃描紀錄：有指定 scan_id 就用指定的，否則用最新一筆 completed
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

    # 3) 抓出該次掃描的所有 Vulnerability
    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).all()

    # 3-1) 跟 run_scan_job 一樣：用 cve_id 來區分「主要弱點」與「CVE 參考」
    non_cve_vulns = [v for v in vulns if not v.cve_id]   # 主要拿來算風險的弱點
    cve_vulns     = [v for v in vulns if v.cve_id]       # 只當作參考資訊

    # 4) 風險分數只用「非 CVE 類弱點」計算（邏輯與 run_scan_job 完全一致）
    risk_score, risk_level, severity_counts = compute_device_risk_score(
        device_criticality=device.criticality,
        vulns=non_cve_vulns,
        control_strength=body.control_strength,
    )

    # 5) 威脅建模一樣只看主要弱點（避免 CVE 重複灌水）
    threat_modeling = build_threat_scenarios(
        device=device,
        vulns=non_cve_vulns,
    )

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
            # 如果之後前端想比對，也可以直接拿這裡的系統紀錄分數
            "risk_score": scan.risk_score,
            "risk_level": scan.risk_level,
        },
        # 右側「整體弱點數量」「嚴重度分布」會用這個，只含非 CVE 弱點
        "severity_counts": severity_counts,
        # 右側「最近一次風險分數」「風險等級」用這兩個
        "risk_score": risk_score,
        "risk_level": risk_level or "none",
        # CVE 數量先順便回傳，之後如果要顯示用得到
        "cve_total": len(cve_vulns),
        "threat_modeling": threat_modeling,
        "inputs": {
            "existing_controls": body.existing_controls,
            "planned_measures": body.planned_measures,
            "residual_risk_strategy": body.residual_risk_strategy,
            "residual_risk_note": body.residual_risk_note,
            "control_strength": body.control_strength,
        },
    }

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
    t = max(1, min(3, factor_t))
    e = max(1, min(3, factor_e))
    b = max(1, min(3, factor_b))
    c = max(1, min(3, factor_c))
    index = t + e + b + c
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
    return TEBCEvaluateResponse(index=index, level=level, badge_class=badge_class, box_class=box_class, text=text)
@app.post("/risk-analysis/tebc-preview", response_model=TEBCEvaluateResponse)
async def tebc_preview(payload: TEBCEvaluateRequest):
    return evaluate_tebc(factor_t=payload.factor_t, factor_e=payload.factor_e, factor_b=payload.factor_b, factor_c=payload.factor_c)
@app.post("/risk-analysis/report", response_class=HTMLResponse)
def risk_assessment_report(request: Request, db: Session = Depends(get_db), scan_ids: str = Form(""), existing_controls: str = Form(""), planned_measures: str = Form(""), residual_risk_strategy: str = Form("reduce"), residual_risk_note: str = Form(""), factor_t: int = Form(1), factor_e: int = Form(1), factor_b: int = Form(1), factor_c: int = Form(1)):
    tz = ZoneInfo("Asia/Taipei")
    now_tw = datetime.now(tz)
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
    scan_query = db.query(ScanTask).filter(ScanTask.status == "completed")
    if selected_ids:
        scan_query = scan_query.filter(ScanTask.id.in_(selected_ids))
    scans: List[ScanTask] = scan_query.order_by(ScanTask.finished_at.desc()).all()
    if not scans:
        raise HTTPException(status_code=400, detail="沒有可用的掃描紀錄，請先執行掃描或調整範圍。")
    scan_id_list = [s.id for s in scans]
    vulns: List[Vulnerability] = db.query(Vulnerability).filter(Vulnerability.scan_id.in_(scan_id_list)).all()
    scores = [s.risk_score for s in scans if s.risk_score is not None]
    avg_score = round(sum(scores) / len(scores), 1) if scores else 0.0
    max_score_overall = max(scores) if scores else 0.0
    device_ids = {s.device_id for s in scans if s.device_id is not None}
    scope_desc = f"本報告共涵蓋 {len(device_ids)} 台設備、{len(scans)} 筆掃描紀錄。"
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
    category_list = [{"category": cat, "count": cnt} for cat, cnt in sorted(category_counts.items(), key=lambda x: (-x[1], x[0]))]
    total_vulns = len(non_cve_vulns)
    cve_total = len(cve_vulns)
    scan_rows: List[dict] = []
    for s in scans:
        raw_score = s.risk_score
        if s.risk_level:
            level = s.risk_level
        else:
            if raw_score is None:
                level = "none"
            elif raw_score >= 75:
                level = "critical"
            elif raw_score >= 50:
                level = "high"
            elif raw_score >= 25:
                level = "medium"
            elif raw_score > 0:
                level = "low"
            else:
                level = "none"

        device = s.device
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
    threat_summary = aggregate_threats(vulns)
    tebc_result = evaluate_tebc(factor_t=factor_t, factor_e=factor_e, factor_b=factor_b, factor_c=factor_c)
    overall_risk_score = None
    overall_risk_level = None
    risk_level_comment = None
    if tebc_result is not None:
        overall_risk_score = tebc_result.index
        total = tebc_result.index
        if total >= 10:
            overall_risk_level = "high"
        elif total >= 7:
            overall_risk_level = "medium"
        else:
            overall_risk_level = "low"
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
        "overall_risk_score": overall_risk_score,
        "overall_risk_level": overall_risk_level,
        "risk_level_comment": risk_level_comment,
    }
    return templates.TemplateResponse("risk_assessment_report.html", context)
@app.get("/ui/risk", response_class=HTMLResponse)
def ui_risk(request: Request):
    return templates.TemplateResponse("risk.html", {"request": request})
