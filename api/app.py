from datetime import datetime

from fastapi import FastAPI, Depends, HTTPException
from sqlalchemy.orm import Session
from pydantic import BaseModel

from etl.database import SessionLocal, init_db
from etl.schema import Device, ScanTask, Vulnerability, AIReport
from risk.scoring import compute_risk
from ai.report import build_text_report
from scanner.engine import run_scan
from sqlalchemy import func  # 最上面記得加這個 import


app = FastAPI(title="IoT Risk Platform")

# 啟動時建立資料表
init_db()


# ---------- DB 連線 Dependency ----------
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ---------- Pydantic 模型（請求用） ----------
class DeviceCreate(BaseModel):
    name: str
    ip_address: str
    device_type: str | None = None
    os: str | None = None
    location: str | None = None
    criticality: str = "medium"  # high / medium / low


class ScanCreate(BaseModel):
    scan_type: str = "quick"     # 之後你可以支援 full / custom


# ---------- 測試用 ----------
@app.get("/health")
def health():
    return {"status": "ok"}


# ---------- 取得全部設備 ----------
@app.get("/devices")
def list_devices(db: Session = Depends(get_db)):
    devices = db.query(Device).all()
    return devices


# ---------- 新增設備 ----------
@app.post("/devices")
def create_device(device: DeviceCreate, db: Session = Depends(get_db)):
    # 檢查 IP 是否已存在
    exists = db.query(Device).filter(Device.ip_address == device.ip_address).first()
    if exists:
        raise HTTPException(status_code=400, detail="IP 已存在，請勿重複新增")

    new_dev = Device(
        name=device.name,
        ip_address=device.ip_address,
        device_type=device.device_type,
        os=device.os,
        location=device.location,
        criticality=device.criticality,
    )
    db.add(new_dev)
    db.commit()
    db.refresh(new_dev)
    return new_dev
# ---------- 取得單一設備 ----------
@app.get("/devices/{device_id}")
def get_device(device_id: int, db: Session = Depends(get_db)):
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="找不到該設備")
    return device


# ---------- 更新設備 ----------
class DeviceUpdate(BaseModel):
    name: str | None = None
    device_type: str | None = None
    os: str | None = None
    location: str | None = None
    criticality: str | None = None  # high / medium / low


@app.patch("/devices/{device_id}")
def update_device(
    device_id: int,
    payload: DeviceUpdate,
    db: Session = Depends(get_db),
):
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="找不到該設備")

    data = payload.dict(exclude_unset=True)
    for field, value in data.items():
        setattr(device, field, value)

    db.commit()
    db.refresh(device)
    return device


# ---------- 刪除設備 ----------
@app.delete("/devices/{device_id}")
def delete_device(device_id: int, db: Session = Depends(get_db)):
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="找不到該設備")

    # 先刪掉相關掃描與弱點（避免外鍵問題）
    scans = db.query(ScanTask).filter(ScanTask.device_id == device_id).all()
    for scan in scans:
        db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).delete()
    db.query(ScanTask).filter(ScanTask.device_id == device_id).delete()

    db.delete(device)
    db.commit()
    return {"message": "設備與相關掃描已刪除"}


# ---------- 掃描紀錄列表 ----------
@app.get("/scans")
def list_scans(db: Session = Depends(get_db)):
    scans = db.query(ScanTask).all()
    return scans


@app.get("/scans/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="找不到此掃描紀錄")
    vulns = (
        db.query(Vulnerability)
        .filter(Vulnerability.scan_id == scan_id)
        .all()
    )
    return {"scan": scan, "vulnerabilities": vulns}


# ---------- 對設備發起掃描（目前核心邏輯在 scanner.engine） ----------
@app.post("/devices/{device_id}/scan")
def run_fake_scan(
    device_id: int,
    body: ScanCreate,
    db: Session = Depends(get_db),
):
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="設備不存在")

    started = datetime.utcnow()

    # 呼叫自製掃描器（目前是示範資料）
    open_ports, findings = run_scan(
        target_ip=device.ip_address,
        scan_type=body.scan_type,
    )

    # 給風險模型用的簡化版資料
    vulns_for_scoring = [
        {"severity": f.severity}
        for f in findings
    ]

    risk_score, risk_level, counts = compute_risk(
        device_criticality=device.criticality,
        vulns=vulns_for_scoring,
    )

    crit = counts.get("critical", 0)
    high = counts.get("high", 0)
    medium = counts.get("medium", 0)
    low = counts.get("low", 0)

    scan = ScanTask(
        device_id=device.id,
        scan_type=body.scan_type,
        started_at=started,
        finished_at=datetime.utcnow(),
        status="completed",
        risk_score=risk_score,
        risk_level=risk_level,
        vuln_critical=crit,
        vuln_high=high,
        vuln_medium=medium,
        vuln_low=low,
        total_open_ports=len(open_ports),
    )
    db.add(scan)
    db.flush()  # 讓 scan.id 產生出來

    # 寫入弱點列表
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
        )
        db.add(vuln)

    # 更新設備最後風險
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

    return {
        "message": "掃描完成（目前為示範資料，掃描核心在 scanner.engine 中）",
        "scan_id": scan.id,
        "device_id": device.id,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "vulnerability_count": len(findings),
        "open_ports": [op.port for op in open_ports],
    }
# ---------- 某設備的掃描紀錄 ----------
@app.get("/devices/{device_id}/scans")
def list_device_scans(device_id: int, db: Session = Depends(get_db)):
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="找不到該設備")

    scans = (
        db.query(ScanTask)
        .filter(ScanTask.device_id == device_id)
        .order_by(ScanTask.started_at.desc())
        .all()
    )
    return scans


# ---------- AI 報告 ----------
@app.post("/scans/{scan_id}/ai-report")
def generate_ai_report(scan_id: int, db: Session = Depends(get_db)):
    scan = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="找不到此掃描紀錄")

    device = db.query(Device).filter(Device.id == scan.device_id).first()
    vulns = (
        db.query(Vulnerability)
        .filter(Vulnerability.scan_id == scan_id)
        .all()
    )

    device_dict = {
        "name": device.name,
        "ip_address": device.ip_address,
        "device_type": device.device_type,
        "criticality": device.criticality,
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
        }
        for v in vulns
    ]

    text = build_text_report(device_dict, scan_dict, vulns_list)

    # 先看這個 scan 以前有沒有報告，有就更新，沒有就新增
    existing = (
        db.query(AIReport)
        .filter(AIReport.scan_id == scan_id)
        .first()
    )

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


# ---------- 儀表板總覽 ----------
@app.get("/dashboard/summary")
def dashboard_summary(db: Session = Depends(get_db)):
    total_devices = db.query(func.count(Device.id)).scalar() or 0

    critical_devices = db.query(func.count(Device.id)).filter(
        Device.last_risk_level == "high"
    ).scalar() or 0

    warning_devices = db.query(func.count(Device.id)).filter(
        Device.last_risk_level == "medium"
    ).scalar() or 0

    low_devices = db.query(func.count(Device.id)).filter(
        Device.last_risk_level == "low"
    ).scalar() or 0

    never_scanned = db.query(func.count(Device.id)).filter(
        Device.last_risk_level == "none"
    ).scalar() or 0

    # 最近一次掃描時間
    last_scan_time = db.query(func.max(ScanTask.finished_at)).scalar()

    # 取出幾台最高風險設備（給 Top list 用）
    top_devices = (
        db.query(Device)
        .order_by(Device.last_risk_score.desc())
        .limit(5)
        .all()
    )

    return {
        "total_devices": total_devices,
        "critical_devices": critical_devices,
        "warning_devices": warning_devices,
        "low_devices": low_devices,
        "never_scanned": never_scanned,
        "last_scan_time": last_scan_time,
        "top_devices": top_devices,
    }
@app.get("/ai-reports/{report_id}")
def get_ai_report(report_id: int, db: Session = Depends(get_db)):
    report = db.query(AIReport).filter(AIReport.id == report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="找不到 AI 報告")

    scan = db.query(ScanTask).filter(ScanTask.id == report.scan_id).first()
    device = db.query(Device).filter(Device.id == report.device_id).first()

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

