import os
import json
import logging
import pdfkit
import socket
import urllib.parse
import shutil
from datetime import datetime, timezone
from typing import Optional, List, Dict
from zoneinfo import ZoneInfo
from collections import Counter
from pathlib import Path

from fastapi import FastAPI, Depends, HTTPException, Response, Request, Query, Form
from fastapi.responses import RedirectResponse, HTMLResponse, JSONResponse, FileResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from sqlalchemy import func, case
from sqlalchemy.orm import Session

from etl.database import SessionLocal, init_db
from etl.schema import Device as DeviceModel, ScanTask, Vulnerability
from risk.scoring import compute_risk
from risk.compliance import check_etsi_compliance, compliance_report_to_dict
from risk.cve_enricher import enrich_findings_with_cves
from risk.device_fingerprint import build_device_profile
from risk.threat_modeling import aggregate_threats
from risk.risk_tebc import evaluate_tebc
from scanner.engine import run_scan, IOT_PORTS
from scheduler import start_scheduler, stop_scheduler

logger = logging.getLogger(__name__)
app = FastAPI(title="IoT Risk Platform")
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
templates = Jinja2Templates(directory=os.path.join(BASE_DIR, "templates"))
static_dir = Path(os.path.join(BASE_DIR, "static"))
TZ_TW = ZoneInfo("Asia/Taipei")

CONSEQUENCE_EXPLANATIONS = {
    "financial": {
        "high": "可能造成重大財務損失，包括直接損失（如贖金、修復成本）和間接損失（如業務中斷、客戶流失），預估損失超過年度營收的 10%。",
        "medium": "可能造成中等財務損失，包括修復成本、部分業務中斷，預估損失約為年度營收的 1-10%。",
        "low": "財務影響有限，主要為修復成本，預估損失低於年度營收的 1%。"
    },
    "reputation": {
        "high": "可能嚴重損害組織聲譽，導致客戶流失、品牌價值下降、媒體負面報導，影響長期業務發展。",
        "medium": "可能造成一定程度的聲譽損害，需要積極的公關處理，可能影響部分客戶信任。",
        "low": "聲譽影響有限，主要為內部或小範圍的負面影響，可透過適當溝通緩解。"
    },
    "operation": {
        "high": "可能導致關鍵業務系統完全中斷，影響核心營運流程，造成長時間的服務停擺，影響客戶服務和業務連續性。",
        "medium": "可能導致部分業務功能中斷或降級，影響特定部門或服務，但可透過備援機制維持基本運作。",
        "low": "營運影響有限，可能僅影響非關鍵功能或可快速恢復的服務，對整體業務影響輕微。"
    },
    "compliance": {
        "high": "可能違反重要法規要求（如 GDPR、個資法、資安法等），面臨高額罰款、法律訴訟、監管處分，甚至業務許可被撤銷。",
        "medium": "可能違反部分法規要求，需要補正措施，可能面臨警告或中等額度的罰款。",
        "low": "法規風險較低，主要為建議性規範的未完全符合，影響有限，可透過改善措施補正。"
    }
}

CONTROL_NAME_MAP = {
    "ctrl_none": "無任何控制措施",
    "ctrl_firewall": "防火牆/ACL 存取控制",
    "ctrl_encryption": "傳輸加密 (TLS/SSL)",
    "ctrl_auth": "強化認證機制",
    "ctrl_segmentation": "網路隔離 / VLAN",
    "ctrl_monitoring": "日誌監控 / SIEM",
    "ctrl_backup": "定期備份",
    "ctrl_network_seg": "網路網段隔離",
    "ctrl_patch": "定期更新與修補",
    "ctrl_monitor": "監控與日誌",
    "ctrl_physical": "實體安全保護"
}

EFFECTIVENESS_MAP = {"high": "高", "medium": "中", "low": "低", "none": "無"}

DEVICE_TYPE_MAP = {
    "camera": "攝影機",
    "router": "路由器",
    "sensor": "感測器",
    "gateway": "閘道器",
    "plc": "可程式邏輯控制器",
    "other": "其他"
}

CRITICALITY_MAP = {"high": "高", "medium": "中", "low": "低"}

NETWORK_ZONE_MAP = {
    "dmz": "DMZ 區域",
    "internal": "內部網路",
    "management": "管理網路",
    "guest": "訪客網路",
    "ot": "營運技術網路"
}

PURPOSE_MAP = {
    "monitoring": "監控",
    "access_control": "門禁",
    "environmental": "環境感測",
    "network_management": "網路管理",
    "production_control": "生產控制",
    "other": "其他"
}

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}

init_db()

@app.on_event("startup")
async def startup_event():
    logger.info("IoT Risk Platform 啟動中...")
    start_scheduler()

@app.on_event("shutdown")
async def shutdown_event():
    logger.info("IoT Risk Platform 關閉中...")
    stop_scheduler()

@app.get("/static/{file_path:path}")
async def serve_static(file_path: str):
    file_location = static_dir / file_path
    if not file_location.exists() or not file_location.is_file():
        raise HTTPException(status_code=404, detail="File not found")
    if file_path.endswith('.css'):
        media_type = 'text/css; charset=utf-8'
    elif file_path.endswith('.js'):
        media_type = 'application/javascript; charset=utf-8'
    else:
        media_type = None
    headers = {
        "Cache-Control": "no-cache, no-store, must-revalidate",
        "Pragma": "no-cache",
        "Expires": "0"
    }
    return FileResponse(file_location, media_type=media_type, headers=headers)

@app.get("/", include_in_schema=False)
def root_redirect():
    return RedirectResponse(url="/ui/summary")

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def to_tw_datetime(dt: Optional[datetime]) -> Optional[str]:
    if not dt:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(TZ_TW).strftime("%Y-%m-%d %H:%M:%S")

def get_device_or_404(db: Session, device_id: int) -> DeviceModel:
    device = db.query(DeviceModel).filter(DeviceModel.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="找不到該設備")
    return device

def get_scan_or_404(db: Session, scan_id: int) -> ScanTask:
    scan = db.query(ScanTask).filter(ScanTask.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="找不到此掃描紀錄")
    return scan

def generate_quickchart_url(chart_config: dict) -> str:
    try:
        config_str = json.dumps(chart_config)
        params = {"c": config_str, "w": 500, "h": 300, "bkg": "white"}
        return f"https://quickchart.io/chart?{urllib.parse.urlencode(params)}"
    except Exception as e:
        logger.error(f"圖表生成失敗: {e}")
        return ""

def parse_scan_ids(scan_ids: str) -> List[int]:
    if not scan_ids:
        return []
    return [int(s.strip()) for s in scan_ids.split(",") if s.strip().isdigit()]

def _ping_host(host: str, timeout: float = 1.0, count: int = 3) -> bool:
    for _ in range(count):
        for port in IOT_PORTS:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                result = sock.connect_ex((host, port))
                sock.close()
                if result == 0:
                    return True
            except Exception:
                continue
    return False

def _get_scan_status_for_device(db: Session, device_id: int) -> tuple[str, Optional[datetime]]:
    scan = (
        db.query(ScanTask)
        .filter(ScanTask.device_id == device_id, ScanTask.status == "completed")
        .order_by(ScanTask.finished_at.desc())
        .first()
    )
    if not scan:
        return "not_scanned", None
    total_open = scan.total_open_ports or 0
    if total_open > 0:
        return "scannable", scan.finished_at
    else:
        return "temporarily_unscannable", scan.finished_at

def _parse_consequences(consequences_str: str) -> str:
    if not consequences_str:
        return "未填寫內容。"
    try:
        cons_dict = json.loads(consequences_str)
        if isinstance(cons_dict, dict):
            level_map = {"high": "高", "medium": "中", "low": "低"}
            parts = []
            if cons_dict.get("financial"):
                level = cons_dict['financial'].lower()
                level_cn = level_map.get(level, level)
                explanation = CONSEQUENCE_EXPLANATIONS.get("financial", {}).get(level, "")
                parts.append(
                    f"<strong>財務損失：{level_cn}</strong> - {explanation}"
                )
            if cons_dict.get("reputation"):
                level = cons_dict['reputation'].lower()
                level_cn = level_map.get(level, level)
                explanation = CONSEQUENCE_EXPLANATIONS.get("reputation", {}).get(level, "")
                parts.append(
                    f"<strong>聲譽損害：{level_cn}</strong> - {explanation}"
                )
            if cons_dict.get("operation"):
                level = cons_dict['operation'].lower()
                level_cn = level_map.get(level, level)
                explanation = CONSEQUENCE_EXPLANATIONS.get("operation", {}).get(level, "")
                parts.append(
                    f"<strong>營運中斷：{level_cn}</strong> - {explanation}"
                )
            if cons_dict.get("compliance"):
                level = cons_dict['compliance'].lower()
                level_cn = level_map.get(level, level)
                explanation = CONSEQUENCE_EXPLANATIONS.get("compliance", {}).get(level, "")
                parts.append(
                    f"<strong>法規違規：{level_cn}</strong> - {explanation}"
                )
            return "<br><br>".join(parts) if parts else "未填寫內容。"
    except (json.JSONDecodeError, TypeError):
        pass
    return consequences_str

class DeviceCreate(BaseModel):
    name: str
    ip_address: str
    device_type: Optional[str] = None
    purpose: Optional[str] = None
    location: Optional[str] = None
    criticality: Optional[str] = "medium"
    network_zone: Optional[str] = None
    connection_type: Optional[str] = None
    manufacturer: Optional[str] = None
    model: Optional[str] = None
    firmware_version: Optional[str] = None
    cpe: Optional[str] = None
    class Config:
        extra = "ignore"

class Device(BaseModel):
    id: int
    name: str
    ip_address: str
    device_type: Optional[str] = None
    purpose: Optional[str] = None
    location: Optional[str] = None
    criticality: Optional[str] = None
    network_zone: Optional[str] = None
    connection_type: Optional[str] = None
    manufacturer: Optional[str] = None
    model: Optional[str] = None
    firmware_version: Optional[str] = None
    cpe: Optional[str] = None
    status: Optional[str] = None
    last_risk_score: Optional[float] = None
    last_risk_level: Optional[str] = None
    has_encryption: Optional[bool] = None
    has_authentication: Optional[bool] = None
    has_default_credentials: Optional[bool] = None
    control_score: Optional[int] = None
    is_online: Optional[bool] = None
    last_online_check_at: Optional[datetime] = None
    scan_status: Optional[str] = None
    latest_scan_finished_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime
    class Config:
        from_attributes = True

class DeviceUpdate(BaseModel):
    name: Optional[str] = None
    device_type: Optional[str] = None
    purpose: Optional[str] = None
    location: Optional[str] = None
    criticality: Optional[str] = None
    network_zone: Optional[str] = None
    connection_type: Optional[str] = None
    manufacturer: Optional[str] = None
    model: Optional[str] = None
    firmware_version: Optional[str] = None
    cpe: Optional[str] = None

class DeviceOnlineStatus(BaseModel):
    device_id: int
    is_online: Optional[bool] = None

class ScanCreate(BaseModel):
    scan_type: str = "full"

# ===== Summary 相關功能 =====

@app.get("/ui/summary", response_class=HTMLResponse)
def ui_summary(request: Request):
    return templates.TemplateResponse("summary.html", {"request": request})

@app.get("/dashboard/summary")
def dashboard_summary(db: Session = Depends(get_db)):
    total_devices = db.query(func.count(DeviceModel.id)).scalar() or 0
    critical_devices = (
        db.query(func.count(DeviceModel.id))
        .filter(DeviceModel.last_risk_level.in_(["critical", "high"]))
        .scalar() or 0
    )
    warning_devices = (
        db.query(func.count(DeviceModel.id))
        .filter(DeviceModel.last_risk_level == "medium")
        .scalar() or 0
    )
    low_devices = (
        db.query(func.count(DeviceModel.id))
        .filter(DeviceModel.last_risk_level.in_(["low", "none"]))
        .scalar() or 0
    )
    scanned_device_count = (
        db.query(func.count(func.distinct(ScanTask.device_id)))
        .filter(ScanTask.status == "completed")
        .scalar() or 0
    )
    never_scanned = max(0, total_devices - scanned_device_count)
    last_scan_time_raw = (
        db.query(ScanTask.finished_at)
        .filter(ScanTask.status == "completed")
        .order_by(ScanTask.finished_at.desc())
        .limit(1)
        .scalar()
    )
    last_scan_time = to_tw_datetime(last_scan_time_raw) if last_scan_time_raw else None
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
            "status": d.status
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
        "top_devices": top_devices
    }

@app.get("/dashboard/trends")
def dashboard_trends(limit: int = 20, device_id: Optional[int] = None, db: Session = Depends(get_db)):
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
            func.sum(case((Vulnerability.severity == "low", 1), else_=0)).label("low")
        )
        .filter(Vulnerability.scan_id.in_(scan_ids))
        .filter(~func.upper(func.coalesce(Vulnerability.category, "")).in_(["CVE", "FIRMWARE_CVE"]))
        .group_by(Vulnerability.scan_id)
        .all()
    )
    stat_map = {row.scan_id: row for row in stats}
    points = []
    for s in reversed(scans):
        st = stat_map.get(s.id)
        device = s.device
        points.append({
            "scan_id": s.id,
            "device_id": s.device_id,
            "device_name": device.name if device else f"Device {s.device_id}",
            "finished_at": s.finished_at or s.started_at,
            "risk_score": s.risk_score,
            "critical": int(getattr(st, "critical", 0)) if st else 0,
            "high": int(getattr(st, "high", 0)) if st else 0,
            "medium": int(getattr(st, "medium", 0)) if st else 0,
            "low": int(getattr(st, "low", 0)) if st else 0
        })
    return {"points": points}

# ===== Devices 相關功能 =====

@app.get("/ui/devices", response_class=HTMLResponse)
def ui_devices(request: Request):
    return templates.TemplateResponse("devices.html", {"request": request})

@app.get("/devices", response_model=List[Device])
def list_devices(db: Session = Depends(get_db)):
    devices = db.query(DeviceModel).all()
    for d in devices:
        scan_status, latest_finished = _get_scan_status_for_device(db, d.id)
        d.scan_status = scan_status
        d.latest_scan_finished_at = latest_finished
    return devices

@app.post("/devices", response_model=Device)
def create_device(payload: DeviceCreate, db: Session = Depends(get_db)):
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
        purpose=payload.purpose,
        location=payload.location,
        criticality=payload.criticality,
        network_zone=payload.network_zone,
        connection_type=payload.connection_type,
        manufacturer=payload.manufacturer,
        model=payload.model,
        firmware_version=payload.firmware_version,
        cpe=payload.cpe
    )
    db.add(new_dev)
    db.commit()
    db.refresh(new_dev)
    device_out = Device.model_validate(new_dev)
    device_out.is_online = None
    return device_out

@app.get("/devices/{device_id}", response_model=Device)
def get_device(device_id: int, db: Session = Depends(get_db)):
    device = get_device_or_404(db, device_id)
    scan_status, latest_finished = _get_scan_status_for_device(db, device.id)
    device.scan_status = scan_status
    device.latest_scan_finished_at = latest_finished
    return device

@app.get("/devices/{device_id}/online", response_model=DeviceOnlineStatus)
def check_device_online(device_id: int, db: Session = Depends(get_db)):
    device = get_device_or_404(db, device_id)
    try:
        is_online = _ping_host(device.ip_address, timeout=0.6, count=3)
    except Exception as e:
        logger.warning(
            f"檢查設備 {device.id} ({device.ip_address}) 在線狀態時發生錯誤: {e}"
        )
        is_online = None
    if is_online is not None:
        device.is_online = is_online
        device.last_online_check_at = datetime.utcnow()
        db.commit()
    return DeviceOnlineStatus(device_id=device.id, is_online=is_online)

@app.patch("/devices/{device_id}", response_model=Device)
def update_device(device_id: int, payload: DeviceUpdate, db: Session = Depends(get_db)):
    device = get_device_or_404(db, device_id)
    data = payload.dict(exclude_unset=True)
    for field, value in data.items():
        setattr(device, field, value)
    db.commit()
    db.refresh(device)
    return device

@app.delete("/devices/{device_id}")
def delete_device(device_id: int, db: Session = Depends(get_db)):
    device = get_device_or_404(db, device_id)
    scans = db.query(ScanTask).filter(ScanTask.device_id == device_id).all()
    for scan in scans:
        db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).delete()
    db.query(ScanTask).filter(ScanTask.device_id == device_id).delete()
    db.delete(device)
    db.commit()
    return {"detail": "設備與相關掃描/報告已刪除"}

# ===== Scan 相關功能 =====

@app.get("/ui/scan", response_class=HTMLResponse)
def ui_scan(request: Request):
    return templates.TemplateResponse("scan.html", {"request": request})

@app.post("/devices/{device_id}/scan-init")
def init_scan_task(device_id: int, body: ScanCreate, db: Session = Depends(get_db)):
    device = get_device_or_404(db, device_id)
    scan = ScanTask(
        device_id=device.id,
        scan_type=body.scan_type,
        started_at=datetime.utcnow(),
        status="pending",
        progress=0
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return {"scan_id": scan.id}

@app.post("/scans/{scan_id}/run")
def run_scan_job(scan_id: int, db: Session = Depends(get_db)):
    scan = get_scan_or_404(db, scan_id)
    device = get_device_or_404(db, scan.device_id)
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
                source=getattr(f, "source", None)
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
                "manufacturer": device.manufacturer,
                "model": device.model,
                "firmware_version": device.firmware_version,
                "cpe": device.cpe
            }
            profile = build_device_profile(device_info, open_ports)
            device_info["device_profile"] = profile
            device_info["open_ports"] = open_ports
            finding_cves_map = enrich_findings_with_cves(device_info, findings, open_ports=open_ports)
            finding_to_vuln = {}
            for f, v in zip(findings, vulns):
                key = (f.category or "", f.port, f.service or "")
                finding_to_vuln[key] = v
            for key, related_cves in finding_cves_map.items():
                vuln = finding_to_vuln.get(key)
                if vuln and related_cves:
                    top_cve = max(related_cves, key=lambda x: x.get("cvss_base_score", 0))
                    vuln.cve_id = top_cve.get("cve_id")
                    vuln.cvss_base_score = top_cve.get("cvss_base_score")
                    cve_list = [
                        {
                            "cve_id": c.get("cve_id"),
                            "cvss_base_score": c.get("cvss_base_score", 0.0),
                            "summary": c.get("summary", ""),
                            "description": c.get("description", ""),
                            "match_type": c.get("match_type", "protocol"),
                            "source": c.get("source", "cve_enricher_local")
                        }
                        for c in related_cves
                        if c.get("cve_id")
                    ]
                    if cve_list:
                        vuln.raw_data = json.dumps({"related_cves": cve_list}, ensure_ascii=False)
            db.commit()
        except Exception as e:
            logger.warning(f"CVE enrichment 失敗：{e}")
        scan.progress = 80
        db.commit()
        non_cve_vulns = [v for v in vulns if (v.category or "").upper() not in ["CVE", "FIRMWARE_CVE"]]
        risk_score, risk_level, counts = compute_risk(device_criticality=device.criticality, vulns=non_cve_vulns)
        scan.risk_score = risk_score
        scan.risk_level = risk_level or "none"
        scan.vuln_critical = counts.get("critical", 0)
        scan.vuln_high = counts.get("high", 0)
        scan.vuln_medium = counts.get("medium", 0)
        scan.vuln_low = counts.get("low", 0)
        scan.finished_at = datetime.utcnow()
        scan.status = "completed"
        scan.progress = 100
        device.last_risk_score = risk_score
        device.last_risk_level = risk_level or "none"
        if risk_level in ("critical", "high"):
            device.status = "critical"
        elif risk_level == "medium":
            device.status = "warning"
        elif risk_level in ("low", "none"):
            device.status = "normal"
        else:
            device.status = "unknown"
        try:
            from scanner.firmware_cve_matcher import enrich_scan_with_firmware_cves
            enrich_scan_with_firmware_cves(db, device.id, scan.id)
            db.commit()
        except Exception as e:
            logger.warning(f"韌體 CVE 比對失敗：{e}")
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
        logger.error(f"【ERROR】run_scan_job 失敗：{repr(e)}")
        raise

@app.get("/scans/{scan_id}/status")
def get_scan_status(scan_id: int, db: Session = Depends(get_db)):
    scan = get_scan_or_404(db, scan_id)
    result = {
        "scan_id": scan.id,
        "device_id": scan.device_id,
        "status": scan.status,
        "progress": scan.progress or 0,
        "risk_score": scan.risk_score,
        "risk_level": scan.risk_level,
        "vulnerability_count": 0,
        "cve_count": 0,
        "open_ports": []
    }
    if scan.status in ("pending", "running"):
        return result
    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).all()
    actual_vulns = [v for v in vulns if (v.category or "").upper() not in ["CVE"]]
    result["vulnerability_count"] = len(actual_vulns)
    all_cve_ids = set()
    for v in actual_vulns:
        if v.raw_data:
            try:
                raw_data = json.loads(v.raw_data)
                related_cves = raw_data.get("related_cves", [])
                for cve in related_cves:
                    if cve.get("cve_id"):
                        all_cve_ids.add(cve["cve_id"])
            except Exception:
                pass
        if v.cve_id:
            all_cve_ids.add(v.cve_id)
    result["cve_count"] = len(all_cve_ids)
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

# ===== Scans 相關功能 =====

@app.get("/ui/scans", response_class=HTMLResponse)
def ui_scans(request: Request):
    return templates.TemplateResponse("scans.html", {"request": request})

@app.get("/scans")
def list_scans(db: Session = Depends(get_db)):
    scans = db.query(ScanTask).all()
    return scans

@app.get("/scans/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = get_scan_or_404(db, scan_id)
    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan_id).all()
    return {"scan": scan, "vulnerabilities": vulns}

@app.delete("/scans/{scan_id}")
def delete_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = get_scan_or_404(db, scan_id)
    db.query(Vulnerability).filter(Vulnerability.scan_id == scan_id).delete()
    db.delete(scan)
    db.commit()
    return {"detail": "掃描紀錄已刪除"}

# ===== Risk 相關功能 =====

@app.get("/ui/risk", response_class=HTMLResponse)
def ui_risk(request: Request):
    return templates.TemplateResponse("risk.html", {"request": request})

@app.get("/risk-analysis/summary")
def risk_analysis_summary(
    db: Session = Depends(get_db),
    scan_ids: Optional[str] = Query(None),
    device_ids: Optional[str] = Query(None)
):
    selected_scan_ids = parse_scan_ids(scan_ids or "")
    selected_device_ids = []
    if device_ids:
        selected_device_ids = [int(d) for d in device_ids.split(",") if d.strip().isdigit()]
    query = db.query(Vulnerability)
    if selected_scan_ids:
        query = query.filter(Vulnerability.scan_id.in_(selected_scan_ids))
    if selected_device_ids:
        query = query.filter(Vulnerability.device_id.in_(selected_device_ids))
    vulns = query.all()
    actual_vulns = [v for v in vulns if (v.category or "").upper() not in ["CVE"]]
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for v in actual_vulns:
        sev = (v.severity or "medium").lower()
        if sev in severity_counts:
            severity_counts[sev] += 1
        else:
            severity_counts["medium"] += 1
    suggested_t = 1
    if severity_counts["critical"] > 0 or severity_counts["high"] > 0:
        suggested_t = 3
    elif severity_counts["medium"] > 0:
        suggested_t = 2
    suggested_e = 2
    suggested_b = 2
    if selected_device_ids:
        device = db.query(DeviceModel).filter(DeviceModel.id == selected_device_ids[0]).first()
        if device:
            zone = (device.network_zone or "").lower()
            if zone in ["dmz", "public", "internet"]:
                suggested_e = 3
            elif zone in ["internal", "management", "ot"]:
                suggested_e = 2
            elif zone in ["air-gapped", "isolated"]:
                suggested_e = 1
            crit = (device.criticality or "").lower()
            if crit in ["critical", "high"]:
                suggested_b = 3
            elif crit == "medium":
                suggested_b = 2
            else:
                suggested_b = 1
    return {
        "total_vulnerabilities": len(actual_vulns),
        "severity_counts": severity_counts,
        "cve_total": len([v for v in vulns if (v.category or "").upper() == "FIRMWARE_CVE"]),
        "suggestions": {"t": suggested_t, "e": suggested_e, "b": suggested_b, "c": 3}
    }

@app.get("/risk-analysis/threats")
def get_threat_summary(scan_ids: str = "", db: Session = Depends(get_db)):
    selected_ids = parse_scan_ids(scan_ids or "")
    if not selected_ids:
        return {"error": "未提供掃描 ID"}
    vulns: List[Vulnerability] = db.query(Vulnerability).filter(Vulnerability.scan_id.in_(selected_ids)).all()
    actual_vulns = [v for v in vulns if (v.category or "").upper() not in ["CVE", "FIRMWARE_CVE"]]
    device_criticality = "medium"
    if selected_ids:
        scan = db.query(ScanTask).filter(ScanTask.id == selected_ids[0]).first()
        if scan and scan.device:
            device_criticality = (scan.device.criticality or "medium").lower()
    threat_data = aggregate_threats(actual_vulns, device_criticality=device_criticality)
    ui_meta = {
        "S": {"icon": "🎭", "name": "身分假冒 (Spoofing)"},
        "T": {"icon": "✏️", "name": "資料竄改 (Tampering)"},
        "R": {"icon": "🚫", "name": "否認操作 (Repudiation)"},
        "I": {"icon": "🔓", "name": "資訊洩漏 (Info Disclosure)"},
        "D": {"icon": "⛔", "name": "服務阻斷 (DoS)"},
        "E": {"icon": "⬆️", "name": "權限提升 (Elevation)"}
    }
    threats_list = []
    counts = threat_data.get("stride_counts", {})
    for key, count in counts.items():
        if count > 0:
            meta = ui_meta.get(key, {"icon": "⚠️", "name": key})
            threats_list.append({
                "type": key,
                "name": meta["name"],
                "icon": meta["icon"],
                "count": count,
                "description": f"偵測到 {count} 個可能導致{meta['name']}的弱點。"
            })
    return {"threats": threats_list, "scenarios": threat_data.get("top_scenarios", [])}

@app.get("/risk-analysis/etsi-check")
def get_etsi_compliance(scan_ids: str = "", db: Session = Depends(get_db)):
    selected_ids = parse_scan_ids(scan_ids or "")
    if not selected_ids:
        return {"error": "未提供掃描 ID"}
    vulns: List[Vulnerability] = db.query(Vulnerability).filter(Vulnerability.scan_id.in_(selected_ids)).all()
    actual_vulns = [v for v in vulns if (v.category or "").upper() not in ["CVE"]]
    device_id = None
    if selected_ids:
        scan = db.query(ScanTask).filter(ScanTask.id == selected_ids[0]).first()
        if scan:
            device_id = scan.device_id
    device_info = None
    if device_id:
        device = db.query(DeviceModel).filter(DeviceModel.id == device_id).first()
        if device:
            device_info = {
                "name": device.name,
                "manufacturer": device.manufacturer,
                "model": device.model,
                "firmware_version": device.firmware_version,
                "device_type": device.device_type
            }
    report = check_etsi_compliance(actual_vulns, device_info)
    data = compliance_report_to_dict(report)
    failed_items = [
        {
            "id": r["id"],
            "title": r["title"],
            "recommendation": r["recommendation"],
            "severity": r["severity_if_fail"]
        }
        for r in data.get("results", [])
        if r["status"] == "fail"
    ]
    manual_check_items = [
        {
            "id": r["id"],
            "title": r["title"],
            "description": r["description"],
            "recommendation": r["recommendation"],
            "category": r["category"]
        }
        for r in data.get("results", [])
        if r["status"] == "manual_check"
    ]
    total_checkable = data["passed"] + data["failed"] + data["manual_checks"]
    overall_compliance_rate = (data["passed"] / total_checkable * 100) if total_checkable > 0 else 0.0
    return {
        "compliance_rate": round(overall_compliance_rate, 1),
        "auto_compliance_rate": data["compliance_rate"],
        "total_requirements": data["total_requirements"],
        "passed": data["passed"],
        "failed": data["failed"],
        "manual_checks": data["manual_checks"],
        "summary": data["summary"],
        "failed_items": failed_items,
        "manual_check_items": manual_check_items
    }

@app.get("/risk-analysis/tebc-evaluate")
def evaluate_tebc_risk(
    t: int = Query(1, ge=1, le=3),
    e: int = Query(1, ge=1, le=3),
    b: int = Query(1, ge=1, le=3),
    c: int = Query(1, ge=1, le=3)
):
    result = evaluate_tebc(t=t, e=e, b=b, c=c)
    return {
        "index": result.index,
        "level": result.level,
        "badge_class": result.badge_class,
        "matrix_level": result.matrix_level,
        "text": result.text,
        "likelihood": t + e,
        "impact": b + c
    }

@app.post("/risk-analysis/recommendations")
def generate_recommendations(
    scan_ids: str = Form(""),
    existing_controls: str = Form("{}"),
    tebc_score: int = Form(0),
    db: Session = Depends(get_db)
):
    selected_ids = parse_scan_ids(scan_ids or "")
    if not selected_ids:
        return {"recommendations": []}
    vulns: List[Vulnerability] = db.query(Vulnerability).filter(Vulnerability.scan_id.in_(selected_ids)).all()
    actual_vulns = [v for v in vulns if (v.category or "").upper() not in ["CVE"]]
    try:
        controls = json.loads(existing_controls) if existing_controls else {}
    except:
        controls = {}
    category_counts: Dict[str, int] = {}
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for v in actual_vulns:
        cat = (v.category or "").upper()
        category_counts[cat] = category_counts.get(cat, 0) + 1
        sev = (v.severity or "medium").lower()
        if sev in severity_counts:
            severity_counts[sev] += 1
    recommendations = []
    if severity_counts["critical"] + severity_counts["high"] > 0:
        recommendations.append({
            "priority": 1,
            "title": "立即修補高風險弱點",
            "description": f"優先處理 {severity_counts['critical']} 個嚴重、{severity_counts['high']} 個高風險弱點，更新韌體或套用安全補丁",
            "timeline": "1週內",
            "cost": "低",
            "reason": "高風險弱點"
        })
    if any("DEFAULT" in cat or "CREDENTIAL" in cat or "PASSWORD" in cat for cat in category_counts.keys()):
        if not controls.get("ctrl_auth"):
            recommendations.append({
                "priority": 1,
                "title": "強化存取控制與認證",
                "description": "更改預設密碼、啟用雙因素認證、限制管理介面存取",
                "timeline": "2週內",
                "cost": "低",
                "reason": "預設憑證問題"
            })
    if any("HTTP_NO_TLS" in cat or "TLS" in cat for cat in category_counts.keys()):
        if not controls.get("ctrl_encryption"):
            recommendations.append({
                "priority": 2,
                "title": "啟用加密傳輸（TLS/SSL）",
                "description": "為所有通訊啟用 TLS 加密，保護資料傳輸安全",
                "timeline": "2週內",
                "cost": "低",
                "reason": "傳輸未加密"
            })
    if category_counts and not controls.get("ctrl_segmentation"):
        recommendations.append({
            "priority": 3,
            "title": "網路分割隔離",
            "description": "將 IoT 設備置於獨立 VLAN，限制與內網其他系統的通訊",
            "timeline": "1個月內",
            "cost": "中",
            "reason": "缺乏網路隔離"
        })
    if category_counts and not controls.get("ctrl_firewall"):
        recommendations.append({
            "priority": 2,
            "title": "部署防火牆與存取控制",
            "description": "配置防火牆規則，限制不必要的端口和服務暴露",
            "timeline": "2週內",
            "cost": "低",
            "reason": "缺乏防火牆保護"
        })
    if not controls.get("ctrl_monitoring"):
        recommendations.append({
            "priority": 4,
            "title": "建立監控與定期掃描",
            "description": "建立定期掃描排程，監控異常流量與可疑存取行為",
            "timeline": "持續",
            "cost": "低",
            "reason": "缺乏監控機制"
        })
    if tebc_score >= 9 and not controls.get("ctrl_backup"):
        recommendations.append({
            "priority": 3,
            "title": "建立備份與復原機制",
            "description": "定期備份設備配置與重要資料，確保可快速復原",
            "timeline": "1個月內",
            "cost": "低",
            "reason": "高風險設備缺乏備份"
        })
    recommendations.sort(key=lambda x: x["priority"])
    if len(recommendations) < 4:
        recommendations.append({
            "priority": 4,
            "title": "定期安全檢視",
            "description": "每季檢視安全政策與設備狀態，確保持續符合安全要求",
            "timeline": "每季",
            "cost": "低",
            "reason": "持續改善"
        })
    return {"recommendations": recommendations[:6]}

# ===== Scan Report 相關功能 =====

@app.get("/scans/{scan_id}/html-report", response_class=HTMLResponse)
def get_html_report(scan_id: int, request: Request, db: Session = Depends(get_db)):
    scan = get_scan_or_404(db, scan_id)
    device = get_device_or_404(db, scan.device_id)
    vulns = db.query(Vulnerability).filter(Vulnerability.scan_id == scan_id).all()
    severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    vulns_sorted = sorted(vulns, key=lambda v: severity_order.get((v.severity or "medium").lower(), 0), reverse=True)
    actual_vulns = [v for v in vulns_sorted if (v.category or "").upper() not in ["CVE"]]
    sev_counts = Counter((v.severity or "medium").lower() for v in actual_vulns)
    all_cve_ids = set()
    for v in actual_vulns:
        if v.raw_data:
            try:
                raw_data = json.loads(v.raw_data)
                related_cves = raw_data.get("related_cves", [])
                for cve in related_cves:
                    if cve.get("cve_id"):
                        all_cve_ids.add(cve["cve_id"])
            except Exception as e:
                logger.debug(f"解析弱點 {v.id} 的 raw_data 時發生錯誤: {e}")
        if v.cve_id:
            all_cve_ids.add(v.cve_id)
    stats = {
        "total": len(actual_vulns),
        "critical": sev_counts.get("critical", 0),
        "high": sev_counts.get("high", 0),
        "medium": sev_counts.get("medium", 0),
        "low": sev_counts.get("low", 0),
        "cve_total": len(all_cve_ids),
        "has_pentest": any((v.source or "").startswith("pentest") for v in actual_vulns)
    }
    return templates.TemplateResponse(
        "scan_report.html",
        {
            "request": request,
            "device": device,
            "scan": scan,
            "stats": stats,
            "vulns": actual_vulns
        }
    )

# ===== Risk Assessment Report 相關功能 =====

@app.post("/risk-analysis/report", response_class=HTMLResponse)
def risk_assessment_report(
    request: Request,
    db: Session = Depends(get_db),
    scan_ids: str = Form(""),
    factor_t: int = Form(1),
    factor_e: int = Form(1),
    factor_b: int = Form(1),
    factor_c: int = Form(1),
    existing_controls: str = Form("{}"),
    control_effectiveness: str = Form("{}"),
    consequences: str = Form(""),
    residual_risk_note: str = Form(""),
    dynamic_recommendations: str = Form("[]")
):
    selected_ids = []
    if scan_ids:
        selected_ids = [int(x) for x in scan_ids.split(",") if x.strip().isdigit()]
    if not selected_ids:
        return templates.TemplateResponse(
            "error.html",
            {"request": request, "message": "未選擇掃描紀錄"}
        )
    scans = db.query(ScanTask).filter(ScanTask.id.in_(selected_ids)).all()
    if not scans:
        return templates.TemplateResponse(
            "error.html",
            {"request": request, "message": "找不到有效的掃描紀錄"}
        )
    main_scan = sorted(scans, key=lambda x: x.finished_at or x.created_at, reverse=True)[0]
    device = main_scan.device
    merged_vulns = {}
    for scan in scans:
        for v in scan.vulnerabilities:
            cat_upper = (v.category or "").upper()
            if cat_upper in ["CVE", "FIRMWARE_CVE"]:
                continue
            key = (v.category, v.port, v.service)
            merged_vulns[key] = v
    all_findings = list(merged_vulns.values())
    for finding in all_findings:
        related_cves = []
        if finding.raw_data:
            try:
                raw_data_dict = json.loads(finding.raw_data)
                related_cves = raw_data_dict.get("related_cves", [])
            except (json.JSONDecodeError, TypeError):
                related_cves = []
        finding.related_cves = related_cves
    all_findings.sort(
        key=lambda x: SEVERITY_ORDER.get((x.severity or "low").lower(), 0),
        reverse=True
    )
    tebc_result = evaluate_tebc(t=factor_t, e=factor_e, b=factor_b, c=factor_c)
    tebc_score = tebc_result.index
    tebc_level = tebc_result.level
    tebc_color = tebc_result.matrix_level
    try:
        raw_controls = json.loads(existing_controls)
        raw_effectiveness = json.loads(control_effectiveness)
        recommendations_list = json.loads(dynamic_recommendations)
    except json.JSONDecodeError:
        raw_controls, raw_effectiveness, recommendations_list = {}, {}, []
    MATURITY_MAP = {1: "初步規劃", 2: "部分實施", 3: "大部分實施", 4: "全面實施", 5: "持續優化"}
    processed_controls = []
    for key, is_implemented in raw_controls.items():
        if key == "ctrl_none":
            continue
        readable_name = CONTROL_NAME_MAP.get(key)
        if not readable_name:
            if key.startswith("ctrl_"):
                readable_name = key.replace("ctrl_", "").replace("_", " ").title()
            else:
                readable_name = key.replace("_", " ").title()
        eff_value = raw_effectiveness.get(key, {})
        maturity = None
        effectiveness = None
        if isinstance(eff_value, dict):
            maturity = eff_value.get('maturity')
            eff_key = eff_value.get('effectiveness', 'none')
            if eff_key and eff_key.lower() != 'none':
                eff_key = eff_key.lower()
                effectiveness = EFFECTIVENESS_MAP.get(eff_key, eff_key)
        else:
            eff_key = str(eff_value) if eff_value else None
            if eff_key and eff_key.lower() != 'none':
                eff_key = eff_key.lower()
                effectiveness = EFFECTIVENESS_MAP.get(eff_key, eff_key)
        readable_maturity = MATURITY_MAP.get(maturity) if maturity else None
        processed_controls.append({
            "name": readable_name,
            "is_implemented": is_implemented,
            "maturity": readable_maturity,
            "effectiveness": effectiveness
        })
    risk_stats = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for v in all_findings:
        sev = (v.severity or "low").lower()
        if sev in risk_stats:
            risk_stats[sev] += 1
    labels_map = {"critical": "嚴重", "high": "高", "medium": "中", "low": "低"}
    colors_map = {"critical": "#8B0000", "high": "#FF4500", "medium": "#FFA500", "low": "#32CD32"}
    chart_labels = []
    chart_data = []
    chart_colors = []
    for key in ["critical", "high", "medium", "low"]:
        count = risk_stats[key]
        if count > 0:
            chart_labels.append(labels_map[key])
            chart_data.append(count)
            chart_colors.append(colors_map[key])
    if not chart_data:
        chart_labels = ["無顯著弱點"]
        chart_data = [1]
        chart_colors = ["#4CAF50"]
    pie_config = {
        "type": "doughnut",
        "data": {
            "labels": chart_labels,
            "datasets": [{"data": chart_data, "backgroundColor": chart_colors}]
        },
        "options": {
            "plugins": {
                "legend": {"position": "right", "labels": {"fontSize": 14}},
                "datalabels": {
                    "display": True,
                    "color": "white",
                    "font": {"weight": "bold", "size": 16}
                }
            },
            "cutout": "40%"
        }
    }
    risk_pie_url = generate_quickchart_url(pie_config)
    open_ports_list = []
    seen_ports = set()
    for v in all_findings:
        if v.port and v.port not in seen_ports:
            suggestion_text = v.suggestion or "無特定修復建議"
            open_ports_list.append({
                "port": v.port,
                "protocol": v.service,
                "suggestion": suggestion_text
            })
            seen_ports.add(v.port)
    open_ports_list.sort(key=lambda x: x["port"])
    device_info_dict = {
        "name": device.name,
        "manufacturer": device.manufacturer,
        "model": device.model,
        "firmware_version": device.firmware_version,
        "device_type": device.device_type
    }
    etsi_report = check_etsi_compliance(all_findings, device_info_dict)
    device_criticality = (device.criticality or "medium").lower()
    threat_analysis = aggregate_threats(all_findings, device_criticality=device_criticality)
    if not threat_analysis.get("top_scenarios"):
        threat_analysis["top_scenarios"] = ["目前未發現顯著的高風險威脅場景。"]
    etsi_detailed_items = []
    for result in etsi_report.results:
        req = result.requirement
        etsi_detailed_items.append({
            "id": req.id,
            "title": req.title,
            "status": result.status,
            "description": req.description,
            "recommendation": result.recommendation,
            "category": req.category
        })
    stride_meta = {
        "S": {"name": "身分假冒 (Spoofing)", "desc": "攻擊者可能假冒合法使用者或系統身份"},
        "T": {"name": "資料竄改 (Tampering)", "desc": "攻擊者可能修改傳輸或儲存的資料"},
        "R": {"name": "否認操作 (Repudiation)", "desc": "使用者可能否認已執行的操作"},
        "I": {"name": "資訊洩漏 (Info Disclosure)", "desc": "敏感資訊可能被未授權存取"},
        "D": {"name": "服務阻斷 (DoS)", "desc": "系統可能因攻擊而無法提供服務"},
        "E": {"name": "權限提升 (Elevation)", "desc": "攻擊者可能獲得未授權的系統權限"}
    }
    stride_order = ["S", "T", "R", "I", "D", "E"]
    threat_details = []
    stride_counts = threat_analysis.get("stride_counts", {})
    for key in stride_order:
        count = stride_counts.get(key, 0)
        if count > 0:
            meta = stride_meta.get(key, {"name": key, "desc": ""})
            threat_details.append({
                "type": key,
                "name": meta["name"],
                "count": count,
                "description": meta["desc"]
            })
    device_type_cn = (
        DEVICE_TYPE_MAP.get(device.device_type, device.device_type)
        if device.device_type else "-"
    )
    criticality_cn = (
        CRITICALITY_MAP.get(device.criticality, device.criticality)
        if device.criticality else "-"
    )
    network_zone_cn = (
        NETWORK_ZONE_MAP.get(device.network_zone, device.network_zone)
        if device.network_zone else "-"
    )
    purpose_cn = (
        PURPOSE_MAP.get(device.purpose, device.purpose)
        if device.purpose else "-"
    )
    device_translated = {
        "name": device.name,
        "ip_address": device.ip_address,
        "device_type": device_type_cn,
        "criticality": criticality_cn,
        "manufacturer": device.manufacturer or "Unknown",
        "model": device.model or "Unknown",
        "firmware_version": device.firmware_version or "-",
        "purpose": purpose_cn,
        "network_zone": network_zone_cn,
        "location": device.location or "-"
    }
    context = {
        "request": request,
        "device": device_translated,
        "scan_ids_str": ", ".join([f"#{sid}" for sid in selected_ids]),
        "report_date": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "tebc": {
            "score": tebc_score,
            "level": tebc_level,
            "color": tebc_color,
            "t": factor_t,
            "e": factor_e,
            "b": factor_b,
            "c": factor_c,
            "text": tebc_result.text
        },
        "scan_risk": {
            "score": round(main_scan.risk_score or 0, 1),
            "level": main_scan.risk_level
        },
        "stats": risk_stats,
        "charts": {"risk_pie": risk_pie_url},
        "controls_list": processed_controls,
        "consequences": _parse_consequences(consequences),
        "residual_note": residual_risk_note,
        "recommendations": recommendations_list,
        "open_ports": open_ports_list,
        "etsi_items": etsi_detailed_items,
        "etsi_summary": {
            "compliance_rate": etsi_report.compliance_rate,
            "total_requirements": etsi_report.total_requirements,
            "passed": etsi_report.passed,
            "failed": etsi_report.failed,
            "manual_checks": etsi_report.manual_checks
        },
        "threat_details": threat_details,
        "threat_scenarios": threat_analysis.get("top_scenarios", []),
        "findings": all_findings
    }
    return templates.TemplateResponse("risk_assessment_report.html", context)

@app.post("/risk-analysis/report-pdf")
def risk_assessment_report_pdf(
    request: Request,
    db: Session = Depends(get_db),
    scan_ids: str = Form(""),
    factor_t: int = Form(1),
    factor_e: int = Form(1),
    factor_b: int = Form(1),
    factor_c: int = Form(1),
    existing_controls: str = Form("{}"),
    control_effectiveness: str = Form("{}"),
    consequences: str = Form(""),
    residual_risk_note: str = Form(""),
    dynamic_recommendations: str = Form("[]")
):
    possible_paths = [
        shutil.which("wkhtmltopdf"),
        "/usr/local/bin/wkhtmltopdf",
        "/usr/bin/wkhtmltopdf",
        "/opt/wkhtmltox/bin/wkhtmltopdf",
    ]
    
    if not any(p and os.path.exists(p) for p in possible_paths if p):
        try:
            import subprocess
            result = subprocess.run(
                ["find", "/usr", "-name", "wkhtmltopdf", "-type", "f", "2>/dev/null"],
                capture_output=True,
                text=True,
                timeout=5
            )
            if result.returncode == 0 and result.stdout.strip():
                found_path = result.stdout.strip().split('\n')[0]
                possible_paths.append(found_path)
        except Exception:
            pass
    
    path_wkhtmltopdf = None
    for path in possible_paths:
        if path and os.path.exists(path) and os.access(path, os.X_OK):
            path_wkhtmltopdf = path
            logger.info(f"找到 wkhtmltopdf: {path}")
            break
    
    if not path_wkhtmltopdf:
        logger.warning("wkhtmltopdf 未找到，PDF 生成功能將無法使用")
        logger.warning("請確認容器內已正確安裝 wkhtmltopdf")
    
    config = (
        pdfkit.configuration(wkhtmltopdf=path_wkhtmltopdf)
        if path_wkhtmltopdf else None
    )

    if not path_wkhtmltopdf:
        logger.warning("wkhtmltopdf 未找到，PDF 生成功能將無法使用")
    html_response = risk_assessment_report(
        request=request,
        db=db,
        scan_ids=scan_ids,
        factor_t=factor_t,
        factor_e=factor_e,
        factor_b=factor_b,
        factor_c=factor_c,
        existing_controls=existing_controls,
        control_effectiveness=control_effectiveness,
        consequences=consequences,
        residual_risk_note=residual_risk_note,
        dynamic_recommendations=dynamic_recommendations
    )
    html_content = html_response.body.decode('utf-8')
    options = {
        'encoding': "UTF-8",
        'enable-local-file-access': None,
        'page-size': 'A4',
        'margin-top': '15mm',
        'margin-right': '15mm',
        'margin-bottom': '15mm',
        'margin-left': '15mm',
        'no-outline': None
    }
    try:
        pdf_bytes = pdfkit.from_string(html_content, False, configuration=config, options=options)
    except OSError as e:
        logger.error(f"wkhtmltopdf warning: {e}")
        pdf_bytes = b""
    if not pdf_bytes:
        return JSONResponse(status_code=500, content={"detail": "PDF 生成失敗"})
    filename = f"IoT風險評估報告_{datetime.now().strftime('%Y-%m-%d')}.pdf"
    headers = {
        'Content-Disposition': f'attachment; filename="{urllib.parse.quote(filename)}"'
    }
    return Response(content=pdf_bytes, media_type="application/pdf", headers=headers)