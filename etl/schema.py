from datetime import datetime
from sqlalchemy import (
    Column,
    Integer,
    String,
    Float,
    DateTime,
    ForeignKey,
    Text,
)
from sqlalchemy.orm import declarative_base, relationship


Base = declarative_base()


class Device(Base):
    __tablename__ = "devices"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    ip_address = Column(String, unique=True, nullable=False)
    device_type = Column(String)          # ex: camera / router ...
    os = Column(String)                   # ex: embedded-linux
    location = Column(String)             # 放在哪裡（實驗室、教室）
    criticality = Column(String, default="medium")  # high / medium / low
    status = Column(String, default="unknown")      # online / warning / critical / unknown

    last_risk_score = Column(Float, default=0.0)    # 0–100 分
    last_risk_level = Column(String, default="none")  # high / medium / low / none

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(
        DateTime,
        default=datetime.utcnow,
        onupdate=datetime.utcnow,
    )

    scans = relationship("ScanTask", back_populates="device")


class ScanTask(Base):
    __tablename__ = "scan_tasks"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(Integer, ForeignKey("devices.id"))
    scan_type = Column(String, default="quick")  # quick / full ...
    started_at = Column(DateTime, default=datetime.utcnow)
    finished_at = Column(DateTime)
    status = Column(String, default="completed")  # running / completed / failed

    risk_score = Column(Float, default=0.0)
    risk_level = Column(String, default="none")   # high / medium / low / none

    vuln_critical = Column(Integer, default=0)
    vuln_high = Column(Integer, default=0)
    vuln_medium = Column(Integer, default=0)
    vuln_low = Column(Integer, default=0)

    total_open_ports = Column(Integer, default=0)

    device = relationship("Device", back_populates="scans")
    vulnerabilities = relationship("Vulnerability", back_populates="scan")
        # 事件處理流程相關欄位
    handling_status = Column(
        String,
        default="unhandled",
    )  # unhandled / in_progress / resolved / accepted

    handled_by = Column(String, nullable=True)       # 誰負責處理（可選填）
    handled_note = Column(Text, nullable=True)       # 處理說明或備註
    handled_at = Column(DateTime, nullable=True)     # 標記為 resolved/accepted 的時間點


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scan_tasks.id"))
    device_id = Column(Integer, ForeignKey("devices.id"))

    severity = Column(String, default="medium")  # critical / high / medium / low
    category = Column(String)                    # ex: HTTP_HTTPS, TLS_WEAK, TELNET_OPEN
    port = Column(Integer, nullable=True)
    service = Column(String, nullable=True)

    description = Column(Text)
    evidence = Column(Text)
    suggestion = Column(Text)

    scan = relationship("ScanTask", back_populates="vulnerabilities")
    device = relationship("Device")

class AIReport(Base):
    __tablename__ = "ai_reports"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scan_tasks.id"), unique=True)
    device_id = Column(Integer, ForeignKey("devices.id"))

    report_text = Column(Text, nullable=False)

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(
        DateTime,
        default=datetime.utcnow,
        onupdate=datetime.utcnow,
    )

    scan = relationship("ScanTask")
    device = relationship("Device")