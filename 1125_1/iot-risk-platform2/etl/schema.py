from datetime import datetime
from sqlalchemy import (
    Column, Integer, String, Float, DateTime, ForeignKey, Text, Boolean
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
    status = Column(String, default="unknown")      # normal / warning / critical / unknown
    # CPE URI，例如：cpe:2.3:o:dlink:dir-850l_firmware:1.21:*:*:*:*:*:*:*
    cpe = Column(String(255), nullable=True, comment="設備對應的 CPE URI")
    # 最近一次掃描的風險資訊（給 dashboard 用）
    last_risk_score = Column(Float, default=0.0)      # 0–100 分
    last_risk_level = Column(String, default="none")  # critical / high / medium / low / none

    # 監控在線狀態（最近一次檢查結果）
    is_online = Column(Boolean, nullable=True, comment="設備最近一次監控是否在線；null=尚未檢查")
    last_online_check_at = Column(DateTime, nullable=True, comment="最近一次在線狀態檢查時間")

    # 資產管理相關欄位
    asset_group = Column(String, nullable=True, comment="設備分類，例如：生產設備 / 實驗室設備 / 管理後台")
    asset_tags = Column(String, nullable=True, comment="資產標籤，逗號分隔，例如：camera,public,ot")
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
    scan_type = Column(String(50))
    started_at = Column(DateTime, default=datetime.utcnow)
    finished_at = Column(DateTime, nullable=True)
    status = Column(String(20), default="pending")  # pending / running / completed / failed
    progress = Column(Integer, default=0)           # 0 ~ 100   ← 新增

    # 開啟的 port 數量
    total_open_ports = Column(Integer, default=0)

    # 風險分數與統計
    risk_score = Column(Float, nullable=True)        # 0–100
    risk_level = Column(String(20), nullable=True)   # high / medium / low / none
    vuln_critical = Column(Integer, default=0)
    vuln_high = Column(Integer, default=0)
    vuln_medium = Column(Integer, default=0)
    vuln_low = Column(Integer, default=0)

    # 處理狀態（人工處理）
    handling_status = Column(String(20), default="unhandled")  # unhandled / in_progress / resolved / accepted
    handled_by = Column(String(100), nullable=True)
    handled_note = Column(Text, nullable=True)
    handled_at = Column(DateTime, nullable=True)

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(
        DateTime,
        default=datetime.utcnow,
        onupdate=datetime.utcnow,
    )

    device = relationship("Device", back_populates="scans")
    vulnerabilities = relationship("Vulnerability", back_populates="scan")


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scan_tasks.id"))
    device_id = Column(Integer, ForeignKey("devices.id"))

    # 基本嚴重度資訊
    severity = Column(String, default="medium")  # critical / high / medium / low
    category = Column(String)                    # ex: HTTP_HTTPS, TLS_WEAK, TELNET_OPEN, CVE

    # 目標服務
    port = Column(Integer, nullable=True)
    service = Column(String, nullable=True)

    # 描述與建議
    description = Column(Text)
    evidence = Column(Text)
    suggestion = Column(Text)

    # 🔹 新增：CVE / CVSS / 來源工具
    cve_id = Column(String, nullable=True)            # 例如 "CVE-2019-0001"
    cvss_base_score = Column(Float, nullable=True)    # 0~10，CVSS Base Score
    source = Column(String, nullable=True)            # ex: "iot_rule", "cve_mapping", "openvas", "zap"
    raw_data = Column(Text, nullable=True)            # 選擇性：存原始 JSON / XML 等

    scan = relationship("ScanTask", back_populates="vulnerabilities")
    device = relationship("Device")


# 新增風險模型表，以存放各類風險類別的基礎分數與敘述。
class RiskModel(Base):
    """風險模型表。
    每一行定義了一個風險類別、與該類別關聯的預設嚴重程度、
    一個 0-10 分制的基礎評分、
    一個用來調整風險貢獻的係數，以及一段易於理解的描述。
    此表旨在由應用程式管理員管理；risk/scoring.py 中的評分邏輯
    提供了一個預設映射，但如果此表中存在相應的條目，則會先參考該表。
    """
    __tablename__ = "risk_models"

    id = Column(Integer, primary_key=True, index=True)
    category = Column(String(100), unique=True, nullable=False)
    severity = Column(String(20), nullable=False)
    base_score = Column(Float, nullable=False)
    coefficient = Column(Float, nullable=True)
    description = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(
        DateTime,
        default=datetime.utcnow,
        onupdate=datetime.utcnow,
    )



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
