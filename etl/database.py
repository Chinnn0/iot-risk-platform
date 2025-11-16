from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
# 從本機 schema 模組匯入 Base，而不是從 etl.schema 匯入。此變更可確保使用 schema.py 中定義的 ORM 模型來初始化資料庫。
# 如果您的專案使用不同的套件結構，
# 請相應地調整導入語句。
from etl.schema import Base

# ✅ 新的 SQLite 檔名，避免跟舊的 iot_risk.db 混在一起
DATABASE_URL = "sqlite:///./iot_risk_final.db"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},  # SQLite 在多執行緒要這樣設
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def init_db():
    """建立資料表（如果不存在）"""
    Base.metadata.create_all(bind=engine)
