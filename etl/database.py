from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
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
