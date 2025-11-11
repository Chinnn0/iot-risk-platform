from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from etl.schema import Base

# SQLite 檔案會建立在專案根目錄：iot_risk.db
DATABASE_URL = "sqlite:///./iot_risk.db"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False},  # SQLite 在多執行緒要這樣設
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def init_db():
    """建立資料表"""
    Base.metadata.create_all(bind=engine)
