from sqlalchemy import create_engine, Column, Integer, String, DateTime, Text, func
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
import json
import datetime
from .config import DB_PATH

ENGINE = create_engine(f"sqlite:///{DB_PATH}", connect_args={"check_same_thread": False})
Session = sessionmaker(bind=ENGINE)
Base = declarative_base()

class EnrichmentRecord(Base):
    __tablename__ = "enrichment_records"
    id = Column(Integer, primary_key=True)
    entity = Column(String(255), index=True, nullable=False)  # ip or domain
    entity_type = Column(String(20))
    source = Column(String(100), index=True)  # e.g., crtsh, ipapi, rdap
    response = Column(Text)  # JSON string
    fetched_at = Column(DateTime, default=func.now())

def init_db():
    Base.metadata.create_all(ENGINE)

def get_cached(entity, source, ttl_days=None):
    s = Session()
    try:
        rec = s.query(EnrichmentRecord).filter_by(entity=entity, source=source).order_by(EnrichmentRecord.fetched_at.desc()).first()
        if not rec:
            return None
        if ttl_days is not None:
            cutoff = datetime.datetime.utcnow() - datetime.timedelta(days=ttl_days)
            if rec.fetched_at < cutoff:
                return None
        return json.loads(rec.response)
    finally:
        s.close()

def save_cache(entity, entity_type, source, response_json):
    s = Session()
    try:
        rec = EnrichmentRecord(entity=entity, entity_type=entity_type, source=source, response=json.dumps(response_json))
        s.add(rec)
        s.commit()
    finally:
        s.close()

if __name__ == '__main__':
    print(f"Initializing DB at {DB_PATH}")
    init_db()
    print("Done")
