"""Database configuration. Submitted values are never logged."""
import re

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from app.core.settings import settings, PROJECT_ROOT

if settings.database_url.startswith('sqlite'):   # the PostgreSQL containers have a read-only file system
    (PROJECT_ROOT / 'var').mkdir(exist_ok=True)
# requirements-runtime.txt installs psycopg2; SQLAlchemy 2.1 would pick psycopg 3 for a plain postgresql:// address.
DATABASE_URL = re.sub(r'^postgres(ql)?://', 'postgresql+psycopg2://', settings.database_url)
engine = create_engine(DATABASE_URL, hide_parameters=True, pool_pre_ping=True,
                       connect_args={'check_same_thread': False} if settings.database_url.startswith('sqlite') else {'connect_timeout': 3})
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)
class Base(DeclarativeBase):
    pass
def get_db_session():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
