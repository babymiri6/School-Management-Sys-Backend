from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

from app.core.config import settings

# create_engine sets up the connection pool to whatever database DATABASE_URL points to
engine = create_engine(settings.DATABASE_URL, pool_pre_ping=True)

# SessionLocal produces a new database session per request
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# Base class that all ORM models will inherit from
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()