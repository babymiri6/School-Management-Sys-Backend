from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

from app.core.config import settings

# Create the SQLAlchemy engine targeting PostgreSQL using DATABASE_URL
engine = create_engine(
    settings.DATABASE_URL,
    pool_pre_ping=True,  # Verify connections are alive before using them from the pool
)

# Session factory that produces an isolated database session per incoming request
SessionLocal = sessionmaker(
    autocommit=False,  # Require explicit db.commit() so partial writes don't leak
    autoflush=False,   # Avoid premature SQL flushes before validation/business checks
    bind=engine,
)

# Declarative base class that all PostgreSQL table models inherit from
Base = declarative_base()


def get_db():
    """Yield a database session per request and ensure it closes when done."""
    # Open a new session for the current request lifecycle
    db = SessionLocal()
    try:
        # Hand the session to the route or service dependency
        yield db
    finally:
        # Always release the connection back to the PostgreSQL pool after the request finishes
        db.close()