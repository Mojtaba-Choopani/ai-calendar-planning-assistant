from sqlalchemy import create_engine

from app.core.config import settings


engine = create_engine(
    settings.get_database_url(),
    pool_pre_ping=True,
)