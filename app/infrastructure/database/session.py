from sqlalchemy.orm import sessionmaker

from app.infrastructure.database.database import engine


SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)