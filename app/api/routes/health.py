
from fastapi import APIRouter, HTTPException, status
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.infrastructure.database.database import engine


router = APIRouter()


@router.get("", summary="API health check")
def health_check() -> dict[str, str]:
    """Check whether the API process is running."""
    return {"status": "ok"}


@router.get("/ready", summary="Database readiness check")
def readiness_check() -> dict[str, str]:
    """Check whether the application can connect to PostgreSQL."""
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))

    except SQLAlchemyError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is unavailable",
        ) from None

    return {
        "status": "ok",
        "database": "ok",
    }
