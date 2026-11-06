
import os

# Force pytest to use the testing environment.
os.environ["APP_ENV"] = "testing"

import pytest

from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.core.config import settings


# --------------------------------------------------
# Environment safety checks
# --------------------------------------------------

if settings.APP_ENV != "testing":
    raise RuntimeError(
        "Pytest must run with APP_ENV=testing."
    )

if not settings.TEST_DATABASE_URL:
    raise RuntimeError(
        "TEST_DATABASE_URL is required."
    )


# --------------------------------------------------
# Fake SMS Provider
# --------------------------------------------------

class FakeSmsProvider:
    """Fake SMS provider for integration tests."""

    def __init__(self):
        self.sent_messages = []
        self.error = None

    def send(
        self,
        *,
        to: str,
        message: str,
    ) -> None:
        self.sent_messages.append(
            {
                "to": to,
                "message": message,
            }
        )

        if self.error is not None:
            raise self.error


# --------------------------------------------------
# PostgreSQL test engine
# --------------------------------------------------

@pytest.fixture(scope="session")
def test_engine():
    """Provide a verified PostgreSQL test engine."""

    from app.infrastructure.database.database import engine

    expected_database = make_url(
        settings.TEST_DATABASE_URL
    ).database

    if engine.url.database != expected_database:
        raise RuntimeError(
            "SQLAlchemy engine is not configured "
            "for the test database."
        )

    with engine.connect() as connection:
        actual_database = connection.execute(
            text("SELECT current_database()")
        ).scalar_one()

        if actual_database != expected_database:
            raise RuntimeError(
                "Connected database does not match "
                "TEST_DATABASE_URL."
            )

    yield engine

    engine.dispose()


# --------------------------------------------------
# Database session fixture
# --------------------------------------------------

@pytest.fixture
def db_session(test_engine):
    """
    Provide an isolated database session.

    Application-level commits use SAVEPOINTs.
    The outer transaction is rolled back after each test.
    """

    connection = test_engine.connect()
    outer_transaction = connection.begin()

    session = Session(
        bind=connection,
        autoflush=False,
        expire_on_commit=False,
        join_transaction_mode="create_savepoint",
    )

    try:
        yield session

    finally:
        session.close()

        if outer_transaction.is_active:
            outer_transaction.rollback()

        connection.close()


# --------------------------------------------------
# Fake SMS fixture
# --------------------------------------------------

@pytest.fixture
def fake_sms_provider():
    """Provide an isolated fake SMS provider."""

    return FakeSmsProvider()


# --------------------------------------------------
# FastAPI test client
# --------------------------------------------------

@pytest.fixture
def api_client(db_session, fake_sms_provider):
    """
    Provide a FastAPI client connected to the isolated
    PostgreSQL test session and fake SMS provider.
    """

    from fastapi.testclient import TestClient

    from app.main import app

    from app.infrastructure.database.dependency import get_db

    from app.infrastructure.notification.sms.factory import (
        get_sms_provider,
    )

    def override_get_db():
        yield db_session

    def override_get_sms_provider():
        return fake_sms_provider

    # Preserve any dependency overrides already registered.
    original_overrides = app.dependency_overrides.copy()

    app.dependency_overrides[get_db] = override_get_db

    app.dependency_overrides[get_sms_provider] = (
        override_get_sms_provider
    )

    try:
        with TestClient(
            app,
            client=("192.0.2.10", 50000),
        ) as client:
            yield client

    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(original_overrides)