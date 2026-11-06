
from typing import Literal, Self
from urllib.parse import unquote, urlsplit

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import SecretStr

class Settings(BaseSettings):
    DATABASE_URL: str
    TEST_DATABASE_URL: str | None = None

    APP_ENV: Literal[
        "development",
        "testing",
        "production",
    ] = "development"

    SMS_PROVIDER: str = "console"

    # OTP security
    OTP_SECRET_KEY: str = Field(min_length=32)

    OTP_TTL_SECONDS: int = Field(
        default=300,
        gt=0,
        le=900,
    )
    OTP_RESEND_COOLDOWN_SECONDS: int = Field(
        default=60,
        ge=30,
        le=300,
    )
    OTP_MAX_REQUESTS_PER_WINDOW: int = Field(
        default=3,
        ge=1,
        le=10,
    )
    OTP_REQUEST_WINDOW_SECONDS: int = Field(
        default=900,
        ge=60,
    )
    OTP_MAX_ATTEMPTS: int = Field(
        default=5,
        ge=1,
        le=10,
    )
    # IP-based rate limiting
    RATE_LIMIT_HASH_SECRET: SecretStr = Field(
        min_length=32,
    )

    OTP_IP_MAX_REQUESTS_PER_WINDOW: int = Field(
        default=20,
        ge=1,
        le=500,
    )

    OTP_IP_REQUEST_WINDOW_SECONDS: int = Field(
        default=900,
        ge=60,
    )

    OTP_IP_LOCK_TIMEOUT_MS: int = Field(
        default=2000,
        ge=100,
        le=10000,
    )

    # Access-token security
    JWT_SECRET_KEY: str = Field(min_length=32)
    JWT_ALGORITHM: Literal["HS256"] = "HS256"

    JWT_ISSUER: str = "ai-calendar-planning-assistant"
    JWT_AUDIENCE: str = "ai-calendar-planning-assistant-api"

    ACCESS_TOKEN_EXPIRE_SECONDS: int = Field(
        default=900,
        gt=0,
    )
    REFRESH_TOKEN_EXPIRE_SECONDS: int = Field(
        default=2592000,
        gt=0,
    )

    @model_validator(mode="after")
    def validate_test_database(self) -> Self:
        """Prevent testing from using the development database."""

        if self.APP_ENV != "testing":
            return self

        if not self.TEST_DATABASE_URL:
            raise ValueError(
                "TEST_DATABASE_URL must be configured "
                "when APP_ENV is testing."
            )

        try:
            development_parts = urlsplit(self.DATABASE_URL)
            test_parts = urlsplit(self.TEST_DATABASE_URL)

            development_database = unquote(
                development_parts.path.lstrip("/")
            )
            test_database = unquote(
                test_parts.path.lstrip("/")
            )

        except ValueError:
            raise ValueError(
                "Invalid database URL configuration."
            ) from None

        if not test_parts.scheme.startswith("postgresql"):
            raise ValueError(
                "TEST_DATABASE_URL must use PostgreSQL."
            )

        if not test_parts.hostname or not test_database:
            raise ValueError(
                "Invalid TEST_DATABASE_URL."
            )

        if not test_database.endswith("_test"):
            raise ValueError(
                "Test database name must end with '_test'."
            )

        if test_database == development_database:
            raise ValueError(
                "Test database must be different "
                "from development database."
            )

        return self

    def get_database_url(self) -> str:
        """Return the database URL for the active environment."""

        if self.APP_ENV == "testing":
            if not self.TEST_DATABASE_URL:
                raise RuntimeError(
                    "TEST_DATABASE_URL is not configured."
                )

            return self.TEST_DATABASE_URL

        return self.DATABASE_URL

    model_config = SettingsConfigDict(
        env_file=".env",
    )


settings = Settings()
