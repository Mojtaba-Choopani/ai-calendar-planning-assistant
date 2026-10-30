
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    DATABASE_URL: str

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

    model_config = SettingsConfigDict(env_file=".env")


settings = Settings()
