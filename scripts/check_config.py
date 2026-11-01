
from app.core.config import settings


def main() -> None:
    """Check application configuration without exposing secrets."""

    print("Configuration loaded: OK")
    print(f"Application environment: {settings.APP_ENV}")
    print(f"Database URL configured: {bool(settings.DATABASE_URL)}")
    print(
        "JWT secret configured: "
        f"{len(settings.JWT_SECRET_KEY) >= 32}"
    )
    print(
        "OTP secret configured: "
        f"{len(settings.OTP_SECRET_KEY) >= 32}"
    )


if __name__ == "__main__":
    main()
