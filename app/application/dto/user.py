
from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class UserRead(BaseModel):
    """DTO for returning user information through the API."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    phone_number: str
    email: str | None = None

    first_name: str | None = None
    last_name: str | None = None

    is_active: bool | None = None
    is_phone_verified: bool | None = None
    is_email_verified: bool | None = None

    created_at: datetime | None = None
    updated_at: datetime | None = None
