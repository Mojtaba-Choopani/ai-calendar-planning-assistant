
from fastapi import APIRouter, Depends

from app.api.dependencies import get_current_user
from app.application.dto.user import UserRead
from app.infrastructure.database.models.user import User


router = APIRouter()


@router.get(
    "/me",
    response_model=UserRead,
    summary="Get the current authenticated user",
)
def get_me(
    current_user: User = Depends(get_current_user),
) -> UserRead:
    """Return the profile of the authenticated user."""

    return UserRead(
        id=current_user.id,
        phone_number=current_user.phone_number,
        email=current_user.email,
        first_name=current_user.first_name,
        last_name=current_user.last_name,
        is_active=current_user.is_active,
        is_phone_verified=current_user.is_phone_verified,
        is_email_verified=current_user.is_email_verified,
        created_at=current_user.created_at,
        updated_at=current_user.updated_at,
    )
