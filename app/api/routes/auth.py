from sqlalchemy.orm import Session
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials

from app.api.schemas.auth import (
    OtpRequest,
    OtpRequestResponse,
    OtpVerifyRequest,
    OtpVerifyResponse,
    RefreshTokenRequest,
    RefreshTokenResponse,
    LogoutResponse,
)
from app.application.services.auth_service import (
    AccountDisabledError,
    AuthService,
    InvalidOtpError,
)
from app.application.services.otp_service import (
    InvalidPhoneNumberError,
    OtpDeliveryFailedError,
    OtpRequestThrottledError,
    OtpService,
    InvalidClientIPAddressError,
)
from app.infrastructure.database.dependency import get_db
from app.infrastructure.notification.sms.factory import get_sms_provider
from app.application.ports.sms_provider import SmsProvider
from app.infrastructure.database.models.user import User


from uuid import UUID

from app.api.dependencies import bearer_scheme, get_current_user

from app.application.services.session_service import (
    SessionService,
    InvalidRefreshTokenError,
    InvalidSessionError,
)

from app.core.tokens import (
    decode_access_token,
    TokenValidationError,
)

router = APIRouter()

@router.post(
    "/otp/request",
    response_model=OtpRequestResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Request a phone verification code",
)

def request_otp(
    payload: OtpRequest,
    request: Request,
    db: Session = Depends(get_db),
    sms_provider: SmsProvider = Depends(get_sms_provider),
) -> OtpRequestResponse:
    """Request an OTP for phone registration or login."""

    if request.client is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Unable to determine client address.",
        )

    client_ip = request.client.host
    service = OtpService(
        db=db,
        sms_provider=sms_provider,
    )

    try:
        service.request_code(
            payload.phone_number,
            client_ip=client_ip,
        )

    except InvalidPhoneNumberError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from None

    except OtpRequestThrottledError:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many verification-code requests. Try again later.",
        ) from None

    except OtpDeliveryFailedError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Verification code could not be sent. Try again later.",
        ) from None
    except InvalidClientIPAddressError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Unable to determine client address.",
        ) from None

    return OtpRequestResponse(
        message="If the request is eligible, a verification code will be sent."
    )

@router.post(
    "/otp/verify",
    response_model=OtpVerifyResponse,
    status_code=status.HTTP_200_OK,
    summary="Verify a phone code and authenticate",
)
def verify_otp(
    payload: OtpVerifyRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> OtpVerifyResponse:
    """Verify a phone code and register or authenticate the user."""

    client_ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")

    service = AuthService(db)

    try:
        result = service.verify_and_login(
            phone_number=payload.phone_number,
            code=payload.code,
            ip_address=client_ip,
            user_agent=user_agent,
        )

    except InvalidPhoneNumberError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from None

    except InvalidOtpError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired verification code.",
        ) from None

    except AccountDisabledError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This account cannot sign in.",
        ) from None

    return OtpVerifyResponse(
        access_token=result.access_token,
        refresh_token=result.refresh_token,
        token_type="bearer",
        expires_in=result.expires_in,
        is_new_user=result.is_new_user,
    )


@router.post(
    "/refresh",
    response_model=RefreshTokenResponse,
    status_code=status.HTTP_200_OK,
    summary="Refresh authentication tokens",
    responses={
        401: {"description": "Invalid, expired, or revoked refresh token."}
    },
)
def refresh_tokens(
    payload: RefreshTokenRequest,
    db: Session = Depends(get_db),
) -> RefreshTokenResponse:
    """Rotate the refresh token and issue a new access token."""

    try:
        issued = SessionService(db).refresh_session(
            refresh_token=payload.refresh_token,
        )
    except InvalidRefreshTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token.",
        ) from None

    return RefreshTokenResponse(
        access_token=issued.access_token,
        refresh_token=issued.refresh_token,
        token_type="bearer",
        expires_in=issued.expires_in,
    )


@router.post(
    "/logout",
    response_model=LogoutResponse,
    status_code=status.HTTP_200_OK,
    summary="Log out the current session",
    responses={
        401: {"description": "Invalid or expired access token."}
    },
)
def logout(
    credentials: HTTPAuthorizationCredentials | None = Depends(
        bearer_scheme
    ),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> LogoutResponse:
    """Revoke the current authenticated session."""

    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        claims = decode_access_token(credentials.credentials)
        session_id = UUID(claims["sid"])
    except (TokenValidationError, ValueError, KeyError, TypeError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None

    try:
        SessionService(db).revoke_session(
            user_id=current_user.id,
            session_id=session_id,
        )
    except InvalidSessionError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session.",
        ) from None

    return LogoutResponse(
        message="Successfully logged out."
    )