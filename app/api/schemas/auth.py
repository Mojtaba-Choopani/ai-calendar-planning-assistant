
from pydantic import BaseModel, ConfigDict, Field


class OtpRequest(BaseModel):
    """Input schema for requesting a phone verification code."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )

    phone_number: str = Field(
        min_length=8,
        max_length=32,
        description="Phone number in international format.",
        examples=["+989120000000"],
    )


class OtpRequestResponse(BaseModel):
    """Generic response for an OTP request."""

    message: str


class OtpVerifyRequest(BaseModel):
    """Input schema for verifying a phone OTP."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )

    phone_number: str = Field(
        min_length=8,
        max_length=32,
        description="Phone number in international format.",
        examples=["+989120000000"],
    )

    code: str = Field(
        min_length=6,
        max_length=6,
        pattern=r"^[0-9]{6}$",
        description="The six-digit verification code.",
        examples=["123456"],
    )


class OtpVerifyResponse(BaseModel):
    """Response schema for successful OTP verification."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    is_new_user: bool


from pydantic import Field


class RefreshTokenRequest(BaseModel):
    """Input schema for refreshing an authentication session."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )

    refresh_token: str = Field(
        min_length=32,
        max_length=512,
        description="The current refresh token.",
    )


class RefreshTokenResponse(BaseModel):
    """Response returned after successful token rotation."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class LogoutResponse(BaseModel):
    """Response returned after logout."""

    message: str
