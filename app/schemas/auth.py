from typing import Any

from pydantic import BaseModel, Field, field_validator


class StaffLoginRequest(BaseModel):
    # Accepts either email or phone number for staff sign-in
    identifier: str = Field(..., min_length=3)
    password: str = Field(..., min_length=1)


class ParentLoginRequest(BaseModel):
    # Accepts either email or phone number for parent/guardian sign-in
    identifier: str = Field(..., min_length=3)
    password: str = Field(..., min_length=1)


class StudentLoginRequest(BaseModel):
    # Accepts Learner ID (e.g., BPAGEA2025-0001) for student sign-in
    identifier: str = Field(..., min_length=3)
    password: str = Field(..., min_length=1)


class TokenPayload(BaseModel):
    access_token: str
    token_type: str = "bearer"


class StaffLoginResponse(TokenPayload):
    # Role and module-level permission structure returned on staff login
    user: dict[str, Any]
    permissions: dict[str, Any] = Field(default_factory=dict)
    must_change_password: bool = False


class ParentLoginResponse(TokenPayload):
    # Parent profile along with linked learners for the parent portal
    parent: dict[str, Any]
    linked_learners: list[dict[str, Any]] = Field(default_factory=list)
    must_change_password: bool = False


class StudentLoginResponse(TokenPayload):
    # Learner profile and class/section context for the learner portal
    learner: dict[str, Any]
    section_class: dict[str, Any] = Field(default_factory=dict)
    must_change_password: bool = False


class SessionMeResponse(BaseModel):
    # Session verification payload returned by GET /auth/me
    account_type: str
    status: str
    must_change_password: bool


class PasswordUpdateRequest(BaseModel):
    # Enforces minimum 8 chars, at least one uppercase letter, and at least one digit
    current_password: str = Field(..., min_length=1)
    new_password: str = Field(..., min_length=8)

    @field_validator("new_password")
    @classmethod
    def validate_password_strength(cls, value: str) -> str:
        # Require at least one uppercase character (A-Z)
        if not any(char.isupper() for char in value):
            raise ValueError("Password must contain at least one uppercase letter")
        # Require at least one numeric character (0-9)
        if not any(char.isdigit() for char in value):
            raise ValueError("Password must contain at least one number")
        return value


class ForgotPasswordIdentifierRequest(BaseModel):
    # Used for staff and parent forgot-password requests via email or phone
    identifier: str = Field(..., min_length=3)


class ForgotPasswordStudentRequest(BaseModel):
    # Used for student forgot-password requests routed to parent/guardian
    learner_id: str = Field(..., min_length=3)


class ResetTokenValidationResponse(BaseModel):
    valid: bool
    detail: str