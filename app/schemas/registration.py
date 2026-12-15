from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class StaffDepartment(str, Enum):
    """Allowed departments in the staff registration wizard."""

    # Core staff departments supported by the registration flow
    TEACHING = "Teaching"
    ADMIN = "Admin"
    MANAGEMENT = "Management"
    SUPPORT = "Support"


class StaffRole(str, Enum):
    """Allowed staff roles across departments in the registration wizard."""

    # Leadership and administrative roles
    DIRECTOR = "Director"
    SUPER_ADMIN = "Super Admin"
    PROPRIETOR = "Proprietor"
    HEAD_TEACHER = "Head Teacher"
    GENERAL_MANAGER = "General Manager"
    ACADEMIC_CONSULTANT = "Academic Consultant"

    # Section heads and administrators
    HEAD_OF_PRE_SCHOOL = "Head of Pre-School"
    HEAD_OF_PRIMARY = "Head of Primary"
    HEAD_OF_JHS = "Head of JHS"
    PRE_SCHOOL_ADMIN = "Pre-School Admin"
    PRIMARY_AND_JHS_ADMIN = "Primary & JHS Admin"

    # Finance, IT, teaching, and support roles
    FINANCE_OFFICER = "Finance Officer"
    IT_HEAD = "IT Head"
    TEACHER = "Teacher"
    SUPPORT_STAFF = "Support Staff"


class StaffRegisterRequest(BaseModel):
    """Payload for multi-step staff account creation."""

    # Personal details collected in the wizard
    full_name: str = Field(..., min_length=2, max_length=150)
    email: EmailStr
    phone: str = Field(..., min_length=7, max_length=40)
    password: str = Field(..., min_length=8)

    # Enum fields automatically validate values and document allowed choices in OpenAPI/Swagger
    department: StaffDepartment
    role: StaffRole

    # Employment and bank details
    employment_details: dict[str, Any] = Field(default_factory=dict)
    bank_details: dict[str, Any] = Field(default_factory=dict)

    # Uploaded document references and optional profile photo
    documents: list[str] = Field(default_factory=list)
    profile_photo: str | None = None


class LearnerWizardItem(BaseModel):
    """Represents Step 3 of parent registration: linking an existing learner or adding a new one."""

    # Choose whether to link an existing learner by admission number or register a new learner
    mode: Literal["link_existing", "register_new"]
    admission_number: str | None = Field(default=None, max_length=60)
    new_learner_data: dict[str, Any] | None = None


class ParentRegisterRequest(BaseModel):
    """Payload for 4-step parent/guardian account creation wizard."""

    # Step 1: Parent personal information
    full_name: str = Field(..., min_length=2, max_length=150)
    email: EmailStr
    phone: str = Field(..., min_length=7, max_length=40)
    password: str = Field(..., min_length=8)

    # Step 2: Emergency contact details
    emergency_contact: dict[str, Any] = Field(default_factory=dict)

    # Step 3: One or more learners to link by admission number or register as new
    learners: list[LearnerWizardItem] = Field(default_factory=list)

    # Step 4: Profile photo URL or file reference
    profile_photo: str | None = None


class StudentRegisterRequest(BaseModel):
    """Payload for creating a student/learner account with Learner ID and initial password."""

    # Unique Learner ID used for student portal sign-in (e.g., BPAGEA2025-0001)
    learner_id: str = Field(..., min_length=3, max_length=60)
    full_name: str = Field(..., min_length=2, max_length=150)

    # Optional explicit password; when omitted, initial password defaults to learner_id
    password: str | None = Field(default=None, min_length=6)

    # Class, section, and optional school section theme ("pre_school", "primary", "jhs")
    class_name: str = Field(..., min_length=1, max_length=100)
    section: str | None = Field(default=None, max_length=60)
    section_theme: str | None = Field(default=None, max_length=30)

    # Optional parent account ID to link immediately and optional profile photo
    parent_id: int | None = None
    profile_photo: str | None = None

    # Initial account status defaults to pending_approval unless explicitly set
    status: str = Field(default="pending_approval", max_length=30)


class RegistrationCreatedResponse(BaseModel):
    """Standard response returned when a staff or parent account is created."""

    id: int
    account_type: Literal["staff", "parent"]
    full_name: str
    email: str
    phone: str
    status: str
    message: str


class StudentCreatedResponse(BaseModel):
    """Response returned when a student account is created by authorized staff."""

    id: int
    account_type: Literal["student"] = "student"
    learner_id: str
    full_name: str
    class_name: str
    section: str | None = None
    section_theme: str | None = None
    parent_id: int | None = None
    status: str
    must_change_password: bool
    initial_password: str
    message: str


class AccountStatusResponse(BaseModel):
    """Response returned by GET /auth/register/check-status."""

    identifier: str
    account_type: Literal["staff", "parent"]
    status: str


class RegisteredUserSummary(BaseModel):
    """Summary of a registered staff or parent account (excludes password hash)."""

    id: int
    account_type: Literal["staff", "parent"]
    full_name: str
    email: str
    phone: str
    department: str | None = None
    role: str | None = None
    status: str


class PortalLoginRequest(BaseModel):
    """Request body shared across staff, parent, and student portal login endpoints."""

    # Email or phone for staff/parent; Learner ID (e.g., BPAGEA2025-0001) for student
    identifier: str = Field(..., min_length=1)
    password: str = Field(..., min_length=1)


class StaffUserPayload(BaseModel):
    """Authenticated staff profile returned in the staff login response."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    full_name: str
    email: str
    phone: str
    department: str
    role: str
    status: str
    profile_photo: str | None = None
    employment_details: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class StaffLoginResponse(BaseModel):
    """Response payload for POST /auth/login/staff."""

    access_token: str
    token_type: str = "bearer"
    portal: str = "staff"
    must_change_password: bool
    user: StaffUserPayload
    permissions: list[str] = Field(default_factory=list)


class ParentUserPayload(BaseModel):
    """Authenticated parent/guardian profile returned in the parent login response."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    full_name: str
    email: str
    phone: str
    status: str
    profile_photo: str | None = None
    emergency_contact: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class LinkedLearnerPayload(BaseModel):
    """Linked learner item returned inside the parent login response."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    learner_id: str
    full_name: str
    class_name: str
    section: str | None = None
    section_theme: str | None = None
    status: str
    profile_photo: str | None = None


class ParentLoginResponse(BaseModel):
    """Response payload for POST /auth/login/parent."""

    access_token: str
    token_type: str = "bearer"
    portal: str = "parent"
    must_change_password: bool
    user: ParentUserPayload
    learners: list[LinkedLearnerPayload] = Field(default_factory=list)


class StudentLearnerPayload(BaseModel):
    """Authenticated student profile and class/section info for the student login response."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    learner_id: str
    full_name: str
    class_name: str
    section: str | None = None
    section_theme: str | None = None
    status: str
    profile_photo: str | None = None
    parent_id: int | None = None
    created_at: datetime


class StudentLoginResponse(BaseModel):
    """Response payload for POST /auth/login/student."""

    access_token: str
    token_type: str = "bearer"
    portal: str = "student"
    must_change_password: bool
    learner: StudentLearnerPayload
