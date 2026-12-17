from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.permissions import get_permissions_for_role, has_permission
from app.core.security import (
    API_KEY,
    PASSWORD_RESET_COOLDOWN_SECONDS,
    PASSWORD_RESET_EXPIRE_MINUTES,
    create_access_token,
    decode_access_token,
    generate_reset_token,
    hash_password,
    hash_token,
    validate_strong_password,
    verify_password,
)
from app.models.account import (
    ParentAccount,
    ParentLearnerSubmission,
    PasswordResetToken,
    RevokedToken,
    StaffAccount,
    StudentAccount,
)
from app.schemas.registration import (
    AccountStatusResponse,
    CurrentSessionResponse,
    ForgotPasswordRequest,
    ForgotPasswordResponse,
    LinkedLearnerPayload,
    LogoutResponse,
    ParentLoginResponse,
    ParentRegisterRequest,
    ParentUserPayload,
    PasswordUpdateRequest,
    PasswordUpdateResponse,
    PortalLoginRequest,
    RegisteredUserSummary,
    RegistrationCreatedResponse,
    ResetTokenValidationResponse,
    StaffLoginResponse,
    StaffRegisterRequest,
    StaffUserPayload,
    StudentCreatedResponse,
    StudentLearnerPayload,
    StudentLoginResponse,
    StudentRegisterRequest,
    ApprovalDecisionRequest,
    ApprovalDecisionResponse,
    PendingApprovalsResponse,
    PendingSubmissionItem,

)

# Group registration and status endpoints under /auth/register
router = APIRouter(prefix="/auth/register", tags=["Registration & Status"])

# Group portal login endpoints under /auth/login so /auth/register routes remain untouched
login_router = APIRouter(prefix="/auth/login", tags=["Portal Login"])

# Group session verification, logout, and password management endpoints under /auth
auth_router = APIRouter(prefix="/auth", tags=["Session & Password Management"])

# Group public reset token validation route at /resetpassword
reset_router = APIRouter(tags=["Session & Password Management"])

# HTTP Bearer scheme so Swagger UI exposes an Authorize button for JWT tokens
bearer_scheme = HTTPBearer(auto_error=False)

# API key header scheme so Swagger UI also shows an x-api-key field in Authorize
api_key_scheme = APIKeyHeader(name="x-api-key", auto_error=False)

# Exact HTTP 403 status messages required for non-approved accounts on login
NON_APPROVED_STATUS_MESSAGES: dict[str, str] = {
    "pending_approval": "Account awaiting approval",
    "suspended": "Account suspended",
    "rejected": "Registration not approved",
    "deactivated": "Account deactivated",
}


def _normalize_portal(portal: str) -> Literal["staff", "parent", "student"]:
    """Normalize portal aliases ('user' -> 'staff') into canonical portal names."""
    normalized = portal.strip().lower()
    if normalized in ("staff", "user"):
        return "staff"
    if normalized == "parent":
        return "parent"
    if normalized == "student":
        return "student"
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Unknown portal '{portal}'",
    )


def _load_account_by_portal(
    db: Session,
    portal: Literal["staff", "parent", "student"],
    account_id: int,
):
    """Fetch the ORM record corresponding to the portal and account ID."""
    if portal == "staff":
        return db.query(StaffAccount).filter(StaffAccount.id == account_id).first()
    if portal == "parent":
        return db.query(ParentAccount).filter(ParentAccount.id == account_id).first()
    return db.query(StudentAccount).filter(StudentAccount.id == account_id).first()


def _verify_api_key_header(x_api_key: str | None) -> None:
    """Validate x-api-key header when API_KEY is configured in the environment."""
    # If API_KEY is configured in .env, require an exact match; otherwise accept any non-empty key if provided
    if API_KEY:
        if not x_api_key or x_api_key != API_KEY:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing x-api-key header",
            )


def get_current_session(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    x_api_key: str | None = Depends(api_key_scheme),
    db: Session = Depends(get_db),
) -> tuple[Literal["staff", "parent", "student"], StaffAccount | ParentAccount | StudentAccount, str, dict]:
    """Decode Bearer JWT, check token revocation and x-api-key, and load the active account."""
    _verify_api_key_header(x_api_key)

    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid authorization credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

    raw_token = credentials.credentials
    payload = decode_access_token(raw_token)

    # Reject tokens that were revoked via POST /auth/logout
    token_digest = hash_token(raw_token)
    revoked = db.query(RevokedToken).filter(RevokedToken.token_hash == token_digest).first()
    if revoked:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has been revoked",
            headers={"WWW-Authenticate": "Bearer"},
        )

    portal = _normalize_portal(str(payload.get("portal", "")))

    try:
        account_id = int(payload["sub"])
    except (KeyError, TypeError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token subject",
            headers={"WWW-Authenticate": "Bearer"},
        )

    account = _load_account_by_portal(db, portal, account_id)
    if not account:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account not found",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return portal, account, raw_token, payload


def require_student_creation_permission(
    session_data: tuple[Literal["staff", "parent", "student"], StaffAccount | ParentAccount | StudentAccount, str, dict] = Depends(
        get_current_session
    ),
) -> StaffAccount:
    """Verify the caller is an approved staff member permitted to create student accounts."""
    portal, account, _, _ = session_data

    # Restrict student account creation to tokens issued for the staff portal
    if portal != "staff" or not isinstance(account, StaffAccount):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only staff accounts can create student accounts",
        )

    if (account.status or "").strip().lower() != "approved":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Staff account cannot perform this action while status is '{account.status}'",
        )

    # Verify the staff member's role includes the create_student_accounts permission
    if not has_permission(account.role, "create_student_accounts"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role '{account.role}' does not have permission to create student accounts",
        )

    return account


def create_student_account_record(
    db: Session,
    *,
    learner_id: str,
    full_name: str,
    class_name: str,
    password: str | None = None,
    section: str | None = None,
    section_theme: str | None = None,
    parent_id: int | None = None,
    profile_photo: str | None = None,
    status_value: str = "pending_approval",
    must_change_password: bool = True,
) -> tuple[StudentAccount, str]:
    """Create and persist a StudentAccount; initial password defaults to learner_id."""
    # Normalize Learner ID to uppercase without surrounding spaces for consistent lookups
    normalized_learner_id = learner_id.strip().upper()

    # Reject duplicate Learner IDs so student portal identifiers stay unique
    existing_student = (
        db.query(StudentAccount)
        .filter(StudentAccount.learner_id == normalized_learner_id)
        .first()
    )
    if existing_student:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A student account with this learner ID already exists",
        )

    # Confirm the linked parent account exists if parent_id is provided
    if parent_id is not None:
        parent = db.query(ParentAccount).filter(ParentAccount.id == parent_id).first()
        if not parent:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Referenced parent account does not exist",
            )

    # Default initial password to the normalized Learner ID when no explicit password is passed
    initial_password = password if password else normalized_learner_id

    # Build the StudentAccount record with a bcrypt-hashed password and forced first-login change
    new_student = StudentAccount(
        learner_id=normalized_learner_id,
        full_name=full_name.strip(),
        password_hash=hash_password(initial_password),
        class_name=class_name.strip(),
        section=section.strip() if section else None,
        section_theme=section_theme.strip().lower() if section_theme else None,
        profile_photo=profile_photo,
        parent_id=parent_id,
        status=status_value,
        must_change_password=must_change_password,
    )

    # Persist the student record to PostgreSQL
    db.add(new_student)
    db.commit()
    db.refresh(new_student)

    return new_student, initial_password


@router.post(
    "/staff",
    response_model=RegistrationCreatedResponse,
    status_code=status.HTTP_201_CREATED,
)
def register_staff(payload: StaffRegisterRequest, db: Session = Depends(get_db)):
    """Create a new staff account in pending_approval state from wizard data."""
    # Check email independently so the user knows if the email address is already in use
    existing_email = db.query(StaffAccount).filter(StaffAccount.email == payload.email).first()
    if existing_email:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A staff account with this email already exists",
        )

    # Check phone independently so the user knows if the phone number is already in use
    existing_phone = db.query(StaffAccount).filter(StaffAccount.phone == payload.phone).first()
    if existing_phone:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A staff account with this phone number already exists",
        )

    # Build the StaffAccount record with a bcrypt-hashed password and pending_approval status
    new_staff = StaffAccount(
        full_name=payload.full_name,
        email=payload.email,
        phone=payload.phone,
        password_hash=hash_password(payload.password),
        department=payload.department.value,
        role=payload.role.value,
        employment_details=payload.employment_details,
        bank_details=payload.bank_details,
        documents=payload.documents,
        profile_photo=payload.profile_photo,
        status="pending_approval",
        must_change_password=False,
    )

    # Persist the new staff account to PostgreSQL
    db.add(new_staff)
    db.commit()
    db.refresh(new_staff)

    return RegistrationCreatedResponse(
        id=new_staff.id,
        account_type="staff",
        full_name=new_staff.full_name,
        email=new_staff.email,
        phone=new_staff.phone,
        status=new_staff.status,
        message="Staff registration submitted and awaiting approval",
    )


@router.post(
    "/parent",
    response_model=RegistrationCreatedResponse,
    status_code=status.HTTP_201_CREATED,
)
def register_parent(payload: ParentRegisterRequest, db: Session = Depends(get_db)):
    """Create a new parent account from the 4-step wizard and attach learner requests."""
    # Check email independently for parent registrations
    existing_email = db.query(ParentAccount).filter(ParentAccount.email == payload.email).first()
    if existing_email:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A parent account with this email already exists",
        )

    # Check phone independently for parent registrations
    existing_phone = db.query(ParentAccount).filter(ParentAccount.phone == payload.phone).first()
    if existing_phone:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A parent account with this phone number already exists",
        )

    # Create the parent record with status set to pending_approval
    new_parent = ParentAccount(
        full_name=payload.full_name,
        email=payload.email,
        phone=payload.phone,
        password_hash=hash_password(payload.password),
        emergency_contact=payload.emergency_contact,
        profile_photo=payload.profile_photo,
        status="pending_approval",
        must_change_password=False,
    )

    # Attach each learner item from Step 3 (either linking by admission number or registering new)
    for item in payload.learners:
        # Validate that linking mode includes an admission number
        if item.mode == "link_existing" and not item.admission_number:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="admission_number is required when mode is 'link_existing'",
            )
        # Validate that new learner registration includes learner data
        if item.mode == "register_new" and not item.new_learner_data:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="new_learner_data is required when mode is 'register_new'",
            )

        submission = ParentLearnerSubmission(
            mode=item.mode,
            admission_number=item.admission_number,
            new_learner_data=item.new_learner_data,
            link_status="pending_approval",
        )
        new_parent.learner_submissions.append(submission)

    # Save parent and child submissions together in one transaction
    db.add(new_parent)
    db.commit()
    db.refresh(new_parent)

    return RegistrationCreatedResponse(
        id=new_parent.id,
        account_type="parent",
        full_name=new_parent.full_name,
        email=new_parent.email,
        phone=new_parent.phone,
        status=new_parent.status,
        message="Parent registration submitted and awaiting approval",
    )


@router.post(
    "/student",
    response_model=StudentCreatedResponse,
    status_code=status.HTTP_201_CREATED,
)
def register_student(
    payload: StudentRegisterRequest,
    db: Session = Depends(get_db),
    _current_staff: StaffAccount = Depends(require_student_creation_permission),
):
    """Create a student account on the school/admin side with permission enforcement."""
    # Delegate creation to the shared helper so approval workflows can reuse it later
    new_student, initial_password = create_student_account_record(
        db,
        learner_id=payload.learner_id,
        full_name=payload.full_name,
        class_name=payload.class_name,
        password=payload.password,
        section=payload.section,
        section_theme=payload.section_theme,
        parent_id=payload.parent_id,
        profile_photo=payload.profile_photo,
        status_value=payload.status,
        must_change_password=True,
    )

    return StudentCreatedResponse(
        id=new_student.id,
        account_type="student",
        learner_id=new_student.learner_id,
        full_name=new_student.full_name,
        class_name=new_student.class_name,
        section=new_student.section,
        section_theme=new_student.section_theme,
        parent_id=new_student.parent_id,
        status=new_student.status,
        must_change_password=new_student.must_change_password,
        initial_password=initial_password,
        message="Student account created; initial password matches Learner ID and must be changed on first login",
    )


@router.get("/check-status", response_model=AccountStatusResponse)
def check_registration_status(
    identifier: str = Query(..., min_length=3, description="Email or phone used at registration"),
    db: Session = Depends(get_db),
):
    """Look up account status by email or phone across registered staff and parent accounts."""
    # Check staff accounts by email first, then by phone
    staff = db.query(StaffAccount).filter(StaffAccount.email == identifier).first()
    if not staff:
        staff = db.query(StaffAccount).filter(StaffAccount.phone == identifier).first()
    if staff:
        return AccountStatusResponse(
            identifier=identifier,
            account_type="staff",
            status=staff.status,
        )

    # Check parent accounts by email first, then by phone
    parent = db.query(ParentAccount).filter(ParentAccount.email == identifier).first()
    if not parent:
        parent = db.query(ParentAccount).filter(ParentAccount.phone == identifier).first()
    if parent:
        return AccountStatusResponse(
            identifier=identifier,
            account_type="parent",
            status=parent.status,
        )

    # Return 404 when no registration matches the provided identifier
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail="No account found for the provided email or phone",
    )


@router.get("/users", response_model=list[RegisteredUserSummary])
def get_all_users(
    account_type: Literal["staff", "parent"] | None = Query(
        default=None,
        description="Optional filter by account type ('staff' or 'parent'); returns all if omitted",
    ),
    db: Session = Depends(get_db),
):
    """Fetch registered staff and parent accounts from PostgreSQL."""
    results: list[RegisteredUserSummary] = []

    # Fetch staff accounts unless caller specifically requested only parents
    if account_type in (None, "staff"):
        staff_records = db.query(StaffAccount).order_by(StaffAccount.id.asc()).all()
        for staff in staff_records:
            results.append(
                RegisteredUserSummary(
                    id=staff.id,
                    account_type="staff",
                    full_name=staff.full_name,
                    email=staff.email,
                    phone=staff.phone,
                    department=staff.department,
                    role=staff.role,
                    status=staff.status,
                )
            )

    # Fetch parent accounts unless caller specifically requested only staff
    if account_type in (None, "parent"):
        parent_records = db.query(ParentAccount).order_by(ParentAccount.id.asc()).all()
        for parent in parent_records:
            results.append(
                RegisteredUserSummary(
                    id=parent.id,
                    account_type="parent",
                    full_name=parent.full_name,
                    email=parent.email,
                    phone=parent.phone,
                    department=None,
                    role=None,
                    status=parent.status,
                )
            )

    return results


def _verify_login_account(account, plain_password: str, password_attr: str = "password_hash") -> None:
    """Validate credentials first, then enforce account approval status before issuing a JWT."""
    # Look up the stored password hash dynamically so StudentAccount can also use password_hash
    stored_hash = getattr(account, password_attr, None)

    # Return a generic 401 when the account does not exist or the password does not match
    if not account or not verify_password(plain_password, stored_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    # Block login with the exact status message when account is not approved
    normalized_status = (account.status or "").strip().lower()
    if normalized_status != "approved":
        detail_message = NON_APPROVED_STATUS_MESSAGES.get(
            normalized_status,
            f"Account cannot sign in while status is '{account.status}'",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=detail_message,
        )


@login_router.post("/staff", response_model=StaffLoginResponse)
def login_staff(payload: PortalLoginRequest, db: Session = Depends(get_db)):
    """Authenticate a staff member by email or phone and return JWT, profile, and role permissions."""
    # Allow login using either email or phone number
    staff = (
        db.query(StaffAccount)
        .filter((StaffAccount.email == payload.identifier) | (StaffAccount.phone == payload.identifier))
        .first()
    )

    # Verify password and confirm account approval status
    _verify_login_account(staff, payload.password)

    # Resolve the staff member's 15-role permission list
    permissions = get_permissions_for_role(staff.role)

    # Issue a JWT scoped to the staff portal with role and permissions claims
    access_token = create_access_token(
        subject=staff.id,
        portal="staff",
        extra_claims={
            "role": staff.role,
            "department": staff.department,
            "permissions": permissions,
        },
    )

    return StaffLoginResponse(
        access_token=access_token,
        token_type="bearer",
        portal="staff",
        must_change_password=staff.must_change_password,
        user=StaffUserPayload.model_validate(staff),
        permissions=permissions,
    )


@login_router.post("/parent", response_model=ParentLoginResponse)
def login_parent(payload: PortalLoginRequest, db: Session = Depends(get_db)):
    """Authenticate a parent/guardian by email or phone and return JWT, profile, and linked learners."""
    # Allow login using either email or phone number
    parent = (
        db.query(ParentAccount)
        .filter((ParentAccount.email == payload.identifier) | (ParentAccount.phone == payload.identifier))
        .first()
    )

    # Verify password and confirm account approval status
    _verify_login_account(parent, payload.password)

    # Issue a JWT scoped to the parent portal
    access_token = create_access_token(
        subject=parent.id,
        portal="parent",
    )

    # Serialize any linked student accounts attached to this parent
    linked_learners = [
        LinkedLearnerPayload.model_validate(student) for student in parent.linked_students
    ]

    return ParentLoginResponse(
        access_token=access_token,
        token_type="bearer",
        portal="parent",
        must_change_password=parent.must_change_password,
        user=ParentUserPayload.model_validate(parent),
        learners=linked_learners,
    )


@login_router.post("/student", response_model=StudentLoginResponse)
def login_student(payload: PortalLoginRequest, db: Session = Depends(get_db)):
    """Authenticate a student/learner by Learner ID (e.g., BPAGEA2025-0001) and return JWT and class info."""
    # Normalize whitespace/casing on Learner ID so lookups like BPAGEA2025-0001 match reliably
    normalized_learner_id = payload.identifier.strip().upper()
    student = (
        db.query(StudentAccount)
        .filter(StudentAccount.learner_id == normalized_learner_id)
        .first()
    )

    # Verify password and confirm account approval status
    _verify_login_account(student, payload.password)

    # Issue a JWT scoped to the student portal with learner_id and class context
    access_token = create_access_token(
        subject=student.id,
        portal="student",
        extra_claims={
            "learner_id": student.learner_id,
            "class_name": student.class_name,
        },
    )

    return StudentLoginResponse(
        access_token=access_token,
        token_type="bearer",
        portal="student",
        must_change_password=student.must_change_password,
        learner=StudentLearnerPayload.model_validate(student),
    )


@auth_router.get("/me", response_model=CurrentSessionResponse)
def get_me(
    portal: Literal["staff", "parent", "student"] | None = Query(
        default=None,
        description="Optional expected portal ('staff', 'parent', or 'student') to enforce portal match",
    ),
    session_data: tuple[Literal["staff", "parent", "student"], StaffAccount | ParentAccount | StudentAccount, str, dict] = Depends(
        get_current_session
    ),
):
    """Verify current JWT session + x-api-key and return account_type, status, and must_change_password."""
    current_portal, account, _, _ = session_data

    # Reject mismatched portal requests when an expected portal is specified
    if portal is not None and current_portal != portal:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Session account_type '{current_portal}' does not match requested portal '{portal}'",
        )

    if isinstance(account, StaffAccount):
        return CurrentSessionResponse(
            account_type="staff",
            user_id=account.id,
            full_name=account.full_name,
            status=account.status,
            must_change_password=account.must_change_password,
            role=account.role,
            department=account.department,
            permissions=get_permissions_for_role(account.role),
        )

    if isinstance(account, ParentAccount):
        return CurrentSessionResponse(
            account_type="parent",
            user_id=account.id,
            full_name=account.full_name,
            status=account.status,
            must_change_password=account.must_change_password,
        )

    return CurrentSessionResponse(
        account_type="student",
        user_id=account.id,
        full_name=account.full_name,
        status=account.status,
        must_change_password=account.must_change_password,
        learner_id=account.learner_id,
    )


@auth_router.post("/logout", response_model=LogoutResponse)
def logout_current_session(
    session_data: tuple[Literal["staff", "parent", "student"], StaffAccount | ParentAccount | StudentAccount, str, dict] = Depends(
        get_current_session
    ),
    db: Session = Depends(get_db),
):
    """Revoke the active JWT token so it cannot be reused after logout."""
    current_portal, account, raw_token, payload = session_data
    token_digest = hash_token(raw_token)

    existing_revocation = (
        db.query(RevokedToken).filter(RevokedToken.token_hash == token_digest).first()
    )
    if not existing_revocation:
        db.add(
            RevokedToken(
                token_hash=token_digest,
                jti=payload.get("jti"),
                portal=current_portal,
                account_id=account.id,
            )
        )
        db.commit()

    return LogoutResponse(
        message="Logged out and token revoked successfully",
        portal=current_portal,
        revoked=True,
    )


@auth_router.patch("/{account_portal}/password/update", response_model=PasswordUpdateResponse)
def update_portal_password(
    account_portal: str,
    payload: PasswordUpdateRequest,
    session_data: tuple[Literal["staff", "parent", "student"], StaffAccount | ParentAccount | StudentAccount, str, dict] = Depends(
        get_current_session
    ),
    db: Session = Depends(get_db),
):
    """Update password for user/staff, parent, or student; enforces policy and clears must_change_password."""
    target_portal = _normalize_portal(account_portal)
    current_portal, account, _, _ = session_data

    # Enforce portal match between route segment and authenticated token
    if current_portal != target_portal:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Session account_type '{current_portal}' does not match route '{target_portal}'",
        )

    # Verify current password before applying change
    if not verify_password(payload.current_password, account.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Current password is incorrect",
        )

    # Enforce minimum 8 chars, 1 uppercase (A-Z), and 1 digit (0-9)
    validate_strong_password(payload.new_password)

    # Update password hash and clear forced password-change flag
    account.password_hash = hash_password(payload.new_password)
    account.must_change_password = False
    db.commit()
    db.refresh(account)

    return PasswordUpdateResponse(
        message="Password updated successfully",
        portal=target_portal,
        must_change_password=account.must_change_password,
    )


@auth_router.post("/forgot-password/{account_portal}", response_model=ForgotPasswordResponse)
def forgot_password(
    account_portal: str,
    payload: ForgotPasswordRequest,
    db: Session = Depends(get_db),
):
    """Generate a 30-minute reset token with 30-second cooldown; routes student reset to parent."""
    target_portal = _normalize_portal(account_portal)
    now = datetime.now(timezone.utc)
    routed_to: str | None = None

    if target_portal == "staff":
        account = (
            db.query(StaffAccount)
            .filter(
                (StaffAccount.email == payload.identifier)
                | (StaffAccount.phone == payload.identifier)
            )
            .first()
        )
        if not account:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Staff account not found")
        routed_to = account.email or account.phone

    elif target_portal == "parent":
        account = (
            db.query(ParentAccount)
            .filter(
                (ParentAccount.email == payload.identifier)
                | (ParentAccount.phone == payload.identifier)
            )
            .first()
        )
        if not account:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Parent account not found")
        routed_to = account.email or account.phone

    else:
        normalized_learner_id = payload.identifier.strip().upper()
        account = (
            db.query(StudentAccount)
            .filter(StudentAccount.learner_id == normalized_learner_id)
            .first()
        )
        if not account:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student account not found")

        # Never send reset directly to learner; route to linked parent/guardian email or phone
        parent = account.parent
        if not parent or not (parent.email or parent.phone):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No linked parent/guardian contact found to route student password reset",
            )
        routed_to = parent.email or parent.phone

    # Enforce 30-second cooldown between reset requests for the same account
    recent_token = (
        db.query(PasswordResetToken)
        .filter(
            PasswordResetToken.portal == target_portal,
            PasswordResetToken.account_id == account.id,
        )
        .order_by(PasswordResetToken.created_at.desc())
        .first()
    )
    if recent_token:
        elapsed_seconds = (now - recent_token.created_at).total_seconds()
        if elapsed_seconds < PASSWORD_RESET_COOLDOWN_SECONDS:
            retry_after = max(1, int(PASSWORD_RESET_COOLDOWN_SECONDS - elapsed_seconds))
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Please wait {retry_after} seconds before requesting another reset token",
            )

    raw_reset_token = generate_reset_token()
    expires_at = now + timedelta(minutes=PASSWORD_RESET_EXPIRE_MINUTES)

    reset_record = PasswordResetToken(
        token_hash=hash_token(raw_reset_token),
        portal=target_portal,
        account_id=account.id,
        delivery_target=routed_to,
        used=False,
        expires_at=expires_at,
    )
    db.add(reset_record)
    db.commit()

    return ForgotPasswordResponse(
        message="Password reset token generated",
        portal=target_portal,
        expires_in_minutes=PASSWORD_RESET_EXPIRE_MINUTES,
        cooldown_seconds=PASSWORD_RESET_COOLDOWN_SECONDS,
        routed_to=routed_to,
        reset_token=raw_reset_token,
    )


@reset_router.get("/resetpassword", response_model=ResetTokenValidationResponse)
def validate_reset_password_token(
    token: str = Query(..., min_length=1, description="Password reset token from reset link"),
    db: Session = Depends(get_db),
):
    """Validate whether a password reset token is unused and within its 30-minute expiry window."""
    now = datetime.now(timezone.utc)
    record = (
        db.query(PasswordResetToken)
        .filter(PasswordResetToken.token_hash == hash_token(token))
        .first()
    )

    if not record or record.used:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or already used reset token",
        )

    if record.expires_at <= now:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Reset token has expired",
        )

    return ResetTokenValidationResponse(
        valid=True,
        portal=record.portal,
        expires_at=record.expires_at,
        message="Reset token is valid",
    )

# Group account and learner-link approval endpoints under /admin/approvals
approval_router = APIRouter(prefix="/admin/approvals", tags=["Account Approvals"])


def require_approval_permission(
    session_data: tuple[
        Literal["staff", "parent", "student"],
        StaffAccount | ParentAccount | StudentAccount,
        str,
        dict,
    ] = Depends(get_current_session),
) -> StaffAccount:
    """Ensure the caller is an approved staff member with the 'approve_accounts' permission."""
    portal, account, _, _ = session_data

    # Only staff tokens can access approval routes
    if portal != "staff" or not isinstance(account, StaffAccount):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only staff accounts can review pending approvals",
        )

    # Approver's own account must be approved
    if (account.status or "").strip().lower() != "approved":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Staff account cannot approve accounts while status is '{account.status}'",
        )

    # Check centralized role permissions for approve_accounts
    if not has_permission(account.role, "approve_accounts"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role '{account.role}' does not have permission to approve accounts",
        )

    return account


def _decision_to_status(decision: Literal["approve", "reject"]) -> str:
    """Map an approval decision ('approve' or 'reject') to the stored status string."""
    # Matches the status values checked by login and status endpoints
    return "approved" if decision == "approve" else "rejected"


@approval_router.get("/pending", response_model=PendingApprovalsResponse)
def list_pending_approvals(
    db: Session = Depends(get_db),
    _approver: StaffAccount = Depends(require_approval_permission),
):
    """Return all pending staff, parent, and student accounts plus pending learner submissions."""
    pending_staff = (
        db.query(StaffAccount)
        .filter(StaffAccount.status == "pending_approval")
        .order_by(StaffAccount.id.asc())
        .all()
    )
    pending_parents = (
        db.query(ParentAccount)
        .filter(ParentAccount.status == "pending_approval")
        .order_by(ParentAccount.id.asc())
        .all()
    )
    pending_students = (
        db.query(StudentAccount)
        .filter(StudentAccount.status == "pending_approval")
        .order_by(StudentAccount.id.asc())
        .all()
    )
    pending_submissions = (
        db.query(ParentLearnerSubmission)
        .filter(ParentLearnerSubmission.link_status == "pending_approval")
        .order_by(ParentLearnerSubmission.id.asc())
        .all()
    )

    return PendingApprovalsResponse(
        pending_staff=[StaffUserPayload.model_validate(item) for item in pending_staff],
        pending_parents=[ParentUserPayload.model_validate(item) for item in pending_parents],
        pending_students=[StudentLearnerPayload.model_validate(item) for item in pending_students],
        pending_learner_submissions=[
            PendingSubmissionItem.model_validate(item) for item in pending_submissions
        ],
    )


@approval_router.patch("/staff/{account_id}", response_model=ApprovalDecisionResponse)
def decide_staff_approval(
    account_id: int,
    payload: ApprovalDecisionRequest,
    db: Session = Depends(get_db),
    _approver: StaffAccount = Depends(require_approval_permission),
):
    """Approve or reject a pending staff account so they can sign in to the staff portal."""
    staff = db.query(StaffAccount).filter(StaffAccount.id == account_id).first()
    if not staff:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Staff account not found")

    new_status = _decision_to_status(payload.decision)
    staff.status = new_status
    db.commit()
    db.refresh(staff)

    return ApprovalDecisionResponse(
        id=staff.id,
        target_type="staff",
        status=staff.status,
        message=f"Staff account {new_status}",
    )


@approval_router.patch("/parent/{account_id}", response_model=ApprovalDecisionResponse)
def decide_parent_approval(
    account_id: int,
    payload: ApprovalDecisionRequest,
    db: Session = Depends(get_db),
    _approver: StaffAccount = Depends(require_approval_permission),
):
    """Approve or reject a pending parent account so they can sign in to the parent portal."""
    parent = db.query(ParentAccount).filter(ParentAccount.id == account_id).first()
    if not parent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Parent account not found")

    new_status = _decision_to_status(payload.decision)
    parent.status = new_status
    db.commit()
    db.refresh(parent)

    return ApprovalDecisionResponse(
        id=parent.id,
        target_type="parent",
        status=parent.status,
        message=f"Parent account {new_status}",
    )


@approval_router.patch("/student/{account_id}", response_model=ApprovalDecisionResponse)
def decide_student_approval(
    account_id: int,
    payload: ApprovalDecisionRequest,
    db: Session = Depends(get_db),
    _approver: StaffAccount = Depends(require_approval_permission),
):
    """Approve or reject a pending student account so they can sign in to the student portal."""
    student = db.query(StudentAccount).filter(StudentAccount.id == account_id).first()
    if not student:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student account not found")

    new_status = _decision_to_status(payload.decision)
    student.status = new_status
    db.commit()
    db.refresh(student)

    return ApprovalDecisionResponse(
        id=student.id,
        target_type="student",
        status=student.status,
        message=f"Student account {new_status}",
    )


@approval_router.patch(
    "/learner-submissions/{submission_id}",
    response_model=ApprovalDecisionResponse,
)
def decide_learner_submission(
    submission_id: int,
    payload: ApprovalDecisionRequest,
    db: Session = Depends(get_db),
    _approver: StaffAccount = Depends(require_approval_permission),
):
    """Approve or reject a parent's learner link request and link existing student when approved."""
    submission = (
        db.query(ParentLearnerSubmission)
        .filter(ParentLearnerSubmission.id == submission_id)
        .first()
    )
    if not submission:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Learner submission not found",
        )

    new_status = _decision_to_status(payload.decision)
    submission.link_status = new_status

    # When linking an existing student by admission number is approved, attach parent_id
    if payload.decision == "approve" and submission.mode == "link_existing" and submission.admission_number:
        normalized_id = submission.admission_number.strip().upper()
        student = (
            db.query(StudentAccount)
            .filter(StudentAccount.learner_id == normalized_id)
            .first()
        )
        if student:
            student.parent_id = submission.parent_id

    db.commit()
    db.refresh(submission)

    return ApprovalDecisionResponse(
        id=submission.id,
        target_type="learner_submission",
        status=submission.link_status,
        message=f"Learner submission {new_status}",
    )
