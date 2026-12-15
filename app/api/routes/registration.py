from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.permissions import get_permissions_for_role, has_permission
from app.core.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from app.models.account import (
    ParentAccount,
    ParentLearnerSubmission,
    StaffAccount,
    StudentAccount,
)
from app.schemas.registration import (
    AccountStatusResponse,
    LinkedLearnerPayload,
    ParentLoginResponse,
    ParentRegisterRequest,
    ParentUserPayload,
    PortalLoginRequest,
    RegisteredUserSummary,
    RegistrationCreatedResponse,
    StaffLoginResponse,
    StaffRegisterRequest,
    StaffUserPayload,
    StudentCreatedResponse,
    StudentLearnerPayload,
    StudentLoginResponse,
    StudentRegisterRequest,
)

# Group registration and status endpoints under /auth/register
router = APIRouter(prefix="/auth/register", tags=["Registration & Status"])

# HTTP Bearer scheme so Swagger UI exposes an Authorize button for JWT tokens
bearer_scheme = HTTPBearer(auto_error=False)


def require_student_creation_permission(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> StaffAccount:
    """Verify the caller is an approved staff member permitted to create student accounts."""
    # Reject missing or malformed Bearer authorization headers
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid authorization credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Decode and validate the JWT token claims (raises 401 when expired or invalid)
    payload = decode_access_token(credentials.credentials)

    # Restrict student account creation to tokens issued for the staff portal
    if payload.get("portal") != "staff":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only staff accounts can create student accounts",
        )

    # Extract and validate the staff account ID from the standard 'sub' claim
    try:
        staff_id = int(payload["sub"])
    except (KeyError, TypeError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token subject",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Fetch the staff record and ensure the account is approved before allowing creation
    staff = db.query(StaffAccount).filter(StaffAccount.id == staff_id).first()
    if not staff:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Staff account not found",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if (staff.status or "").strip().lower() != "approved":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Staff account cannot perform this action while status is '{staff.status}'",
        )

    # Verify the staff member's role includes the create_student_accounts permission
    if not has_permission(staff.role, "create_student_accounts"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role '{staff.role}' does not have permission to create student accounts",
        )

    return staff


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


# Group portal login endpoints under /auth/login so /auth/register routes remain untouched
login_router = APIRouter(prefix="/auth/login", tags=["Portal Login"])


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

    # Block login if the account is still awaiting approval or not active/approved
    normalized_status = (account.status or "").strip().lower()
    if normalized_status != "approved":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Account cannot sign in while status is '{account.status}'",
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
