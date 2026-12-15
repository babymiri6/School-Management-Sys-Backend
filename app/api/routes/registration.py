from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import hash_password
from app.models.account import ParentAccount, ParentLearnerSubmission, StaffAccount
from app.schemas.registration import (
    AccountStatusResponse,
    ParentRegisterRequest,
    RegisteredUserSummary,
    RegistrationCreatedResponse,
    StaffRegisterRequest,
)

# Group registration and status endpoints under /auth/register
router = APIRouter(prefix="/auth/register", tags=["Registration & Status"])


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
        must_change_password=True,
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
        must_change_password=True,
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