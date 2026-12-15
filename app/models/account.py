from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


def utcnow() -> datetime:
    """Return the current UTC timestamp for consistent database audit columns."""
    # Always record timestamps in UTC to prevent local timezone discrepancies
    return datetime.now(timezone.utc)


class StaffAccount(Base):
    """Stores staff registration details, role/department metadata, and approval status."""

    __tablename__ = "staff_accounts"

    # Primary key for each staff account
    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)

    # Personal details collected during the staff registration wizard
    full_name: Mapped[str] = mapped_column(String(150), nullable=False)
    email: Mapped[str] = mapped_column(String(150), unique=True, index=True, nullable=False)
    phone: Mapped[str] = mapped_column(String(40), unique=True, index=True, nullable=False)

    # Hashed password stored in PostgreSQL (never store raw passwords)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)

    # Department (e.g., Teaching, Admin, Management, Support) and selected role (1 of 15 roles)
    department: Mapped[str] = mapped_column(String(60), nullable=False)
    role: Mapped[str] = mapped_column(String(100), nullable=False)

    # Employment & bank details stored as structured JSON for flexibility across wizard steps
    employment_details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    bank_details: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)

    # Uploaded document references/URLs and profile photo URL/path
    documents: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    profile_photo: Mapped[str | None] = mapped_column(Text, nullable=True)

    # New registrations always start as pending_approval until reviewed
    status: Mapped[str] = mapped_column(String(30), default="pending_approval", nullable=False)

    # Forces a password change upon first approved login if set to True
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # Record creation timestamp in UTC
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utcnow,
        nullable=False,
    )


class ParentAccount(Base):
    """Stores parent/guardian registration info, emergency contact, and approval status."""

    __tablename__ = "parent_accounts"

    # Primary key for each parent/guardian account
    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)

    # Step 1: Parent personal information
    full_name: Mapped[str] = mapped_column(String(150), nullable=False)
    email: Mapped[str] = mapped_column(String(150), unique=True, index=True, nullable=False)
    phone: Mapped[str] = mapped_column(String(40), unique=True, index=True, nullable=False)

    # Hashed password for future parent portal sign-in
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)

    # Step 2: Emergency contact details (name, relationship, phone, etc.)
    emergency_contact: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)

    # Step 4: Profile photo URL or file reference
    profile_photo: Mapped[str | None] = mapped_column(Text, nullable=True)

    # New parent sign-ups start as pending_approval until verified/approved
    status: Mapped[str] = mapped_column(String(30), default="pending_approval", nullable=False)

    # Tracks whether the user must update their password after approval
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # Record creation timestamp in UTC
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utcnow,
        nullable=False,
    )

    # Child link/registration entries submitted during Step 3 of the parent wizard
    learner_submissions: Mapped[list["ParentLearnerSubmission"]] = relationship(
        back_populates="parent",
        cascade="all, delete-orphan",
    )


class ParentLearnerSubmission(Base):
    """Captures Step 3 of parent registration: linking by admission number or new learner info."""

    __tablename__ = "parent_learner_submissions"

    # Primary key for each child submission attached to a parent registration
    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)

    # Foreign key linking back to the parent account
    parent_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("parent_accounts.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    # Mode: "link_existing" (by admission number) or "register_new" (new learner details)
    mode: Mapped[str] = mapped_column(String(30), nullable=False)

    # Admission number when linking an existing learner (e.g., BPAGEA2025-0001)
    admission_number: Mapped[str | None] = mapped_column(String(60), index=True, nullable=True)

    # New learner payload when registering a learner that doesn't have an account yet
    new_learner_data: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    # Link/registration status until admin/staff reviews it
    link_status: Mapped[str] = mapped_column(String(30), default="pending_approval", nullable=False)

    # Timestamp when submitted
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utcnow,
        nullable=False,
    )

    # Back-reference to ParentAccount
    parent: Mapped["ParentAccount"] = relationship(back_populates="learner_submissions")