import os
from pathlib import Path
from sqlalchemy.orm import Session

from app.core.database import SessionLocal
from app.core.security import hash_password
from app.models.account import StaffAccount

# Hardcoded so only a Super Admin can be seeded and there is never more than one
SEED_SUPER_ADMIN_ROLE: str = "Super Admin"


def _load_env_file() -> None:
    """Load variables from project .env file if present."""
    # Look for .env at the backend project root (three levels above app/core/seed.py)
    env_path = Path(__file__).resolve().parents[2] / ".env"
    if not env_path.exists():
        return

    try:
        from dotenv import load_dotenv

        load_dotenv(dotenv_path=env_path, override=False)
    except ImportError:
        # Lightweight fallback parser if python-dotenv is not installed
        for line in env_path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            key, value = stripped.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value


def _get_required_env(var_name: str) -> str:
    """Fetch a required Super Admin setting strictly from environment variables (.env)."""
    val = os.getenv(var_name)
    if val is None or not val.strip():
        raise RuntimeError(
            f"Missing required environment variable '{var_name}' in .env for seeding Super Admin."
        )
    return val.strip()


def seed_super_admin(db: Session) -> tuple[StaffAccount | None, str]:
    """Create the single Super Admin account from .env if none exists yet."""
    _load_env_file()

    name = _get_required_env("SEED_SUPER_ADMIN_NAME")
    email = _get_required_env("SEED_SUPER_ADMIN_EMAIL")
    phone = _get_required_env("SEED_SUPER_ADMIN_PHONE")
    password = _get_required_env("SEED_SUPER_ADMIN_PASSWORD")
    department = _get_required_env("SEED_SUPER_ADMIN_DEPARTMENT")

    # Enforce at most one Super Admin account in the system
    existing_super_admin = (
        db.query(StaffAccount)
        .filter(StaffAccount.role == SEED_SUPER_ADMIN_ROLE)
        .first()
    )
    if existing_super_admin:
        return existing_super_admin, "exists_super_admin"

    # Also guard against email/phone collision with another staff account
    existing_contact = (
        db.query(StaffAccount)
        .filter((StaffAccount.email == email) | (StaffAccount.phone == phone))
        .first()
    )
    if existing_contact:
        return existing_contact, "exists_contact"

    # Only the seeded Super Admin starts with must_change_password=True
    super_admin = StaffAccount(
        full_name=name,
        email=email,
        phone=phone,
        password_hash=hash_password(password),
        department=department,
        role=SEED_SUPER_ADMIN_ROLE,
        employment_details={"seeded": True, "role_locked": True},
        bank_details={},
        documents=[],
        profile_photo=None,
        status="approved",
        must_change_password=True,
    )

    db.add(super_admin)
    db.commit()
    db.refresh(super_admin)
    return super_admin, "created"


def run_seed() -> None:
    """Open a database session and run the idempotent Super Admin seed."""
    db = SessionLocal()
    try:
        account, state = seed_super_admin(db)
        if state == "created" and account:
            print(f"Created initial Super Admin: {account.email} (must_change_password=True)")
        elif state == "exists_super_admin" and account:
            print(
                f"A Super Admin already exists ({account.email}). Only one Super Admin is allowed; skipped."
            )
        elif state == "exists_contact" and account:
            print(
                f"Another staff account already uses that email or phone ({account.email}); skipped."
            )
    finally:
        db.close()


if __name__ == "__main__":
    run_seed()
