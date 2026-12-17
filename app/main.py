from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes.registration import (
    approval_router,
    auth_router,
    login_router,
    reset_router,
    router as registration_router,
)
from app.core.database import Base, engine

# Import models so SQLAlchemy registers every table on Base.metadata before create_all runs
from app.models.account import (  # noqa: F401
    ParentAccount,
    ParentLearnerSubmission,
    PasswordResetToken,
    RevokedToken,
    StaffAccount,
    StudentAccount,
)

# Create tables in school_mobile_db if they do not already exist
Base.metadata.create_all(bind=engine)

# Initialize the FastAPI application instance
app = FastAPI(
    title="School Management System API",
    version="0.1.0",
    description="Account creation, portal authentication, session, and password management APIs.",
)

# Allow frontend clients (such as a browser or mobile test client) to call this API
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount the registration and status check routes (/auth/register/...)
app.include_router(registration_router)

# Mount the portal login endpoints (/auth/login/staff, /auth/login/parent, /auth/login/student)
app.include_router(login_router)

# Mount session verification (/auth/me), logout (/auth/logout), and password routes (/auth/...)
app.include_router(auth_router)

# Mount public reset token validation route (/resetpassword)
app.include_router(reset_router)

# Mount admin account and learner-link approval routes (/admin/approvals/...)
app.include_router(approval_router)

@app.get("/", tags=["Health"])
def health_check():
    """Verify the FastAPI server is running."""
    # Simple health endpoint to confirm the server responds cleanly
    return {"status": "ok", "message": "School Management API is running"}
