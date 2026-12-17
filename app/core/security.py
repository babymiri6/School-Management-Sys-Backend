import hashlib
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import bcrypt
import jwt
from fastapi import HTTPException, status

# Read JWT and API settings from .env / environment variables
JWT_SECRET_KEY: str = os.getenv("JWT_SECRET_KEY", "change-this-to-a-strong-secret-key")
JWT_ALGORITHM: str = os.getenv("JWT_ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60"))
API_KEY: str | None = os.getenv("API_KEY")
PASSWORD_RESET_EXPIRE_MINUTES: int = int(os.getenv("PASSWORD_RESET_EXPIRE_MINUTES", "30"))
PASSWORD_RESET_COOLDOWN_SECONDS: int = int(os.getenv("PASSWORD_RESET_COOLDOWN_SECONDS", "30"))


def hash_password(plain_password: str) -> str:
    """Hash a plain-text password using bcrypt before storing it in PostgreSQL."""
    # Encode plain text to UTF-8 bytes required by bcrypt
    password_bytes = plain_password.encode("utf-8")
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password_bytes, salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plain-text password against a stored bcrypt hash."""
    if not hashed_password:
        return False

    return bcrypt.checkpw(
        plain_password.encode("utf-8"),
        hashed_password.encode("utf-8"),
    )


def hash_token(token: str) -> str:
    """Compute a SHA-256 hex digest for storing revoked JWTs or reset tokens safely."""
    # Hash tokens at rest so raw bearer/reset secrets are never persisted directly
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_reset_token() -> str:
    """Generate a high-entropy URL-safe reset token."""
    return secrets.token_urlsafe(32)


def validate_strong_password(password: str) -> None:
    """Enforce minimum 8 chars, at least 1 uppercase letter (A-Z), and at least 1 digit (0-9)."""
    # Check minimum length first for clear client feedback
    if len(password) < 8:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Password must be at least 8 characters long",
        )
    # Require at least one uppercase ASCII/Unicode letter
    if not any(ch.isupper() for ch in password):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Password must contain at least one uppercase letter (A-Z)",
        )
    # Require at least one numeric digit
    if not any(ch.isdigit() for ch in password):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Password must contain at least one number (0-9)",
        )


def create_access_token(
    subject: str | int,
    portal: str,
    expires_delta: timedelta | None = None,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    """Create a signed JWT scoped to a specific portal ('staff', 'parent', or 'student')."""
    now = datetime.now(timezone.utc)
    expire = now + (
        expires_delta
        if expires_delta is not None
        else timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    )

    # Include a unique 'jti' so individual tokens can be revoked on logout
    payload: dict[str, Any] = {
        "sub": str(subject),
        "portal": portal,
        "jti": secrets.token_hex(16),
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }

    if extra_claims:
        payload.update(extra_claims)

    return jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and validate a JWT access token, raising HTTP 401 on invalid/expired tokens."""
    try:
        payload = jwt.decode(
            token,
            JWT_SECRET_KEY,
            algorithms=[JWT_ALGORITHM],
        )

        if not payload.get("sub") or not payload.get("portal"):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token payload",
                headers={"WWW-Authenticate": "Bearer"},
            )

        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
