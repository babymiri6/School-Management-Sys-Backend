from datetime import datetime, timedelta, timezone
from typing import Any

import bcrypt  # Password hashing and verification
import jwt  # JWT encoding and decoding (PyJWT)
from fastapi import HTTPException, status

from app.core.config import settings


def hash_password(plain_password: str) -> str:
    """Hash a plain-text password using bcrypt before persisting to the database."""
    # Encode string to UTF-8 bytes required by bcrypt
    password_bytes = plain_password.encode("utf-8")

    # Generate a per-password cryptographic salt
    salt = bcrypt.gensalt()

    # Compute the salted bcrypt hash
    hashed = bcrypt.hashpw(password_bytes, salt)

    # Decode back to UTF-8 string for database storage
    return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plain-text password against a stored bcrypt hash."""
    # Guard against empty or null stored hashes
    if not hashed_password:
        return False

    # Compare plain-text input against the stored salted hash in constant time
    return bcrypt.checkpw(
        plain_password.encode("utf-8"),
        hashed_password.encode("utf-8"),
    )


def create_access_token(
    subject: str | int,
    account_type: str,
    expires_delta: timedelta | None = None,
    extra_claims: dict[str, Any] | None = None,
) -> str:
    """Issue a signed JWT access token scoped to a specific user account type."""
    # Use UTC timestamps to avoid timezone or DST drift
    now = datetime.now(timezone.utc)

    # Apply custom TTL if supplied; otherwise default to configured token lifetime
    expire = now + (
        expires_delta
        if expires_delta is not None
        else timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )

    # Standard and portal-specific JWT claims:
    # - sub: unique user/account identifier
    # - account_type: portal scope ("staff", "parent", or "student")
    # - iat: issued-at Unix timestamp
    # - exp: expiration Unix timestamp
    payload: dict[str, Any] = {
        "sub": str(subject),
        "account_type": account_type,
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }

    # Merge any additional role or session metadata into the payload
    if extra_claims:
        payload.update(extra_claims)

    # Sign the JWT using the configured secret key and HS256 algorithm
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and validate a JWT access token, raising HTTP 401 on failure."""
    try:
        # Verify signature and enforce token expiration
        payload = jwt.decode(
            token,
            settings.SECRET_KEY,
            algorithms=[settings.ALGORITHM],
        )

        # Require both subject and account_type claims for downstream portal checks
        if not payload.get("sub") or not payload.get("account_type"):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token payload",
            )

        return payload
    except jwt.ExpiredSignatureError:
        # Reject tokens past their 'exp' timestamp
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
        )
    except jwt.PyJWTError:
        # Reject malformed tokens, invalid signatures, or algorithm mismatches
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
        )