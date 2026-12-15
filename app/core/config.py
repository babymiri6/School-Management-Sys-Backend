import os


class Settings:
    # PostgreSQL connection string format: postgresql+psycopg2://user:password@host:port/dbname
    DATABASE_URL: str = os.getenv(
        "DATABASE_URL",
        "postgresql+psycopg2://postgres:Ideotronix12@localhost:5432/school_mobile_db",
    )

    # Secret key used to sign JWT tokens once login endpoints are wired up
    SECRET_KEY: str = os.getenv("SECRET_KEY", "dev-secret-key-change-in-production")

    # Signing algorithm for JWT tokens
    ALGORITHM: str = "HS256"

    # Access token lifetime in minutes
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    # Optional API key required alongside Bearer tokens on protected routes
    MOBILE_API_KEY: str = os.getenv("MOBILE_API_KEY", "")


# Singleton settings instance imported across the application
settings = Settings()