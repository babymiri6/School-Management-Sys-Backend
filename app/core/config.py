import os


class Settings:
    # Populated once Bernard provides the database connection string in .env
    DATABASE_URL: str = os.getenv("DATABASE_URL", "")
    # Secret key used for signing JWT tokens; set a strong value in .env
    SECRET_KEY: str = os.getenv("SECRET_KEY", "change-me-in-env")
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    # Optional API key check if required alongside Bearer tokens
    MOBILE_API_KEY: str = os.getenv("MOBILE_API_KEY", "")


settings = Settings()