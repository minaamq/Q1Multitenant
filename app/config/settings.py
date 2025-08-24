from pydantic_settings import BaseSettings
from typing import Dict

class Settings(BaseSettings):
    SECRET_KEY: str
    ALGORITHM: str
    ACCESS_TOKEN_EXPIRE_MINUTES: int
    MONGODB_URL: str
    TENANT_DATABASES: Dict[str, str]

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"

settings = Settings()
