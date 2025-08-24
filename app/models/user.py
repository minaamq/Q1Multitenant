from pydantic import BaseModel
from typing import Optional, List, Dict
from datetime import datetime

class UserCreate(BaseModel):
    username: str
    email: str
    password: str

class User(BaseModel):
    id: str
    username: str
    email: str
    tenant_id: str
    created_at: datetime

class UserInDB(User):
    hashed_password: str
    access_patterns: List[Dict] = []

class TokenData(BaseModel):
    username: str
    tenant_id: str
    user_id: str
    jti: str
