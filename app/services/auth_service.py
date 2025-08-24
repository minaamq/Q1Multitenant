from passlib.context import CryptContext
from typing import Optional
from datetime import datetime
from ..models.user import UserInDB, UserCreate
from ..services.database_service import db_service
from ..utils.jwt_utils import JWTUtils
from ..services.security_service import security_service

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

class AuthService:
    def __init__(self):
        self.jwt_utils = JWTUtils()
    
    def verify_password(self, plain_password: str, hashed_password: str) -> bool:
        return pwd_context.verify(plain_password, hashed_password)
    
    def get_password_hash(self, password: str) -> str:
        return pwd_context.hash(password)
    
    async def authenticate_user(self, tenant_id: str, username: str, password: str) -> Optional[UserInDB]:
        """Authenticate user with tenant isolation"""
        db = await db_service.get_tenant_database(tenant_id)
        
        user_doc = await db.users.find_one({"username": username})
        if not user_doc:
            return None
        

        if "_id" in user_doc:
            user_doc["id"] = str(user_doc.pop("_id"))
        
        user = UserInDB(**user_doc)
        
        if not self.verify_password(password, user.hashed_password):
            return None
        
        return user
    
    async def create_user(self, tenant_id: str, user_data: UserCreate) -> UserInDB:
        """Create new user in tenant database"""
        db = await db_service.get_tenant_database(tenant_id)
        
        existing_user = await db.users.find_one({"username": user_data.username})
        if existing_user:
            raise ValueError("Username already exists")
        
        hashed_password = self.get_password_hash(user_data.password)
        
        user_dict = {
            "username": user_data.username,
            "email": user_data.email,
            "hashed_password": hashed_password,
            "tenant_id": tenant_id,
            "created_at": datetime.utcnow(),
            "access_patterns": []
        }
        
        result = await db.users.insert_one(user_dict)
        
        user_dict["id"] = str(result.inserted_id)
        
        return UserInDB(**user_dict)

auth_service = AuthService()
