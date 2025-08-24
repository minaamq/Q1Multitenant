from jose import JWTError, jwt
from datetime import datetime, timedelta
from typing import Optional
import uuid
from ..config.settings import settings
from ..models.user import TokenData

class JWTUtils:
    @staticmethod
    def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
        to_encode = data.copy()
        
        if expires_delta:
            expire = datetime.utcnow() + expires_delta
        else:
            expire = datetime.utcnow() + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
        
        jti = str(uuid.uuid4())
        to_encode.update({
            "exp": expire,
            "iat": datetime.utcnow(),
            "jti": jti
        })
        
        encoded_jwt = jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
        return encoded_jwt, jti
    
    @staticmethod
    def verify_token(token: str) -> Optional[TokenData]:
        try:
            payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
            
            username: str = payload.get("sub")
            tenant_id: str = payload.get("tenant_id")
            user_id: str = payload.get("user_id")
            jti: str = payload.get("jti")
            
            if username is None or tenant_id is None:
                return None
            
            return TokenData(
                username=username,
                tenant_id=tenant_id,
                user_id=user_id,
                jti=jti
            )
        except JWTError:
            return None
