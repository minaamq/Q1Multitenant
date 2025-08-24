from fastapi import APIRouter, HTTPException, Depends, Request, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from datetime import datetime
from ..services.auth_service import auth_service
from ..services.security_service import security_service
from ..models.user import UserCreate, User
from ..utils.jwt_utils import JWTUtils

router = APIRouter(prefix="/auth", tags=["authentication"])
security = HTTPBearer()
jwt_utils = JWTUtils()

class LoginRequest(BaseModel):
    username: str
    password: str

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"

async def get_current_user(request: Request, credentials: HTTPAuthorizationCredentials = Depends(security)):
    """Verify token and prevent cross-tenant access"""
    token = credentials.credentials
    token_data = jwt_utils.verify_token(token)
    
    if token_data is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
    
    # Check if token is revoked
    is_revoked = await security_service.is_token_revoked(token_data.jti, token_data.tenant_id)
    if is_revoked:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token revoked")
    
    # Get tenant from request and verify it matches token
    host = request.headers.get("host", "")
    request_tenant = host.split(".")[0] if "." in host else "client1"
    
    if token_data.tenant_id != request_tenant:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-tenant access denied")
    
    # Check for pivot attacks
    is_pivot = await security_service.detect_tenant_pivot_attack(token_data.user_id, token_data.tenant_id)
    if is_pivot:
        await security_service.revoke_token(token_data.jti, token_data.tenant_id)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Suspicious activity detected")
    
    # Checking for temporal anomalies
    is_anomaly = await security_service.detect_temporal_anomaly(token_data.user_id)
    if is_anomaly:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Anomalous access pattern")
    
    return token_data

@router.post("/login", response_model=TokenResponse)
async def login(request: Request, login_data: LoginRequest):
    """Tenant-aware login endpoint"""
    host = request.headers.get("host", "")
    tenant_id = host.split(".")[0] if "." in host else "client1"
    
    user = await auth_service.authenticate_user(tenant_id, login_data.username, login_data.password)
    
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    
    # Recording access pattern
    client_ip = request.client.host
    await security_service.record_access_pattern(user.id, tenant_id, client_ip)
    
    # Create token
    token_data = {
        "sub": user.username,
        "user_id": user.id,
        "tenant_id": tenant_id
    }
    
    access_token, jti = jwt_utils.create_access_token(data=token_data)
    
    return TokenResponse(access_token=access_token)

@router.post("/register", response_model=User)
async def register(request: Request, user_data: UserCreate):
    """Register new user in tenant database"""
    host = request.headers.get("host", "")
    tenant_id = host.split(".")[0] if "." in host else "client1"
    
    try:
        user = await auth_service.create_user(tenant_id, user_data)
        return User(
            id=user.id,
            username=user.username,
            email=user.email,
            tenant_id=user.tenant_id,
            created_at=user.created_at
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

@router.post("/logout")
async def logout(request: Request, current_user = Depends(get_current_user)):
    """Revoke token on logout"""
    await security_service.revoke_token(current_user.jti, current_user.tenant_id)
    return {"message": "Logged out successfully"}

@router.get("/me", response_model=User)
async def get_me(request: Request, current_user = Depends(get_current_user)):
    """Get current authenticated user"""
    return User(
        id=current_user.user_id,
        username=current_user.username,
        tenant_id=current_user.tenant_id,
        email="user@example.com",  # placeholder
        created_at=datetime.now()
    )
