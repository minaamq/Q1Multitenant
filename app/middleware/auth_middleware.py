from fastapi import HTTPException, status, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from typing import Optional
from ..utils.jwt_utils import JWTUtils
from ..services.security_service import security_service
from ..services.anomaly_detection_service import anomaly_service

security = HTTPBearer()

class AuthMiddleware:
    def __init__(self):
        self.jwt_utils = JWTUtils()
    
    async def verify_token_security(self, request: Request, 
                                  credentials: HTTPAuthorizationCredentials):
        """Enhanced token verification with security checks"""
        token = credentials.credentials
        
        # Verifying JWT structure andsignature
        token_data = self.jwt_utils.verify_token(token)
        if token_data is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid authentication token"
            )
        
        # Check if token is revoked
        is_revoked = await security_service.is_token_revoked(
            token_data.jti, token_data.tenant_id
        )
        if is_revoked:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token has been revoked"
            )
        
        # Verify device fingerprint
        current_fingerprint = self.jwt_utils.generate_device_fingerprint(request)
        if token_data.fingerprint != current_fingerprint:
            # Potential token theft - revoke token
            await security_service.revoke_token(
                token_data.jti, token_data.tenant_id
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token fingerprint mismatch"
            )
        
        # Check for tenant pivot attacks
        is_pivot_attack = await security_service.detect_tenant_pivot_attack(
            token_data.user_id, token_data.tenant_id
        )
        if is_pivot_attack:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Suspicious tenant access pattern detected"
            )
        
        #  anomaly detection
        anomaly_result = await anomaly_service.detect_temporal_anomalies(
            token_data.user_id
        )
        if anomaly_result["anomaly_detected"] and anomaly_result["confidence"] > 0.8:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Anomalous access pattern detected"
            )
        
        return token_data

auth_middleware = AuthMiddleware()
