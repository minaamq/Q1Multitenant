from typing import Dict, List, Set
from datetime import datetime, timedelta
import asyncio

class SecurityService:
    def __init__(self):
        # In-memory storage for token revocation and access patterns
        self.revoked_tokens: Dict[str, Set[str]] = {}  
        self.access_patterns: Dict[str, List[Dict]] = {}  
    
    async def revoke_token(self, jti: str, tenant_id: str):
        """Add token to revocation list"""
        if tenant_id not in self.revoked_tokens:
            self.revoked_tokens[tenant_id] = set()
        self.revoked_tokens[tenant_id].add(jti)
    
    async def is_token_revoked(self, jti: str, tenant_id: str) -> bool:
        """Check if token is revoked"""
        return tenant_id in self.revoked_tokens and jti in self.revoked_tokens[tenant_id]
    
    async def record_access_pattern(self, user_id: str, tenant_id: str, ip_address: str):
        """Record user access patterns"""
        if user_id not in self.access_patterns:
            self.access_patterns[user_id] = []
        
        pattern = {
            "timestamp": datetime.utcnow(),
            "tenant_id": tenant_id,
            "ip_address": ip_address
        }
        
        self.access_patterns[user_id].append(pattern)
        
        # Keeping only last 50 patterns
        if len(self.access_patterns[user_id]) > 50:
            self.access_patterns[user_id] = self.access_patterns[user_id][-50:]
    
    async def detect_tenant_pivot_attack(self, user_id: str, current_tenant: str) -> bool:
        """Detect if user is attempting to pivot between tenants"""
        if user_id not in self.access_patterns:
            return False
        
        patterns = self.access_patterns[user_id]
        recent_patterns = [
            p for p in patterns 
            if p["timestamp"] > datetime.utcnow() - timedelta(minutes=30)
        ]
        
        if not recent_patterns:
            return False
        
        # Check for tenant switching in recent patterns
        unique_tenants = set(p["tenant_id"] for p in recent_patterns)
        return len(unique_tenants) > 1
    
    async def detect_temporal_anomaly(self, user_id: str) -> bool:
        """Basic temporal anomaly detection"""
        if user_id not in self.access_patterns:
            return False
        
        patterns = self.access_patterns[user_id]
        if len(patterns) < 10:
            return False
        
        # Checking if rapid successive logins
        recent_patterns = patterns[-5:]
        time_diffs = []
        
        for i in range(1, len(recent_patterns)):
            diff = (recent_patterns[i]["timestamp"] - recent_patterns[i-1]["timestamp"]).total_seconds()
            time_diffs.append(diff)
        
        # Flag if multiple logins within 60 seconds
        rapid_logins = sum(1 for diff in time_diffs if diff < 60)
        return rapid_logins > 2

security_service = SecurityService()
