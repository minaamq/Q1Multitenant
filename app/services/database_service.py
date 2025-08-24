from motor.motor_asyncio import AsyncIOMotorClient
from typing import Dict
import certifi
from ..config.settings import settings

class DatabaseService:
    def __init__(self):
        self.clients: Dict[str, AsyncIOMotorClient] = {}
        self.databases: Dict[str, str] = settings.TENANT_DATABASES
    
    async def get_tenant_database(self, tenant_id: str):
        """Get database connection for specific tenant"""
        if tenant_id not in self.clients:
            if tenant_id not in self.databases:
                raise ValueError(f"Unknown tenant: {tenant_id}")
            
            self.clients[tenant_id] = AsyncIOMotorClient(
                settings.MONGODB_URL,
                tlsCAFile=certifi.where()
            )
        
        db_name = self.databases[tenant_id]
        return self.clients[tenant_id][db_name]
    
    async def close_connections(self):
        for client in self.clients.values():
            client.close()

db_service = DatabaseService()
