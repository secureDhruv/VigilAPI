from sqlalchemy import Column, Integer, String, Boolean, ForeignKey
from database import Base

class ApiEndpoint(Base):
    __tablename__ = "api_endpoints"
    id = Column(Integer, primary_key=True, index=True)
    owner_email = Column(String, index=True)
    path = Column(String)
    method = Column(String)
    is_documented = Column(Boolean, default=True)
    source = Column(String)  # "spec" or "manual"