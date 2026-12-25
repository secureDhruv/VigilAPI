from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from database import Base


class Scan(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    target_base_url = Column(String(2048), nullable=False)
    endpoints_scanned = Column(Integer, nullable=False, default=0)
    highest_risk = Column(Integer, nullable=False, default=0)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    owner = relationship("User", back_populates="scans")
    findings = relationship(
        "ScanFinding",
        back_populates="scan",
        cascade="all, delete-orphan",
    )


class ScanFinding(Base):
    __tablename__ = "scan_findings"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(
        Integer,
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    endpoint_path = Column(String(1024), nullable=False)
    method = Column(String(10), nullable=False)
    is_documented = Column(Boolean, nullable=False, default=True)
    status_code = Column(Integer, nullable=True)
    risk_score = Column(Integer, nullable=False, default=0)
    severity = Column(String(20), nullable=False, default="info")
    issues_json = Column(Text, nullable=False, default="[]")
    error = Column(String(512), nullable=True)

    scan = relationship("Scan", back_populates="findings")
