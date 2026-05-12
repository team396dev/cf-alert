from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum as PyEnum

from sqlalchemy import (
    Column,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import DeclarativeBase, relationship


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class AccountStatus(str, PyEnum):
    active = "active"
    invalid = "invalid"


class Account(Base):
    __tablename__ = "accounts"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(255), nullable=False)
    # api_token is stored encrypted (Fernet)
    api_token_enc = Column(Text, nullable=False)
    status = Column(
        Enum(AccountStatus, name="account_status"),
        nullable=False,
        default=AccountStatus.active,
    )
    last_check_at = Column(DateTime(timezone=True), nullable=True)
    last_error = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=_now)
    updated_at = Column(
        DateTime(timezone=True), nullable=False, default=_now, onupdate=_now
    )

    zones = relationship("Zone", back_populates="account", cascade="all, delete-orphan")
    snapshots = relationship(
        "Snapshot", back_populates="account", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"<Account id={self.id} name={self.name!r} status={self.status}>"


class Zone(Base):
    __tablename__ = "zones"
    __table_args__ = (
        UniqueConstraint("account_id", "zone_id", name="uq_account_zone"),
    )

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    account_id = Column(
        UUID(as_uuid=True),
        ForeignKey("accounts.id", ondelete="CASCADE"),
        nullable=False,
    )
    zone_id = Column(String(64), nullable=False)
    zone_name = Column(String(255), nullable=False)
    last_seen_at = Column(DateTime(timezone=True), nullable=False, default=_now)

    account = relationship("Account", back_populates="zones")

    def __repr__(self) -> str:
        return f"<Zone {self.zone_name!r} ({self.zone_id})>"


class Snapshot(Base):
    __tablename__ = "snapshots"
    __table_args__ = (
        UniqueConstraint(
            "account_id",
            "zone_id",
            "category",
            name="uq_snapshot_account_zone_cat",
        ),
        Index("ix_snapshot_account_category", "account_id", "category"),
    )

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    account_id = Column(
        UUID(as_uuid=True),
        ForeignKey("accounts.id", ondelete="CASCADE"),
        nullable=False,
    )
    zone_id = Column(String(64), nullable=True)
    category = Column(String(64), nullable=False)
    payload_hash = Column(String(64), nullable=True)
    payload = Column(Text, nullable=True)
    captured_at = Column(DateTime(timezone=True), nullable=True, default=_now)

    account = relationship("Account", back_populates="snapshots")

    def __repr__(self) -> str:
        return f"<Snapshot account={self.account_id} zone={self.zone_id!r} category={self.category!r}>"


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (Index("ix_alert_account_sent_at", "account_id", "sent_at"),)

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    account_id = Column(
        UUID(as_uuid=True),
        ForeignKey("accounts.id", ondelete="CASCADE"),
        nullable=False,
    )
    zone_id = Column(String(64), nullable=True)
    zone_name = Column(String(255), nullable=True)
    category = Column(String(64), nullable=False)
    severity = Column(String(16), nullable=False)
    title = Column(String(500), nullable=True)
    payload = Column(Text, nullable=True)
    sent_at = Column(DateTime(timezone=True), nullable=False, default=_now)

    account = relationship("Account")

    def __repr__(self) -> str:
        return f"<Alert account={self.account_id} category={self.category!r} severity={self.severity!r}>"
