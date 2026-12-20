from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class AccessEvent(Base):
    __tablename__ = "access_events"

    event_id: Mapped[str] = mapped_column(String(100), nullable=False)
    employee_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("employees.id"), nullable=True, index=True)
    event_type: Mapped[str] = mapped_column(String(20), nullable=False)
    method: Mapped[str | None] = mapped_column(String(20), nullable=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    raw_payload: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Multi-device event fields (used by Events page)
    device_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    device_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    employee_no: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    person_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    event_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    major: Mapped[int | None] = mapped_column(Integer, nullable=True)
    minor: Mapped[int | None] = mapped_column(Integer, nullable=True)
    door_no: Mapped[int | None] = mapped_column(Integer, nullable=True)
    card_no: Mapped[str | None] = mapped_column(String(64), nullable=True)
    verify_mode: Mapped[str | None] = mapped_column(String(64), nullable=True)
    event_label: Mapped[str | None] = mapped_column(String(128), nullable=True)

    # Third-party SQL Server sync status
    sql_synced: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0", nullable=False, index=True)
    sql_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    sql_sync_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    __table_args__ = (
        UniqueConstraint("event_id", name="uq_event_id"),
    )
