from datetime import datetime

from sqlalchemy import Boolean, DateTime, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class Device(Base):
    __tablename__ = "devices"

    name: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    port: Mapped[int] = mapped_column(Integer, default=80, nullable=False)
    username: Mapped[str] = mapped_column(String(100), default="admin", nullable=False)
    password: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    use_https: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    serial: Mapped[str | None] = mapped_column(String(100), nullable=True)
    model: Mapped[str | None] = mapped_column(String(100), nullable=True)
    firmware: Mapped[str | None] = mapped_column(String(100), nullable=True)
    device_type: Mapped[str | None] = mapped_column(String(50), nullable=True)
    area_name: Mapped[str | None] = mapped_column(String(120), nullable=True, index=True)
    door_labels: Mapped[str | None] = mapped_column(Text, nullable=True)
    door_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_online: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="offline", nullable=False)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    supports_remote_door: Mapped[bool | None] = mapped_column(Boolean, nullable=True, default=None)
    supports_face: Mapped[bool | None] = mapped_column(Boolean, nullable=True, default=None)

    __table_args__ = (
        UniqueConstraint("host", "port", name="uq_device_host_port"),
    )
