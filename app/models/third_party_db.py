from datetime import datetime

from sqlalchemy import Boolean, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class ThirdPartyDbConfig(Base):
    __tablename__ = "third_party_db_configs"

    name: Mapped[str] = mapped_column(String(100), default="default", unique=True, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    db_type: Mapped[str] = mapped_column(String(32), default="SQLServer", nullable=False)
    host: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    port: Mapped[int] = mapped_column(Integer, default=1433, nullable=False)
    database: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    username: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    password_encrypted: Mapped[str] = mapped_column(Text, default="", nullable=False)
    schema_name: Mapped[str] = mapped_column(String(64), default="dbo", nullable=False)
    table_name: Mapped[str] = mapped_column(String(128), default="access_events_log", nullable=False)
    only_valid_auth: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    driver_preference: Mapped[str] = mapped_column(String(64), default="auto", nullable=False)
    encrypt_connection: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    direction_default: Mapped[str] = mapped_column(String(32), default="", nullable=False)
    column_mapping: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    format_options: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_sync_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_test_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_test_ok: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    last_test_message: Mapped[str | None] = mapped_column(Text, nullable=True)
