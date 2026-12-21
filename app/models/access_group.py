from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class AccessGroup(Base):
    __tablename__ = "access_groups"

    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    plan_template_no: Mapped[str] = mapped_column(String(16), default="1", nullable=False)
    last_applied_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_apply_status: Mapped[str | None] = mapped_column(String(20), nullable=True)
    last_apply_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    sync_status: Mapped[str] = mapped_column(String(32), default="to_be_applied", nullable=False)
    member_match_mode: Mapped[str] = mapped_column(String(16), default="all_doors", nullable=False)


class AccessGroupDoor(Base):
    __tablename__ = "access_group_doors"

    access_group_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("access_groups.id", ondelete="CASCADE"), nullable=False, index=True
    )
    device_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True
    )
    door_no: Mapped[int] = mapped_column(Integer, nullable=False)

    __table_args__ = (
        UniqueConstraint("access_group_id", "device_id", "door_no", name="uq_group_device_door"),
    )


class AccessGroupMember(Base):
    __tablename__ = "access_group_members"

    access_group_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("access_groups.id", ondelete="CASCADE"), nullable=False, index=True
    )
    person_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("persons.id", ondelete="CASCADE"), nullable=False, index=True
    )

    __table_args__ = (
        UniqueConstraint("access_group_id", "person_id", name="uq_group_person"),
    )
