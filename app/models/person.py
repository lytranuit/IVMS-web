from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class PersonCard(Base):
    __tablename__ = "person_cards"

    person_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("persons.id", ondelete="CASCADE"), nullable=False, index=True
    )
    card_no: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    card_type: Mapped[str] = mapped_column(String(32), default="normalCard", nullable=False)
    note: Mapped[str | None] = mapped_column(String(255), nullable=True)


class PersonFingerprint(Base):
    __tablename__ = "person_fingerprints"

    person_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("persons.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finger_no: Mapped[int] = mapped_column(Integer, nullable=False)
    finger_type: Mapped[str] = mapped_column(String(32), default="normalFP", nullable=False)
    template_data: Mapped[str] = mapped_column(Text, nullable=False)
    quality: Mapped[int | None] = mapped_column(Integer, nullable=True)
    source_device: Mapped[str | None] = mapped_column(String(128), nullable=True)

    __table_args__ = (
        UniqueConstraint("person_id", "finger_no", name="uq_person_finger_no"),
    )


class Person(Base):
    __tablename__ = "persons"

    employee_no: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(128), nullable=False)
    gender: Mapped[str | None] = mapped_column(String(16), nullable=True)
    folder_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("person_folders.id", ondelete="SET NULL"), nullable=True, index=True
    )
    phone: Mapped[str | None] = mapped_column(String(50), nullable=True)
    email: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="active", nullable=False)
    validity_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    validity_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    pin: Mapped[str | None] = mapped_column(String(32), nullable=True)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    face_image_path: Mapped[str | None] = mapped_column(String(255), nullable=True)
    sync_status: Mapped[str] = mapped_column(String(20), default="none", nullable=False)
    sync_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    cards: Mapped[list[PersonCard]] = relationship(
        "PersonCard", cascade="all, delete-orphan", lazy="selectin"
    )
    fingerprints: Mapped[list[PersonFingerprint]] = relationship(
        "PersonFingerprint",
        cascade="all, delete-orphan",
        lazy="selectin",
        order_by="PersonFingerprint.finger_no",
    )
