"""initial schema compatibility revision (tables ensured via ORM metadata)

Revision ID: 0001
Revises:
Create Date: 2026-06-01
"""
from typing import Sequence, Union

revision: str = "0001"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
