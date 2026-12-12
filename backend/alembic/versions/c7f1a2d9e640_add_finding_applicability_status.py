"""add finding applicability status

Revision ID: c7f1a2d9e640
Revises: 50cace4b8d92
Create Date: 2026-12-12
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "c7f1a2d9e640"
down_revision: Union[str, Sequence[str], None] = "50cace4b8d92"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "findings",
        sa.Column(
            "applicability_status",
            sa.String(length=30),
            server_default="unknown",
            nullable=False,
        ),
    )
    op.create_index(
        "ix_findings_applicability_status",
        "findings",
        ["applicability_status"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_findings_applicability_status", table_name="findings")
    op.drop_column("findings", "applicability_status")
