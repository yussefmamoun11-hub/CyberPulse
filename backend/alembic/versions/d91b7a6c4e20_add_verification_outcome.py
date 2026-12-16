"""add verification outcome

Revision ID: d91b7a6c4e20
Revises: c7f1a2d9e640
"""

from alembic import op
import sqlalchemy as sa


revision = "d91b7a6c4e20"
down_revision = "c7f1a2d9e640"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "verification_records",
        sa.Column("outcome", sa.String(length=30), nullable=True),
    )

    op.execute(
        """
        UPDATE verification_records
        SET outcome = CASE
            WHEN is_resolved IS TRUE THEN 'VERIFIED_FIXED'
            ELSE 'NEEDS_REVIEW'
        END
        """
    )

    op.alter_column(
        "verification_records",
        "outcome",
        existing_type=sa.String(length=30),
        nullable=False,
        server_default="NEEDS_REVIEW",
    )


def downgrade() -> None:
    op.drop_column("verification_records", "outcome")
