"""merge the Day 3 verification and security-event migration heads

Revision ID: f3a91c7d2e84
Revises: 86afce66add4, d91b7a6c4e20
"""

revision = "f3a91c7d2e84"
down_revision = ("86afce66add4", "d91b7a6c4e20")
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Both parent migrations are additive and are applied before this merge.
    pass


def downgrade() -> None:
    # Parent migrations remain independently reversible by Alembic.
    pass
