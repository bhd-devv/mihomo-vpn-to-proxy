"""self-healing counters: consecutive failures, moves, last success

Revision ID: 0003_proxy_healing
Revises: 0002_proxy_endpoint
"""

import sqlalchemy as sa
from alembic import op

revision = "0003_proxy_healing"
down_revision = "0002_proxy_endpoint"


def upgrade() -> None:
    op.add_column(
        "proxies", sa.Column("failures", sa.Integer(), nullable=False, server_default="0")
    )
    op.add_column("proxies", sa.Column("moves", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("proxies", sa.Column("last_ok_at", sa.DateTime(timezone=True), nullable=True))
    # Proxies that are working now count as having worked.
    op.execute("UPDATE proxies SET last_ok_at = checked_at WHERE status = 'ready'")


def downgrade() -> None:
    op.drop_column("proxies", "last_ok_at")
    op.drop_column("proxies", "moves")
    op.drop_column("proxies", "failures")
