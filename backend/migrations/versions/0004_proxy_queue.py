"""staggered activation of new proxies

Revision ID: 0004_proxy_queue
Revises: 0003_proxy_healing
"""

import sqlalchemy as sa
from alembic import op

revision = "0004_proxy_queue"
down_revision = "0003_proxy_healing"


def upgrade() -> None:
    op.add_column("proxies", sa.Column("activate_at", sa.DateTime(timezone=True), nullable=True))
    op.execute("UPDATE proxies SET activate_at = created_at")


def downgrade() -> None:
    op.execute("UPDATE proxies SET status = 'pending' WHERE status = 'queued'")
    op.drop_column("proxies", "activate_at")
