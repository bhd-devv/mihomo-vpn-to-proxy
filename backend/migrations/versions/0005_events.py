"""notifications: events table and the last seen exit IP

Revision ID: 0005_events
Revises: 0004_proxy_queue
"""

import sqlalchemy as sa
from alembic import op

revision = "0005_events"
down_revision = "0004_proxy_queue"


def upgrade() -> None:
    op.add_column("proxies", sa.Column("last_exit_ip", sa.String(45), nullable=True))
    op.execute("UPDATE proxies SET last_exit_ip = exit_ip")
    op.create_table(
        "events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("proxy_id", sa.Uuid(), nullable=True),
        sa.Column("proxy_name", sa.String(120), nullable=False),
        sa.Column("data", sa.Text(), nullable=False),
        sa.Column("read", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.create_index("ix_events_created_at", "events", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_events_created_at", table_name="events")
    op.drop_table("events")
    op.drop_column("proxies", "last_exit_ip")
