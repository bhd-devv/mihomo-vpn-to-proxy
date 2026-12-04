"""one proxy per server IP: store the WireGuard endpoint

Revision ID: 0002_proxy_endpoint
Revises: 0001_initial
"""

import sqlalchemy as sa
from alembic import op

revision = "0002_proxy_endpoint"
down_revision = "0001_initial"


def upgrade() -> None:
    op.add_column(
        "proxies", sa.Column("endpoint", sa.String(45), nullable=False, server_default="")
    )
    op.drop_constraint("uq_proxy_source_server", "proxies", type_="unique")
    op.create_unique_constraint(
        "uq_proxy_source_endpoint", "proxies", ["source_id", "server", "endpoint"]
    )


def downgrade() -> None:
    op.drop_constraint("uq_proxy_source_endpoint", "proxies", type_="unique")
    op.create_unique_constraint("uq_proxy_source_server", "proxies", ["source_id", "server"])
    op.drop_column("proxies", "endpoint")
