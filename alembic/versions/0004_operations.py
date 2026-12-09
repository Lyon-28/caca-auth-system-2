import sqlalchemy as sa
from alembic import op

from app.models import Base

revision = "0004_operations"
down_revision = "0003_login_methods"
branch_labels = None
depends_on = None

NEW_TABLES = [
    "api_keys",
    "webhooks",
    "webhook_deliveries",
    "ip_rules",
    "login_fingerprints",
    "usage_records",
]


def upgrade():
    bind = op.get_bind()
    tables = [Base.metadata.tables[name] for name in NEW_TABLES]
    Base.metadata.create_all(bind=bind, tables=tables)
    existing = {item["name"] for item in sa.inspect(bind).get_indexes("audit_log")}
    if "ix_audit_log_created_at" not in existing:
        op.create_index("ix_audit_log_created_at", "audit_log", ["created_at"])


def downgrade():
    bind = op.get_bind()
    op.drop_index("ix_audit_log_created_at", table_name="audit_log")
    tables = [Base.metadata.tables[name] for name in reversed(NEW_TABLES)]
    Base.metadata.drop_all(bind=bind, tables=tables)