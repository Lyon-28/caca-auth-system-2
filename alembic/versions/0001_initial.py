from alembic import op

from app.models import Base

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None

PHASE_ONE_TABLES = ["tenants", "users", "user_identities", "sessions", "refresh_tokens", "audit_log"]


def upgrade():
    bind = op.get_bind()
    tables = [Base.metadata.tables[name] for name in PHASE_ONE_TABLES]
    Base.metadata.create_all(bind=bind, tables=tables)


def downgrade():
    bind = op.get_bind()
    tables = [Base.metadata.tables[name] for name in reversed(PHASE_ONE_TABLES)]
    Base.metadata.drop_all(bind=bind, tables=tables)