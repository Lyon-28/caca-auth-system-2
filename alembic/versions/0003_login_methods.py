from alembic import op

from app.models import Base

revision = "0003_login_methods"
down_revision = "0002_accounts"
branch_labels = None
depends_on = None

NEW_TABLES = ["passkey_credentials", "signing_keys", "oidc_clients"]


def upgrade():
    bind = op.get_bind()
    tables = [Base.metadata.tables[name] for name in NEW_TABLES]
    Base.metadata.create_all(bind=bind, tables=tables)


def downgrade():
    bind = op.get_bind()
    tables = [Base.metadata.tables[name] for name in reversed(NEW_TABLES)]
    Base.metadata.drop_all(bind=bind, tables=tables)