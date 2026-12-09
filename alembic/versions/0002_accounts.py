import sqlalchemy as sa
from alembic import op

from app.models import Base, UTCDateTime

revision = "0002_accounts"
down_revision = "0001_initial"
branch_labels = None
depends_on = None

NEW_TABLES = ["backup_codes", "terms_versions", "terms_acceptances", "user_files"]
NEW_COLUMNS = {
    "users": [
        ("avatar_ref", sa.JSON()),
        ("deactivated_at", UTCDateTime(timezone=True)),
        ("deletion_scheduled_at", UTCDateTime(timezone=True)),
    ],
    "user_identities": [("released_at", UTCDateTime(timezone=True))],
}


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    for table, columns in NEW_COLUMNS.items():
        existing = {item["name"] for item in inspector.get_columns(table)}
        for name, column_type in columns:
            if name not in existing:
                op.add_column(table, sa.Column(name, column_type, nullable=True))
    tables = [Base.metadata.tables[name] for name in NEW_TABLES]
    Base.metadata.create_all(bind=bind, tables=tables)


def downgrade():
    bind = op.get_bind()
    tables = [Base.metadata.tables[name] for name in reversed(NEW_TABLES)]
    Base.metadata.drop_all(bind=bind, tables=tables)
    for table, columns in NEW_COLUMNS.items():
        with op.batch_alter_table(table) as batch:
            for name, _ in columns:
                batch.drop_column(name)