from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import inspect, text


db = SQLAlchemy()


def ensure_alert_columns():
    """Add newer Alert columns to a pre-existing SQLite table when missing.

    db.create_all() never alters tables that already exist, so a database
    created before the analyst assignment feature keeps the old schema. This
    runs a small idempotent ALTER so upgrades do not need a manual migration.
    """
    inspector = inspect(db.engine)
    if "alert" not in inspector.get_table_names():
        return
    existing = {column["name"] for column in inspector.get_columns("alert")}
    if "assigned_to" not in existing:
        db.session.execute(text("ALTER TABLE alert ADD COLUMN assigned_to VARCHAR(120) DEFAULT ''"))
        db.session.commit()


def init_database(app):
    """Initialize SQLAlchemy and create or upgrade tables automatically."""
    db.init_app(app)
    with app.app_context():
        db.create_all()
        ensure_alert_columns()
