"""Idempotent migration script for announcement and announcement_seen tables."""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from sqlalchemy import text
from SF import app, db


MIGRATION_STATEMENTS = [
    """
    CREATE TABLE IF NOT EXISTS announcement (
        id SERIAL PRIMARY KEY,
        title VARCHAR(200) NOT NULL,
        summary TEXT NULL,
        category VARCHAR(30) NOT NULL DEFAULT 'duyuru',
        target_scope VARCHAR(40) NOT NULL DEFAULT 'all',
        cta_text VARCHAR(80) NULL,
        cta_url VARCHAR(255) NULL,
        show_banner BOOLEAN NOT NULL DEFAULT FALSE,
        is_pinned BOOLEAN NOT NULL DEFAULT FALSE,
        is_active BOOLEAN NOT NULL DEFAULT TRUE,
        starts_at TIMESTAMP NULL,
        expires_at TIMESTAMP NULL,
        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS announcement_seen (
        user_id INTEGER PRIMARY KEY REFERENCES "user"(id) ON DELETE CASCADE,
        last_seen_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_announcement_active_created
    ON announcement (is_active, created_at DESC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_announcement_banner
    ON announcement (show_banner, is_active, created_at DESC)
    """,
]


def run_migration():
    with app.app_context():
        for stmt in MIGRATION_STATEMENTS:
            db.session.execute(text(stmt))
        db.session.commit()
        print("ANNOUNCEMENT_MIGRATION_OK")


if __name__ == '__main__':
    run_migration()
