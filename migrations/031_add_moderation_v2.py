"""
031: скрытие контента модератором (posts.is_hidden, comments.is_hidden)
и журнал действий модераторов (moderation_actions, SAFE-10).
"""


def _column_exists(conn, table, column):
    cols = conn.execute(f'PRAGMA table_info({table})').fetchall()
    return any(row[1] == column for row in cols)


def up(conn):
    if not _column_exists(conn, 'posts', 'is_hidden'):
        conn.execute(
            'ALTER TABLE posts ADD COLUMN is_hidden INTEGER NOT NULL DEFAULT 0'
        )
    if not _column_exists(conn, 'comments', 'is_hidden'):
        conn.execute(
            'ALTER TABLE comments ADD COLUMN is_hidden INTEGER NOT NULL DEFAULT 0'
        )
    conn.execute('''
        CREATE TABLE IF NOT EXISTS moderation_actions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor_id INTEGER NOT NULL,
            action TEXT NOT NULL,
            target_type TEXT NOT NULL,
            target_id INTEGER NOT NULL,
            details TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            FOREIGN KEY (actor_id) REFERENCES users (id)
        )
    ''')
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_moderation_actions_created
        ON moderation_actions (id DESC)
    ''')