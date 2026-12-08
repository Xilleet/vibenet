"""
014: закреплённая запись на стене профиля (users.pinned_post_id).
"""


def _column_exists(conn, table, column):
    cols = conn.execute(f'PRAGMA table_info({table})').fetchall()
    return any(row[1] == column for row in cols)


def up(conn):
    if not _column_exists(conn, 'users', 'pinned_post_id'):
        conn.execute(
            'ALTER TABLE users '
            'ADD COLUMN pinned_post_id INTEGER DEFAULT NULL '
            'REFERENCES posts (id) ON DELETE SET NULL'
        )