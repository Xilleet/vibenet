"""
017: форма аватара (avatar_shape) и путь к квадратной миниатюре (avatar_thumb_path).
"""


def _column_exists(conn, table, column):
    cols = conn.execute(f'PRAGMA table_info({table})').fetchall()
    return any(row[1] == column for row in cols)


def up(conn):
    if not _column_exists(conn, 'users', 'avatar_shape'):
        conn.execute('ALTER TABLE users ADD COLUMN avatar_shape TEXT DEFAULT "squircle"')
    if not _column_exists(conn, 'users', 'avatar_thumb_path'):
        conn.execute('ALTER TABLE users ADD COLUMN avatar_thumb_path TEXT DEFAULT NULL')