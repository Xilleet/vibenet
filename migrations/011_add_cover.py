"""
011: колонка cover_path в users — обложка профиля.

Байты лежат в static/uploads/covers/, в базе — относительный путь
(NULL = стандартный синий градиент).
"""


def _column_exists(conn, table, column):
    cols = conn.execute(f'PRAGMA table_info({table})').fetchall()
    return any(row[1] == column for row in cols)


def up(conn):
    if not _column_exists(conn, 'users', 'cover_path'):
        conn.execute('ALTER TABLE users ADD COLUMN cover_path TEXT DEFAULT NULL')