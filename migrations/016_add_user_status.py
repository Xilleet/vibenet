"""
016: колонка status в таблице users (текстовый статус под именем).
"""


def _column_exists(conn, table, column):
    cols = conn.execute(f'PRAGMA table_info({table})').fetchall()
    return any(row[1] == column for row in cols)


def up(conn):
    if not _column_exists(conn, 'users', 'status'):
        conn.execute('ALTER TABLE users ADD COLUMN status TEXT DEFAULT ""')