"""
029: время последнего редактирования сообщения (messages.edited_at).
NULL = сообщение не редактировалось.
"""


def _column_exists(conn, table, column):
    cols = conn.execute(f'PRAGMA table_info({table})').fetchall()
    return any(row[1] == column for row in cols)


def up(conn):
    if not _column_exists(conn, 'messages', 'edited_at'):
        conn.execute(
            'ALTER TABLE messages ADD COLUMN edited_at TEXT DEFAULT NULL'
        )