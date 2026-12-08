"""
013: ответы на сообщения в мессенджере (reply_to_id).
"""


def _column_exists(conn, table, column):
    cols = conn.execute(f'PRAGMA table_info({table})').fetchall()
    return any(row[1] == column for row in cols)


def up(conn):
    if not _column_exists(conn, 'messages', 'reply_to_id'):
        conn.execute(
            'ALTER TABLE messages '
            'ADD COLUMN reply_to_id INTEGER DEFAULT NULL '
            'REFERENCES messages (id) ON DELETE SET NULL'
        )