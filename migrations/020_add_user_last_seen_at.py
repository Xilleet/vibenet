"""
020: колонка last_seen_at в таблице users — время последней активности
для online-статуса друзей (PROF-13). Обновляется heartbeat-хуком
update_presence() в before_request (троттлинг ~60с через session).
Пустое значение = «не в сети». is_online() считает онлайн при
last_seen_at свежее 5 минут.
"""


def _column_exists(conn, table, column):
    cols = conn.execute(f'PRAGMA table_info({table})').fetchall()
    return any(row[1] == column for row in cols)


def up(conn):
    if not _column_exists(conn, 'users', 'last_seen_at'):
        conn.execute('ALTER TABLE users ADD COLUMN last_seen_at TEXT DEFAULT ""')
