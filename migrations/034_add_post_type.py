"""
034: типы публикаций (posts.post_type — POST-03 / FEED-02).

Значение по умолчанию 'post' сохраняет текущее поведение для всех
существующих записей. Индекс обслуживает фильтрацию ленты по типу.
"""


def _column_exists(conn, table, column):
    cols = conn.execute(f'PRAGMA table_info({table})').fetchall()
    return any(row[1] == column for row in cols)


def up(conn):
    if not _column_exists(conn, 'posts', 'post_type'):
        conn.execute(
            "ALTER TABLE posts ADD COLUMN post_type TEXT NOT NULL DEFAULT 'post'"
        )
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_posts_type_feed
        ON posts (in_feed, is_hidden, post_type, id DESC)
    ''')