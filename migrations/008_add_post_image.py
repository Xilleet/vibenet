"""
008: колонка image_path в posts — путь к картинке поста.

Та же схема, что и у аватарок: байты лежат в static/uploads/posts/,
а в базе хранится относительный путь (или NULL, если пост без фото).
"""


def _column_exists(conn, table, column):
    cols = conn.execute(f'PRAGMA table_info({table})').fetchall()
    return any(row[1] == column for row in cols)


def up(conn):
    if not _column_exists(conn, 'posts', 'image_path'):
        conn.execute('ALTER TABLE posts ADD COLUMN image_path TEXT DEFAULT NULL')