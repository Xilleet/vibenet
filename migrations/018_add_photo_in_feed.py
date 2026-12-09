"""
018: колонка in_feed в posts — отделяет посты стены/ленты от отдельно загруженных фото.

in_feed = 1 (по умолчанию) — обычный пост (показывается в ленте, поиске и на стене;
    если у него есть image_path, попадает также в «Фотографии»).
in_feed = 0 — фотография, загруженная отдельно в галерею (живёт в «Фотографиях»,
    поддерживает лайки и комментарии, не засоряет общую ленту и стену).
"""


def _column_exists(conn, table, column):
    cols = conn.execute(f'PRAGMA table_info({table})').fetchall()
    return any(row[1] == column for row in cols)


def up(conn):
    if not _column_exists(conn, 'posts', 'in_feed'):
        conn.execute(
            'ALTER TABLE posts ADD COLUMN in_feed INTEGER NOT NULL DEFAULT 1'
        )
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_posts_user_in_feed
        ON posts (user_id, in_feed, id DESC)
    ''')