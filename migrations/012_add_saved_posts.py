"""
012: сохранённые публикации (закладки).

UNIQUE(user_id, post_id) запрещает сохранять один пост дважды.
Индекс (user_id, id DESC) отдаёт закладки от свежих к старым.
"""


def up(conn):
    conn.execute('''
        CREATE TABLE IF NOT EXISTS saved_posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            post_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE (user_id, post_id),
            FOREIGN KEY (user_id) REFERENCES users (id),
            FOREIGN KEY (post_id) REFERENCES posts (id)
        )
    ''')
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_saved_posts_user
        ON saved_posts (user_id, id DESC)
    ''')