"""
033: коллекции закладок (collections и collection_posts, SAVE-03 / SAVE-04).
Позволяет организовывать сохранённые посты по тематическим папкам.
"""


def up(conn):
    conn.execute('''
        CREATE TABLE IF NOT EXISTS collections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE (user_id, title),
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    ''')
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_collections_user
        ON collections (user_id, id ASC)
    ''')
    conn.execute('''
        CREATE TABLE IF NOT EXISTS collection_posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            collection_id INTEGER NOT NULL,
            post_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE (collection_id, post_id),
            FOREIGN KEY (collection_id) REFERENCES collections (id),
            FOREIGN KEY (post_id) REFERENCES posts (id)
        )
    ''')
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_collection_posts_col
        ON collection_posts (collection_id, post_id)
    ''')
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_collection_posts_post
        ON collection_posts (post_id)
    ''')