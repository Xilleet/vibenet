"""
010: уведомления (лайки, комментарии, заявки и дружба).

Индекс (user_id, is_read, id) обслуживает и счётчик непрочитанных
в шапке, и список последних уведомлений пользователя.
"""


def up(conn):
    conn.execute('''
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            actor_id INTEGER NOT NULL,
            kind TEXT NOT NULL
                CHECK (kind IN ('like', 'comment', 'friend_request', 'friend_accept')),
            post_id INTEGER DEFAULT NULL,
            is_read INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            CHECK (user_id <> actor_id),
            FOREIGN KEY (user_id) REFERENCES users (id),
            FOREIGN KEY (actor_id) REFERENCES users (id),
            FOREIGN KEY (post_id) REFERENCES posts (id)
        )
    ''')
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_notifications_user
        ON notifications (user_id, is_read, id DESC)
    ''')