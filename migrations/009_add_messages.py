"""
009: мессенджер (личные сообщения 1-на-1).

messages хранит переписку между пользователями: sender_id -> receiver_id.
CHECK (sender_id <> receiver_id) запрещает писать самому себе.
Индексы:
  * (sender_id, receiver_id, id) — история диалога;
  * (receiver_id, is_read)       — быстрый подсчёт непрочитанных для бейджа.
"""


def up(conn):
    conn.execute('''
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_id INTEGER NOT NULL,
            receiver_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            is_read INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            CHECK (sender_id <> receiver_id),
            FOREIGN KEY (sender_id) REFERENCES users (id),
            FOREIGN KEY (receiver_id) REFERENCES users (id)
        )
    ''')
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_messages_pair
        ON messages (sender_id, receiver_id, id)
    ''')
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_messages_unread
        ON messages (receiver_id, is_read)
    ''')