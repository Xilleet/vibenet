"""
028: единая таблица reactions (для постов и сообщений мессенджера).

UNIQUE(user_id, target_type, target_id) — один пользователь может поставить
одну реакцию на объект (повторный клик по той же снимает её, клик по другой
переключает). Существующие лайки из likes переносятся как '❤️', сама таблица
likes остаётся нетронутой для совместимости.
"""


def up(conn):
    conn.execute('''
        CREATE TABLE IF NOT EXISTS reactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            target_type TEXT NOT NULL
                CHECK (target_type IN ('post', 'comment', 'message')),
            target_id INTEGER NOT NULL,
            emoji TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE (user_id, target_type, target_id),
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    ''')
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_reactions_target
        ON reactions (target_type, target_id, id)
    ''')
    conn.execute('''
        INSERT OR IGNORE INTO reactions (user_id, target_type, target_id, emoji, created_at)
        SELECT user_id, 'post', post_id, '❤️', created_at FROM likes
    ''')