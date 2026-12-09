"""
015: блокировка пользователей (user_blocks).

Хранит факт блокировки: blocker_id заблокировал blocked_id.
UNIQUE(blocker_id, blocked_id) предотвращает дубликаты.
CHECK(blocker_id <> blocked_id) исключает самоблокировку.
"""


def up(conn):
    conn.execute('''
        CREATE TABLE IF NOT EXISTS user_blocks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            blocker_id INTEGER NOT NULL,
            blocked_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE (blocker_id, blocked_id),
            CHECK (blocker_id <> blocked_id),
            FOREIGN KEY (blocker_id) REFERENCES users (id),
            FOREIGN KEY (blocked_id) REFERENCES users (id)
        )
    ''')
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_user_blocks_blocker
        ON user_blocks (blocker_id)
    ''')
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_user_blocks_blocked
        ON user_blocks (blocked_id)
    ''')
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_user_blocks_pair
        ON user_blocks (blocker_id, blocked_id)
    ''')