"""
032: одноразовые короткоживущие токены для служебного входа из CLI (--admin / --moderator).
В БД хранится только SHA-256 хеш токена; токен гасится сразу при первом переходе.
"""


def up(conn):
    conn.execute('''
        CREATE TABLE IF NOT EXISTS staff_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            token_hash TEXT UNIQUE NOT NULL,
            user_id INTEGER NOT NULL,
            expires_at TEXT NOT NULL,
            used_at TEXT DEFAULT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    ''')
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_staff_tokens_hash
        ON staff_tokens (token_hash)
    ''')