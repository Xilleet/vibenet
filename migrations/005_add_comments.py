"""
005: комментарии.

comments — классическая связь один-ко-многим: у поста много комментариев,
комментарий принадлежит ровно одному посту. Вложенные комментарии
(комментарий на комментарий) — возможное усложнение в будущем, здесь
плоский список, как в ВК.

FOREIGN KEY + PRAGMA foreign_keys = ON (см. db.py) гарантируют: комментарий
можно оставить только под существующим постом и только от существующего
пользователя. Длина не ограничивается схемой — это валидация в app.py
(COMMENTS_MAX_LEN).

Индекс (post_id, created_at, id) обслуживает выборку «все комментарии
поста от старых к новым»: WHERE post_id = ? ORDER BY created_at, id —
SQLite читает готовый порядок прямо из индекса, без сортировки.

CREATE TABLE IF NOT EXISTS / CREATE INDEX IF NOT EXISTS — идемпотентность,
как и во всех предыдущих миграциях.
"""


def up(conn):
    conn.execute('''
        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            post_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id),
            FOREIGN KEY (post_id) REFERENCES posts (id)
        )
    ''')
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_comments_post_id
        ON comments (post_id, created_at, id)
    ''')
