"""
004: лайки.

Таблица likes — связь многие-ко-многим между пользователями и постами.
UNIQUE(user_id, post_id) на уровне схемы не даёт одному человеку лайкнуть
один пост дважды, даже если прикладной код где-то ошибётся: повторная
вставка упадёт с IntegrityError, а не создаст дубликат.

Внешние ключи на users и posts + PRAGMA foreign_keys = ON (см. db.py)
не дают поставить лайк несуществующему посту или «не-пользователю».

CREATE TABLE IF NOT EXISTS — идемпотентность, как и во всех миграциях.
"""


def up(conn):
    conn.execute('''
        CREATE TABLE IF NOT EXISTS likes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            post_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE (user_id, post_id),
            FOREIGN KEY (user_id) REFERENCES users (id),
            FOREIGN KEY (post_id) REFERENCES posts (id)
        )
    ''')
