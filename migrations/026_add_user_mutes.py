"""
026: таблица user_mutes — скрытие отдельных пользователей.

Односторонний «mute»: muter_id скрыл muted_id. Посты muted_id не появляются
в ленте muter_id (feed, ?tab=all и ?tab=friends). Стена профиля, список
друзей, поиск и сообщения НЕ затрагиваются — mute исключительно про ленту.
В отличие от user_blocks (SAFE-01), mute:
  * односторонний (B не знает, что A его замьютил);
  * не разрывает дружбу и не мешает переписке;
  * не скрывает контент при прямом заходе на профиль.

UNIQUE(muter_id, muted_id) — один mute на пару. CHECK(muter_id <> muted_id) —
нельзя замьютить себя. Индексы по muter_id (для feed-фильтра) и по паре
(для is_muted_by pre-check). Та же схема, что у user_blocks (миграция 015),
но без зеркального индекса по muted_id — он не нужен, mute однонаправлен.
"""


def up(conn):
    conn.execute('''
        CREATE TABLE IF NOT EXISTS user_mutes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            muter_id INTEGER NOT NULL,
            muted_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE (muter_id, muted_id),
            CHECK (muter_id <> muted_id),
            FOREIGN KEY (muter_id) REFERENCES users (id),
            FOREIGN KEY (muted_id) REFERENCES users (id)
        )
    ''')
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_user_mutes_muter
        ON user_mutes (muter_id)
    ''')
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_user_mutes_pair
        ON user_mutes (muter_id, muted_id)
    ''')
