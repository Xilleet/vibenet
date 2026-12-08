"""
003: индексы для ленты и стены.

Без индексов каждый просмотр ленты (ORDER BY created_at DESC + LIMIT)
и каждой стены (WHERE user_id = ?) сканирует таблицу posts ЦЕЛИКОМ.
На десятках постов незаметно, на тысячах — уже ощутимо.

Индекс по (created_at DESC, id DESC) в точности совпадает с сортировкой
ленты: SQLite читает готовый порядок прямо из индекса и обрезает LIMIT,
не сортируя ничего. Составной ключ с id заодно обслуживает тай-брейк.

Индекс по user_id обслуживает выборку стены профиля.

CREATE INDEX IF NOT EXISTS — идемпотентность, как и в предыдущих миграциях.
"""


def up(conn):
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_posts_created_at
        ON posts (created_at DESC, id DESC)
    ''')
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_posts_user_id
        ON posts (user_id)
    ''')
