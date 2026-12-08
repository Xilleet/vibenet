"""
007: друзья.

Дружба А и Б хранится ОДНОЙ строкой: кто отправил заявку (requester_id),
кому (addressee_id) и её судьба (status). Направление строки подсказывает,
чья это заявка: viewer — инициатор, значит исходящая; иначе — входящая.

Два CHECK держат порядок даже при баге в коде (та же философия, что
UNIQUE у лайков):
  * status IN ('pending', 'accepted') — мусорный статус не запишется;
  * requester_id <> addressee_id       — дружба с самим собой невозможна.
UNIQUE(requester_id, addressee_id) не даёт отправить одну и ту же заявку
дважды. «Уникальность в обе стороны» (чтобы не жили одновременно строки
(A, B) и (B, A)) SQLite в constraints выразить не может — за этим следит
код: INSERT делается только из состояния none, которое проверяется
SELECT'ом в обе стороны (см. friendship_state в app.py).

Отклонённая заявка не хранится — строка просто удаляется: «история
отказов» соцсети не нужна, а NULL-статус в CHECK не вписан намеренно.

Индексы по обеим сторонам закрывают оба главных запроса:
  * (addressee_id, status) — «мои входящие заявки» и «мои друзья»;
  * (requester_id, status) — исходящие и «друзья инициатора».
CREATE TABLE / INDEX IF NOT EXISTS — идемпотентность, как и везде.
"""


def up(conn):
    conn.execute('''
        CREATE TABLE IF NOT EXISTS friendships (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            requester_id INTEGER NOT NULL,
            addressee_id INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending'
                CHECK (status IN ('pending', 'accepted')),
            created_at TEXT NOT NULL,
            UNIQUE (requester_id, addressee_id),
            CHECK (requester_id <> addressee_id),
            FOREIGN KEY (requester_id) REFERENCES users (id),
            FOREIGN KEY (addressee_id) REFERENCES users (id)
        )
    ''')
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_friendships_addressee
        ON friendships (addressee_id, status)
    ''')
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_friendships_requester
        ON friendships (requester_id, status)
    ''')
