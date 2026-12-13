"""
030: опросы в публикациях (polls, poll_options, poll_votes).

Один пост может содержать до одного опроса (UNIQUE post_id).
UNIQUE(poll_id, option_id, user_id) в poll_votes страхует от повторного
голоса за один вариант; для одиночных опросов (multiple=0) код дополнительно
сбрасывает предыдущий выбор пользователя перед новой записью.
"""


def up(conn):
    conn.execute('''
        CREATE TABLE IF NOT EXISTS polls (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            post_id INTEGER NOT NULL UNIQUE,
            question TEXT NOT NULL,
            multiple INTEGER NOT NULL DEFAULT 0,
            is_closed INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            FOREIGN KEY (post_id) REFERENCES posts (id)
        )
    ''')
    conn.execute('''
        CREATE TABLE IF NOT EXISTS poll_options (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            poll_id INTEGER NOT NULL,
            label TEXT NOT NULL,
            sort_order INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (poll_id) REFERENCES polls (id)
        )
    ''')
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_poll_options_poll
        ON poll_options (poll_id, sort_order, id)
    ''')
    conn.execute('''
        CREATE TABLE IF NOT EXISTS poll_votes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            poll_id INTEGER NOT NULL,
            option_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE (poll_id, option_id, user_id),
            FOREIGN KEY (poll_id) REFERENCES polls (id),
            FOREIGN KEY (option_id) REFERENCES poll_options (id),
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    ''')
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_poll_votes_poll
        ON poll_votes (poll_id, user_id)
    ''')