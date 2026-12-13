"""
035: закреплённые сообщения в диалогах 1-на-1 (pinned_messages, MSG-06).

Пара (user_a_id, user_b_id) хранится в каноническом порядке user_a_id < user_b_id,
поэтому UNIQUE гарантирует не более одного закреплённого сообщения на диалог.
"""


def up(conn):
    conn.execute('''
        CREATE TABLE IF NOT EXISTS pinned_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_a_id INTEGER NOT NULL,
            user_b_id INTEGER NOT NULL,
            message_id INTEGER NOT NULL,
            pinned_by_id INTEGER NOT NULL,
            pinned_at TEXT NOT NULL,
            UNIQUE (user_a_id, user_b_id),
            CHECK (user_a_id < user_b_id),
            FOREIGN KEY (user_a_id) REFERENCES users (id),
            FOREIGN KEY (user_b_id) REFERENCES users (id),
            FOREIGN KEY (message_id) REFERENCES messages (id),
            FOREIGN KEY (pinned_by_id) REFERENCES users (id)
        )
    ''')
    conn.execute('''
        CREATE INDEX IF NOT EXISTS idx_pinned_messages_msg
        ON pinned_messages (message_id)
    ''')