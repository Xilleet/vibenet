"""
021: таблица reports — жалобы пользователей на публикации, комментарии
и профили. reporter_id — автор жалобы; пара
(target_type, target_id) — объект жалобы ('post'/'comment'/'profile' +
целочисленный id; для профиля это users.id). reason — фиксированная
причина из списка REPORT_REASONS в app.py. status: 'open' (новая),
'reviewed' (рассмотрена), 'dismissed' (отклонена).

UNIQUE-индекс (reporter_id, target_type, target_id) не даёт одному
пользователю жаловаться дважды на тот же объект — страхует от спама
жалобами на уровне схемы. Модераторская панель (SAFE-09, P1) — отдельная
задача; здесь только приём и хранение жалоб.
"""


def _table_exists(conn, table):
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
        (table,),
    ).fetchone()
    return row is not None


def up(conn):
    if not _table_exists(conn, 'reports'):
        conn.execute('''
            CREATE TABLE reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                reporter_id INTEGER NOT NULL,
                target_type TEXT NOT NULL
                    CHECK(target_type IN ('post', 'comment', 'profile')),
                target_id INTEGER NOT NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT('open')
                    CHECK(status IN ('open', 'reviewed', 'dismissed')),
                created_at TEXT NOT NULL,
                FOREIGN KEY (reporter_id) REFERENCES users(id)
            )
        ''')
        conn.execute(
            'CREATE INDEX idx_reports_status ON reports(status)'
        )
        conn.execute(
            'CREATE INDEX idx_reports_target ON reports(target_type, target_id)'
        )
        conn.execute(
            'CREATE UNIQUE INDEX idx_reports_one_per_reporter '
            'ON reports(reporter_id, target_type, target_id)'
        )
