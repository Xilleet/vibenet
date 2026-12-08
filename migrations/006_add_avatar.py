"""
006: колонка avatar_path в users — путь к файлу аватарки.

Принцип: САМИ байты картинки хранятся на диске (static/uploads/avatars/),
а в базе — только строка-путь (например 'uploads/avatars/ab12....jpg'),
относительный корня static/. Почему путь, а не BLOB в базе:
база не пухнет на мегабайты, бэкапы лёгкие, а отдаёт файл Flask
статикой напрямую, минуя Python-код и базу.

SQLite не поддерживает ALTER TABLE ... ADD COLUMN IF NOT EXISTS,
поэтому сначала проверяем наличие колонки через PRAGMA table_info
(как в 002_add_password_hash). Старые пользователи получат NULL —
шаблон покажет вместо картинки букву-инициал.
"""


def _column_exists(conn, table, column):
    """Проверяет, есть ли колонка в таблице. Через PRAGMA table_info."""
    cols = conn.execute(f'PRAGMA table_info({table})').fetchall()
    return any(row[1] == column for row in cols)


def up(conn):
    if not _column_exists(conn, 'users', 'avatar_path'):
        conn.execute('ALTER TABLE users ADD COLUMN avatar_path TEXT DEFAULT NULL')
