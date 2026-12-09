"""
019: колонки birthday и city в таблице users — редактируемые поля блока
«Подробная информация» профиля. Inline-редактирование по клику
по образцу текстового статуса (миграция 016): храним как TEXT, пустое
значение означает «не указано». «Дата регистрации» отдельной колонки не
получает — она берётся из существующего users.created_at и не редактируется.
"""


def _column_exists(conn, table, column):
    cols = conn.execute(f'PRAGMA table_info({table})').fetchall()
    return any(row[1] == column for row in cols)


def up(conn):
    if not _column_exists(conn, 'users', 'birthday'):
        conn.execute('ALTER TABLE users ADD COLUMN birthday TEXT DEFAULT ""')
    if not _column_exists(conn, 'users', 'city'):
        conn.execute('ALTER TABLE users ADD COLUMN city TEXT DEFAULT ""')
