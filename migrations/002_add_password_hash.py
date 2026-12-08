"""
002: добавляем авторизацию — колонка password_hash и пароли для сидов.

Сценарии:
1. Свежая установка. Миграция 001 только что создала users БЕЗ password_hash
   и засеяла ivan/maria/alex без паролей. Эта миграция добавляет колонку
   и проставляет им пароли.

2. Старая база от первой версии проекта. Таблица users существует без
   password_hash, в ней те же ivan/maria/alex. Сценарий идентичен:
   добавляем колонку, проставляем пароли.

3. База уже мигрирована (колонка есть, пароли есть). Миграция ничего не
   делает — проверка _column_exists пропускает ALTER TABLE, проверка
   row[0] пропускает UPDATE. Идемпотентность.

SQLite не поддерживает ALTER TABLE ... ADD COLUMN IF NOT EXISTS,
поэтому сначала проверяем наличие колонки через PRAGMA table_info.
"""

from werkzeug.security import generate_password_hash

# Пароли тестовых аккаунтов — открыто, только для пет-проекта.
# В реальном проде так делать нельзя: пароли сидов должны задаваться
# через переменные окружения, а не храниться в коде.
SEED_PASSWORDS = {
    'ivan': 'ivan123',
    'maria': 'maria123',
    'alex': 'alex123',
}


def _column_exists(conn, table, column):
    """Проверяет, есть ли колонка в таблице. Через PRAGMA table_info."""
    cols = conn.execute(f'PRAGMA table_info({table})').fetchall()
    return any(row[1] == column for row in cols)


def up(conn):
    # 1. Добавляем колонку password_hash, если её ещё нет.
    if not _column_exists(conn, 'users', 'password_hash'):
        conn.execute('ALTER TABLE users ADD COLUMN password_hash TEXT DEFAULT NULL')

    # 2. Проставляем пароли тестовым пользователям, у которых их нет.
    # row[0] — это password_hash. Если NULL/пусто — обновляем.
    for username, password in SEED_PASSWORDS.items():
        row = conn.execute(
            'SELECT password_hash FROM users WHERE username = ?', (username,)
        ).fetchone()
        if row and not row[0]:
            conn.execute(
                'UPDATE users SET password_hash = ? WHERE username = ?',
                (generate_password_hash(password), username)
            )
