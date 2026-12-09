"""
025: колонка users.session_version — «Завершение всех активных
сессий». INTEGER NOT NULL DEFAULT 0.

Механика: Flask использует подписанные cookie-сессии (нет server-side store),
поэтому «разлогинить всех» делается через версию. При входе в сессию пишется
session['session_version'] = users.session_version. Перед require_auth
before_request validate_session_version сравнивает с текущим значением в БД:
если версия в сессии МЕНЬШЕ — значит, пользователь (или админ) инкрементировал
users.session_version после того, как эта cookie была выдана → сессия сбрасывается,
обладатель устаревшей cookie становится анонимом.

POST /settings/sessions/revoke-all (CSRF, auth): инкремент users.session_version,
затем перештамповка ТЕКУЩЕЙ сессии новым значением — текущий браузер остаётся
в залоге, остальные (украденная cookie на другом устройстве, забытый логин
на чужом компе) выкидываются при следующем запросе.

Почему инкремент, а не random token: проще, монотонно, одно число. Сравнение
«session_version < db_version» корректно даже при нескольких последовательных
revoke (каждый инкремент валит все предыдущие сессии, включая те, что были
перештампованы в прошлый раз — но текущая получает свежую версию и живёт).
"""


def _column_exists(conn, table, column):
    cols = conn.execute(f'PRAGMA table_info({table})').fetchall()
    return any(row[1] == column for row in cols)


def up(conn):
    if not _column_exists(conn, 'users', 'session_version'):
        conn.execute(
            'ALTER TABLE users ADD COLUMN session_version '
            'INTEGER NOT NULL DEFAULT 0'
        )
