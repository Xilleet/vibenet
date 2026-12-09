"""
022: колонки privacy_dm и privacy_friends_list в users — первые две
настройки приватности. 
Значения 'everyone' / 'friends' / 'nobody'; по умолчанию 'everyone', поэтому
текущее поведение сохраняется (никто ничего не теряет). privacy_dm — кто
может отправлять личные сообщения (enforce в /messages/<username>);
privacy_friends_list — кто видит список друзей (enforce в
/friends/<username>). Остальные параметры приватности (онлайн, комменты,
фото, упоминания) — в PROF-10, дальше; здесь закладывается инфраструктура
(колонки + хелпер privacy_allows + страница /settings/privacy).
"""


def _column_exists(conn, table, column):
    cols = conn.execute(f'PRAGMA table_info({table})').fetchall()
    return any(row[1] == column for row in cols)


def up(conn):
    if not _column_exists(conn, 'users', 'privacy_dm'):
        conn.execute(
            "ALTER TABLE users ADD COLUMN privacy_dm TEXT DEFAULT 'everyone'"
        )
    if not _column_exists(conn, 'users', 'privacy_friends_list'):
        conn.execute(
            "ALTER TABLE users ADD COLUMN privacy_friends_list "
            "TEXT DEFAULT 'everyone'"
        )
