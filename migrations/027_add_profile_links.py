"""
027: колонки website, telegram, vk_url в users — дополнительные ссылки
профиля. TEXT DEFAULT "" — пустое значение означает «не указано»,
как у birthday/city (миграция 019). Inline-редактируются по клику, как поля
«Подробной информации», но рендерятся как кликабельные <a> (отдельный partial
_profile_link_field.html и роут profile_link — URL/handle требуют
нормализации и валидации, которой нет у простых текстовых полей).

website — полный URL (https://...); если введён bare domain — сервер
дописывает https://. telegram — username без @, валидируется как
[a-z0-9_]{5,32}. vk_url — VK URL или numeric id, нормализуется к
https://vk.com/... . Подробности нормализации — в app.py (PROFILE_LINK_FIELDS
+ хелперы _normalize_website / _normalize_telegram / _normalize_vk_url).
"""


def _column_exists(conn, table, column):
    cols = conn.execute(f'PRAGMA table_info({table})').fetchall()
    return any(row[1] == column for row in cols)


def up(conn):
    for col in ('website', 'telegram', 'vk_url'):
        if not _column_exists(conn, 'users', col):
            conn.execute(f'ALTER TABLE users ADD COLUMN {col} TEXT DEFAULT ""')
