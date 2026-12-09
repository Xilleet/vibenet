"""
023: модель ролей для модераторской панели (SAFE-09 v1) + аудит разбора жалоб.

1) users.role TEXT DEFAULT 'user' — три роли в одной колонке, иерархия
   user → moderator → admin (каждый старший умеет всё, что младший).
   Не битфлаги и не матрица пермиссий: для масштаба VibeNet этого избыточно,
   а WHERE role IN ('moderator','admin') тривиально. Хелперы is_moderator(u)
   и is_admin(u) в app.py граничные проверки делают ими, не строки в шаблонах.

2) reports.resolved_by INTEGER + reports.resolved_at TEXT — аудит разбора
   жалобы (кто и когда закрыл). Дешевле отдельной таблицы moderation_log и
   достаточно для v1; follow-up (SAFE-10) разовьёт в полноценный журнал.

3) Bootstrap первого admin — ТОЛЬКО если в env задан VIBENET_ADMIN_PASSWORD.
   Иначе учётка НЕ создаётся: в репо не попадает никакого захардкоженного
   пароля, тесты от env не зависят (дают роль напрямую через фикстуру в БД).
   Идемпотентно: если 'admin' уже существует — не трогаем (ни пароль, ни роль).

Раздача прав v1 — через БД/CLI:
    sqlite3 UPDATE users SET role='moderator' WHERE username='...';
Admin-UI для promote/demote — отдельная задача (SAFE-10), имеет смысл
после того, как есть хоть один admin и панель работает.
"""

import os

from werkzeug.security import generate_password_hash


def _column_exists(conn, table, column):
    cols = conn.execute(f'PRAGMA table_info({table})').fetchall()
    return any(row[1] == column for row in cols)


def up(conn):
    # 1. Колонка role в users (default 'user' — текущее поведение сохраняется:
    #    никто ничего не теряет, все существующие юзеры остаются «обычными»).
    if not _column_exists(conn, 'users', 'role'):
        conn.execute(
            "ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'"
        )

    # 2. Аудит разбора жалоб в reports. resolved_by — id модератора,
    #    resolved_at — ISO-метка. NULL, пока жалоба 'open'.
    if not _column_exists(conn, 'reports', 'resolved_by'):
        conn.execute(
            'ALTER TABLE reports ADD COLUMN resolved_by INTEGER DEFAULT NULL'
        )
    if not _column_exists(conn, 'reports', 'resolved_at'):
        conn.execute(
            'ALTER TABLE reports ADD COLUMN resolved_at TEXT DEFAULT NULL'
        )

    # 3. Bootstrap root-admin — только если задан VIBENET_ADMIN_PASSWORD.
    #    Идемпотентно: если 'admin' уже есть в базе — не трогаем.
    password = os.environ.get('VIBENET_ADMIN_PASSWORD', '').strip()
    if not password:
        return

    existing = conn.execute(
        "SELECT id FROM users WHERE username = 'admin'"
    ).fetchone()
    if existing:
        return

    from datetime import datetime
    now = datetime.now().isoformat(timespec='seconds')
    conn.execute(
        'INSERT INTO users (username, full_name, bio, created_at, '
        'password_hash, role) VALUES (?, ?, ?, ?, ?, ?)',
        ('admin', 'Администратор VibeNet', '', now,
         generate_password_hash(password), 'admin'),
    )
