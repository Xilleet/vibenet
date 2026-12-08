"""
001: начальная схема — пользователи и посты (версия 1 проекта, без авторизации).

Воспроизводит стартовое состояние: таблицы users и posts, 3 тестовых
пользователя без паролей, 5 постов.

Использует CREATE TABLE IF NOT EXISTS и проверяет пустоту таблиц перед
вставкой, чтобы быть идемпотентной: корректно работает и при свежей
установке (создаёт всё с нуля), и при наличии старой базы от первой
версии проекта (ничего не ломает, пропускает уже существующее).
"""

from datetime import datetime


def up(conn):
    # Таблица пользователей — БЕЗ password_hash (это добавит миграция 002).
    # Так миграции отражают реальную историю изменений схемы.
    conn.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL,
            bio TEXT DEFAULT '',
            created_at TEXT NOT NULL
        )
    ''')

    # Таблица постов
    conn.execute('''
        CREATE TABLE IF NOT EXISTS posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    ''')

    # Сиды — только если таблица пустая.
    # Если у пользователя уже есть старая база с тестовыми данными —
    # ничего не пытаемся вставить повторно (UNIQUE constraint на username
    # всё равно бы не дал, но проверка явно делает намерение понятнее).
    count = conn.execute('SELECT COUNT(*) FROM users').fetchone()[0]
    if count == 0:
        now = datetime.now().isoformat(timespec='seconds')

        users = [
            ('ivan', 'Иван Петров', 'Люблю кофе и кодить по ночам.'),
            ('maria', 'Мария Сидорова', 'Дизайнер. Кот. Книги.'),
            ('alex', 'Алексей Смирнов', 'Музыкант. Гитара всегда со мной.'),
        ]
        for username, full_name, bio in users:
            conn.execute(
                'INSERT INTO users (username, full_name, bio, created_at) '
                'VALUES (?, ?, ?, ?)',
                (username, full_name, bio, now)
            )

        posts = [
            (1, 'Только что поднял Flask + SQLite за вечер. Невероятно просто!'),
            (1, 'Кто-нибудь пробовал HTMX для лайков без перезагрузки? Как ощущения?'),
            (2, 'Сделала редизайн логотипа. Как вам?'),
            (2, 'Новый подкаст про дизайн уже на канале, заходите слушать.'),
            (3, 'Записал демо новой песни. Скоро выложу.'),
        ]
        for user_id, content in posts:
            conn.execute(
                'INSERT INTO posts (user_id, content, created_at) '
                'VALUES (?, ?, ?)',
                (user_id, content, now)
            )
