"""
Подключение к базе данных VibeNet.

Вся логика создания и миграции схемы вынесена в migrate.py и папку migrations/.
Здесь — только путь к файлу БД и функция открытия соединения.
"""

import os
import sqlite3

# Путь к файлу базы данных — рядом с этим скриптом
DB_PATH = os.path.join(os.path.dirname(__file__), 'vibenet.db')


def get_db():
    """Открывает соединение с базой. row_factory позволяет обращаться
    к колонкам по имени (post['content'] вместо post[2])."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn
