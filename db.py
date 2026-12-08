"""
Подключение к базе данных VibeNet.

Два режима работы:

  * get_db()     — для запросов Flask: соединение кэшируется в flask.g
                   (один запрос = одно соединение), закрывается автоматически
                   в teardown_appcontext — см. app.py.
  * connect_db() — для скриптов вне запроса (migrate.py, ручная консоль):
                   каждый вызов открывает новое соединение, закрывать вручную.

Вся логика создания и миграции схемы — в migrate.py и папке migrations/.
Здесь — только путь к файлу БД и функции открытия соединения.
"""

import os
import sqlite3

from flask import g, has_app_context

# Путь к файлу базы данных — рядом с этим скриптом
DB_PATH = os.path.join(os.path.dirname(__file__), 'vibenet.db')


def connect_db():
    """Открывает новое соединение с базой. row_factory позволяет обращаться
    к колонкам по имени (post['content'] вместо post[2]).

    PRAGMA foreign_keys включает проверку внешних ключей: в SQLite она
    по умолчанию ВЫКЛЮЧЕНА, и посты с user_id несуществующего пользователя
    спокойно бы сохранялись. Включаем на каждом соединении.

    PRAGMA busy_timeout — Если два человека жмут «Отправить» в одну и ту же миллисекунду, второй
    запрос не упадёт с 'database is locked', а подождёт своей очереди.
    Как и foreign_keys, это свойство СОЕДИНЕНИЯ, а не файла базы: дефолт —
    ноль (падать сразу), поэтому ставим на КАЖДОМ connect_db(), не
    полагаясь на дефолты сборки. (Пары WAL + этого таймаута хватает,
    чтобы SQLite держал десятки одновременных пользователей — см.
    migrate.py, где включается сам WAL.)"""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys = ON')
    conn.execute('PRAGMA busy_timeout = 5000')
    conn.create_function('ci_lower', 1, lambda s: s.lower() if s else '')
    return conn


def get_db():
    """Соединение на время запроса.

    Внутри контекста приложения — кэшируется в flask.g: сколько бы раз
    роут и шаблоны ни вызвали get_db(), по базе ходит одно соединение.
    Закрывает его close_db() через teardown_appcontext.

    Вне контекста приложения (скрипты) — просто ведёт себя как connect_db()."""
    if has_app_context():
        if 'db' not in g:
            g.db = connect_db()
        return g.db
    return connect_db()


def close_db(exc=None):
    """Закрывает соединение, открытое get_db(). Регистрируется во Flask
    через app.teardown_appcontext: вызывается в конце КАЖДОГО запроса,
    даже если маршрут упал с исключением — соединение не утечёт."""
    conn = g.pop('db', None)
    if conn is not None:
        conn.close()
