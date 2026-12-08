"""
Ранер миграций для VibeNet.

Применяет все миграции из папки migrations/, которых ещё нет в таблице
schema_migrations. Миграции применяются в алфавитном порядке имён файлов,
поэтому рекомендуется называть их 001_, 002_, 003_ и т.д.

Трекинг применённых миграций хранится в самой базе (таблица schema_migrations),
не в JSON-файле. Это гарантирует синхронность: если базу удалили, то и
запись о применённых миграциях удалилась вместе с ней, и при следующем
запуске все миграции применятся заново.

Запуск:
    python migrate.py          # применить миграции и выйти
    python app.py              # при старте Flask сам вызывает migrate.run()
"""

import importlib.util
import os
from datetime import datetime

from db import connect_db

MIGRATIONS_DIR = os.path.join(os.path.dirname(__file__), 'migrations')


def _ensure_migrations_table(conn):
    """Создаёт таблицу schema_migrations, если её ещё нет.
    В ней — список применённых миграций."""
    conn.execute('''
        CREATE TABLE IF NOT EXISTS schema_migrations (
            name TEXT PRIMARY KEY,
            applied_at TEXT NOT NULL
        )
    ''')


def _applied_migrations(conn):
    """Возвращает множество имён уже применённых миграций."""
    rows = conn.execute('SELECT name FROM schema_migrations').fetchall()
    return {row[0] for row in rows}


def _available_migrations():
    """Список имён файлов миграций (без .py), отсортированных по имени."""
    files = sorted(
        f[:-3]  # отрезаем .py
        for f in os.listdir(MIGRATIONS_DIR)
        if f.endswith('.py') and not f.startswith('_')
    )
    return files


def _load_migration_module(name):
    """Загружает модуль миграции из файла migrations/<name>.py.

    Используем spec_from_file_location вместо importlib.import_module,
    потому что имена файлов миграций начинаются с цифры (001_initial),
    а Python identifiers не могут начинаться с цифры. Загрузка по пути
    файла обходит это ограничение.
    """
    path = os.path.join(MIGRATIONS_DIR, f'{name}.py')
    spec = importlib.util.spec_from_file_location(f'_migration_{name}', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run():
    """Применяет все pending-миграции по порядку.

    connect_db(), а не get_db(): ранер работает вне запроса и должен
    владеть СВОИМ соединением — g-кэш здесь ни к чему.

    Здесь же, при инициализации базы, включается WAL (Write-Ahead
    Logging). По умолчанию SQLite во время записи блокирует файл базы
    ЦЕЛИКОМ — «кто-то ставит лайк» на миг останавливает «все листают
    ленту». В WAL запись сначала идёт в отдельный файл vibenet.db-wal,
    и читатели работают по старому снимку базы параллельно с записью.
    Поэтому именно здесь, а не в connect_db(): журнал-режим — свойство
    ФАЙЛА базы (хранится в его заголовке), включается один раз и
    запоминается навсегда; на каждом соединении был бы бессмысленный
    повтор. busy_timeout из db.py — наоборот, свойство соединения,
    отсюда и разница мест."""
    conn = connect_db()
    mode = conn.execute('PRAGMA journal_mode = WAL').fetchone()[0]
    print(f'[migrate] journal_mode = {mode}')
    _ensure_migrations_table(conn)
    applied = _applied_migrations(conn)

    for name in _available_migrations():
        if name in applied:
            continue

        print(f'[migrate] применяю {name}...')
        mod = _load_migration_module(name)
        if not hasattr(mod, 'up'):
            print(f'[migrate] ОШИБКА: в {name} нет функции up(conn)')
            conn.close()
            raise RuntimeError(f'Migration {name} missing up()')

        mod.up(conn)
        conn.execute(
            'INSERT INTO schema_migrations (name, applied_at) VALUES (?, ?)',
            (name, datetime.now().isoformat(timespec='seconds'))
        )
        conn.commit()
        print(f'[migrate] {name} применена')

    conn.close()


if __name__ == '__main__':
    run()
    print('[migrate] все миграции применены')
