"""
Резервное копирование SQLite для VibeNet.

Почему SQLite Backup API, а не копирование файла:
  vibenet.db работает в WAL-режиме (см. migrate.py): активные данные
  лежат в vibenet.db-wal, а в основном файле — не всё. Простой shutil.copy
  файла .db в произвольный момент даст неполную/несогласованную копию.
  conn.backup(dst) копирует базу через SQLite-уровень, фиксируя согласован
  снапшот независимо от состояния WAL. Это и требует roadmap (строка 661).

Что делает скрипт:
  backup  — снапшот БД в backups/vibenet-YYYYMMDD-HHMMSS-ffffff.db,
            затем ротация: остаются последние N (default 7), старые удаляются.
  verify  — открывает файл бэкапа, гоняет PRAGMA integrity_check и сравнивает
            счётчики строк ключевых таблиц с живой БД. Отчёт в stdout,
            exit code ненулевой при любой проблеме.
  list    — показывает существующие бэкапы и их размеры.

Запуск:
  python backup.py                 # создать бэкап (+ ротация)
  python backup.py backup
  python backup.py verify <file>
  python backup.py list
  python backup.py --dest /var/backups/vibenet --keep 14

Вне Flask: скрипт импортирует только db.DB_PATH, чтобы путь к базе
определялся тем же модулем, что и приложение. Тесты monkeypatch-ат
db.DB_PATH на временную базу — реальная vibenet.db не трогается.
"""

import argparse
import os
import sqlite3
import sys
from datetime import datetime
from pathlib import Path

import db

# Ключевые таблицы для сверки счётчиков в verify. Выбраны те, что
# составляют ядро данных и чья потеря критична. Список намеренно короткий —
# он проверяет «бэкап не пустой и структура цела», а не дублирует схему.
_COUNT_TABLES = (
    'users', 'posts', 'comments', 'likes',
    'messages', 'friendships', 'notifications',
    'user_blocks',
)

# Папка для бэкапов по умолчанию — рядом со скриптом. Перекрывается через
# --dest или env VIBENET_BACKUP_DIR (удобно для cron без аргументов).
DEFAULT_DEST = Path(os.environ.get(
    'VIBENET_BACKUP_DIR',
    os.path.join(os.path.dirname(os.path.abspath(__file__)), 'backups'),
))
DEFAULT_KEEP = 7


def _source_db_path():
    """Путь к живой БД. Читается в момент вызова, а не импорта — чтобы
    тесты, monkeypatch-ящие db.DB_PATH, попадали в свои временные базы."""
    return db.DB_PATH


def _open_ro(path):
    """Открывает БД read-only через URI — verify не должен писать в бэкап
    и не должен блокировать живую базу. file:...?mode=ro открывает даже
    файл, который hold-ится другим процессом (WAL допускает читателей)."""
    return sqlite3.connect(f'file:{path}?mode=ro', uri=True)


def create_backup(dest_dir=None, keep=DEFAULT_KEEP):
    """Создаёт снапшот БД в dest_dir и применяет ротацию.

    Возвращает Path к свежему бэкапу. Имя содержит микросекунды, чтобы
    два бэкапа в одну секунду не коллилизировали (важно для тестов и для
    частых запусков по cron)."""
    dest_dir = Path(dest_dir or DEFAULT_DEST)
    dest_dir.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now().strftime('%Y%m%d-%H%M%S-%f')
    dest_path = dest_dir / f'vibenet-{stamp}.db'

    src_path = _source_db_path()
    if not os.path.exists(src_path):
        raise FileNotFoundError(f'БД не найдена: {src_path}')

    # Backup API: src.backup(dst) копирует main-базу источника в main-базу
    # приёмника. Источник открываем обычным соединением (не RO) — для WAL
    # backup требует читающего соединения; RO тоже работает, но обычное
    # надёжнее для странных состояний. Приёмник — свежий файл.
    src = sqlite3.connect(str(src_path))
    dst = sqlite3.connect(str(dest_path))
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()

    rotate_backups(dest_dir, keep)
    return dest_path


def rotate_backups(dest_dir, keep=DEFAULT_KEEP):
    """Оставляет в dest_dir последние `keep` бэкапов (по имени, т.к. имя
    начинается с таймстемпа — лексикографическая сортировка = хронологическая),
    старые удаляет. Возвращает число удалённых файлов."""
    dest_dir = Path(dest_dir)
    backups = sorted(dest_dir.glob('vibenet-*.db'))
    if len(backups) <= keep:
        return 0
    to_delete = backups[:-keep] if keep > 0 else backups
    removed = 0
    for path in to_delete:
        try:
            path.unlink()
            removed += 1
        except OSError:
            pass  # чужой файл/нет прав — пропускаем, не валить ротацию
    return removed


def verify_backup(backup_path, source_db_path=None):
    """Проверяет целостность бэкапа и сверяет счётчики строк с живой БД.

    Возвращает dict: {ok: bool, integrity: str, counts: {table: (backup, live)},
    mismatches: [table, ...]}. ok=True только если integrity_check='ok' и
    все счётчики совпадают. Не поднимает исключения на битом файле —
    возвращает ok=False, чтобы CLI корректно рапортовал и выходил ненулём."""
    backup_path = str(backup_path)
    source_db_path = source_db_path or _source_db_path()

    report = {
        'ok': False,
        'integrity': '',
        'counts': {},
        'mismatches': [],
    }

    if not os.path.exists(backup_path):
        report['integrity'] = f'файл не найден: {backup_path}'
        return report

    try:
        conn = _open_ro(backup_path)
    except sqlite3.DatabaseError as exc:
        # Файл не открывается как SQLite — битый/обрезанный/не база.
        report['integrity'] = f'не открывается как SQLite: {exc}'
        return report

    try:
        # integrity_check может сам поднять DatabaseError на сильно
        # повреждённом файле (не только вернуть строку-диагноз) — ловим
        # и здесь, иначе verify упадёт с traceback вместо честного ok=False.
        try:
            row = conn.execute('PRAGMA integrity_check').fetchone()
            report['integrity'] = row[0] if row else ''
        except sqlite3.DatabaseError as exc:
            report['integrity'] = f'ошибка целостности: {exc}'
            return report

        if report['integrity'] != 'ok':
            return report

        for table in _COUNT_TABLES:
            # Таблицы может не быть, если бэкап снимался со старой схемы —
            # это не ошибка целостности, просто отсутствие данных. Считаем
            # отсутствующую таблицу как 0 строк.
            try:
                bcount = conn.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]
            except sqlite3.OperationalError:
                bcount = 0
            except sqlite3.DatabaseError as exc:
                # Повреждённая страница таблицы — честно отчитываем отказ.
                report['integrity'] = f'ошибка чтения {table}: {exc}'
                return report
            report['counts'][table] = [bcount, None]
    finally:
        conn.close()

    # Сверка с живой БД. Если живой БД нет рядом (бэкап проверяют на другой
    # машине) — пропускаем счётчиковую часть, отчитываем только integrity.
    if source_db_path and os.path.exists(source_db_path):
        live = sqlite3.connect(f'file:{source_db_path}?mode=ro', uri=True)
        try:
            for table in _COUNT_TABLES:
                try:
                    lcount = live.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]
                except sqlite3.OperationalError:
                    lcount = 0
                entry = report['counts'].get(table, [0, None])
                entry[1] = lcount
                report['counts'][table] = entry
                if entry[0] != entry[1]:
                    report['mismatches'].append(table)
        finally:
            live.close()

    report['ok'] = (report['integrity'] == 'ok') and (not report['mismatches'])
    return report


def list_backups(dest_dir=None):
    """Возвращает список (Path, size_bytes) существующих бэкапов,
    отсортированный от старых к новым."""
    dest_dir = Path(dest_dir or DEFAULT_DEST)
    if not dest_dir.exists():
        return []
    items = []
    for path in sorted(dest_dir.glob('vibenet-*.db')):
        items.append((path, path.stat().st_size))
    return items


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _cmd_backup(args):
    path = create_backup(dest_dir=args.dest, keep=args.keep)
    size = path.stat().st_size
    print(f'бэкап создан: {path} ({size} байт)')
    print(f'ротация: хранится последних {args.keep}')


def _cmd_verify(args):
    report = verify_backup(args.file)
    print(f'целостность: {report["integrity"]}')
    if report['counts']:
        print('счётчики (бэкап / живая БД):')
        for table, counts in report['counts'].items():
            mark = 'OK' if counts[0] == counts[1] else 'MISMATCH'
            print(f'  {table:14s} {counts[0]} / {counts[1]}  {mark}')
    if report['mismatches']:
        print(f'расхождение в таблицах: {", ".join(report["mismatches"])}')
    print('итог: ' + ('OK' if report['ok'] else 'FAIL'))
    return 0 if report['ok'] else 1


def _cmd_list(args):
    items = list_backups(dest_dir=args.dest)
    if not items:
        print('бэкапов нет')
        return 0
    print(f'найдено бэкапов: {len(items)}')
    for path, size in items:
        print(f'  {path.name}  {size} байт')
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description='Резервное копирование SQLite для VibeNet.',
    )
    parser.add_argument('--dest', help='папка для бэкапов (default: ./backups или VIBENET_BACKUP_DIR)')
    parser.add_argument('--keep', type=int, default=DEFAULT_KEEP,
                        help=f'хранить последние N бэкапов (default: {DEFAULT_KEEP})')
    sub = parser.add_subparsers(dest='cmd')

    sub.add_parser('backup', help='создать бэкап (действие по умолчанию)')
    p_verify = sub.add_parser('verify', help='проверить файл бэкапа')
    p_verify.add_argument('file', help='путь к файлу .db')
    sub.add_parser('list', help='показать существующие бэкапы')

    args = parser.parse_args(argv)
    if args.cmd is None:
        args.cmd = 'backup'

    if args.cmd == 'backup':
        return _cmd_backup(args)
    if args.cmd == 'verify':
        return _cmd_verify(args)
    if args.cmd == 'list':
        return _cmd_list(args)
    parser.error(f'неизвестная команда: {args.cmd}')


if __name__ == '__main__':
    sys.exit(main())
