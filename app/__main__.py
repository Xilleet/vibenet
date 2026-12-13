"""CLI-точка входа: `python -m app` (или `python run.py`).

Заменил блок `if __name__ == '__main__'` в бывшем монолитном app.py.
Перенесен в отдельный модуль, потому что у пакетов нет «модульного»
__main__-режима: импорт app/__init__.py под pytest НЕ должен запускать
argparse / setup_logging / app.run().

Флаги:
  --port N              — порт (по умолчанию 5000);
  --admin               — войти как admin и открыть модерацию в браузере;
  --moderator [NAME]    — войти как модератор (если имя опущено — спросит с клавиатуры).
"""

import argparse
import os
import sys
import threading
import webbrowser

from app import app
from app.helpers import _port_is_open, _prepare_cli_staff_url
from logging_config import setup_logging
from migrate import run as run_migrations


def main():
    parser = argparse.ArgumentParser(description='Запуск VibeNet')
    parser.add_argument('--port', type=int, default=5000)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--admin', action='store_true',
                       help='войти как admin и открыть модерацию в браузере')
    group.add_argument('--moderator', nargs='?', const='', default=None,
                       metavar='USERNAME',
                       help='войти как модератор и открыть модерацию в браузере')
    args, _ = parser.parse_known_args()

    # При FLASK_DEBUG=1 Werkzeug запускает reloader и форкает дочерний процесс:
    # спрашиваем пароль и открываем вкладку только в основном процессе один раз.
    staff_url = None
    if os.environ.get('WERKZEUG_RUN_MAIN') != 'true':
        run_migrations()
        if args.admin or args.moderator is not None:
            if args.admin:
                uname = 'admin'
                req_admin = True
            else:
                uname = (args.moderator or '').strip().lower()
                if not uname:
                    uname = input('Никнейм модератора: ').strip().lower()
                req_admin = False
            staff_url = _prepare_cli_staff_url(uname, req_admin, args.port)
            if _port_is_open(args.port):
                print('Сервер уже запущен — открываю панель в браузере...')
                webbrowser.open(staff_url)
                sys.exit(0)
    else:
        run_migrations()

    setup_logging(app)
    if staff_url:
        timer = threading.Timer(1.0, webbrowser.open, args=[staff_url])
        timer.daemon = True
        timer.start()

    app.run(debug=os.environ.get('FLASK_DEBUG') == '1', port=args.port)


if __name__ == '__main__':
    main()
