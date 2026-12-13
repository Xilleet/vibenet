"""
Локальная CLI-утилита управления правами в VibeNet.

Примеры:
  python manage.py create-admin
  python manage.py set-role ivan moderator
  python manage.py set-role ivan user
"""

import argparse
import getpass
import sys
from datetime import datetime

from werkzeug.security import generate_password_hash

import db
import migrate


def cmd_create_admin(args):
    migrate.run()
    password = args.password
    if not password:
        password = getpass.getpass('Пароль для admin (минимум 8 символов): ')
        confirm = getpass.getpass('Повторите пароль: ')
        if password != confirm:
            print('Пароли не совпадают.', file=sys.stderr)
            return 1
    if len(password) < 8:
        print('Пароль должен быть не короче 8 символов.', file=sys.stderr)
        return 1

    conn = db.connect_db()
    existing = conn.execute(
        "SELECT id FROM users WHERE username = 'admin'"
    ).fetchone()
    pw_hash = generate_password_hash(password)
    if existing:
        conn.execute(
            "UPDATE users SET password_hash = ?, role = 'admin' WHERE id = ?",
            (pw_hash, existing['id']),
        )
        print('Учётка admin обновлена (роль=admin, пароль перезаписан).')
    else:
        now = datetime.now().isoformat(timespec='seconds')
        conn.execute(
            'INSERT INTO users (username, full_name, bio, created_at, '
            'password_hash, role) VALUES (?, ?, ?, ?, ?, ?)',
            ('admin', 'Администратор VibeNet', '', now, pw_hash, 'admin'),
        )
        print('Учётка admin создана (роль=admin).')
    conn.commit()
    conn.close()
    return 0


def cmd_set_role(args):
    migrate.run()
    conn = db.connect_db()
    user = conn.execute(
        'SELECT id, username, role FROM users WHERE username = ?',
        (args.username.strip().lower(),),
    ).fetchone()
    if not user:
        conn.close()
        print(f'Пользователь {args.username!r} не найден.', file=sys.stderr)
        return 1
    conn.execute(
        'UPDATE users SET role = ? WHERE id = ?', (args.role, user['id'])
    )
    conn.commit()
    conn.close()
    print(f"@{user['username']}: {user['role']} -> {args.role}")
    return 0


def main():
    parser = argparse.ArgumentParser(description='Управление ролями VibeNet')
    sub = parser.add_subparsers(dest='cmd', required=True)

    p_admin = sub.add_parser('create-admin', help='создать или обновить пароль admin')
    p_admin.add_argument('--password', help='пароль (если не указан — запросит скрытно)')

    p_role = sub.add_parser('set-role', help='назначить роль пользователю')
    p_role.add_argument('username', help='никнейм пользователя')
    p_role.add_argument('role', choices=('user', 'moderator', 'admin'))

    args = parser.parse_args()
    if args.cmd == 'create-admin':
        return cmd_create_admin(args)
    if args.cmd == 'set-role':
        return cmd_set_role(args)
    return 1


if __name__ == '__main__':
    sys.exit(main())