"""Авторизация: регистрация, вход, выход, скрытый staff-вход по одноразовому
токену. Токен выпускается CLI-командой `python -m app --admin` (или
`--moderator USERNAME`), см. app/__main__.py.

Эндпоинты:
  GET/POST /register      — регистрация (минимальная валидация, сразу логин);
  GET/POST /login         — вход по username + паролю, регенерация сессии;
  POST    /logout         — выход (session.clear);
  GET     /staff?t=...    — скрытый вход для модератора/админа.
"""

import hashlib
import re
from datetime import datetime

from flask import abort, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from app import app
from app.config import (
    COMMON_PASSWORDS,
    MIN_PASSWORD_LEN,
    RESERVED_USERNAMES,
)
from app.security import is_moderator
from db import get_db
from logging_config import log_security


@app.route('/register', methods=['GET', 'POST'])
def register():
    """Регистрация нового пользователя. После создания — сразу логинит."""
    if request.method == 'POST':
        username = request.form.get('username', '').strip().lower()
        full_name = request.form.get('full_name', '').strip()
        password = request.form.get('password', '')

        # Минимальная валидация
        if not (username and full_name and password):
            return render_template(
                'register.html', error='Заполните все поля'
            )
        if not re.fullmatch(r'[a-z0-9_]{3,30}', username):
            return render_template(
                'register.html',
                error='Никнейм: 3–30 символов, только латиница, цифры и _',
            )
        # Зарезервированные никнеймы (admin/support/...) недоступны.
        if username in RESERVED_USERNAMES:
            return render_template(
                'register.html', error='Этот никнейм недоступен'
            )
        # Политика паролей — длина, совпадение с ником, частые пароли.
        if len(password) < MIN_PASSWORD_LEN:
            return render_template(
                'register.html',
                error=f'Пароль минимум {MIN_PASSWORD_LEN} символов'
            )
        if password.lower() == username:
            return render_template(
                'register.html',
                error='Пароль не должен совпадать с никнеймом'
            )
        if password.lower() in COMMON_PASSWORDS:
            return render_template(
                'register.html',
                error='Этот пароль слишком распространён — выберите надёжнее'
            )

        conn = get_db()
        existing = conn.execute(
            'SELECT id FROM users WHERE username = ?', (username,)
        ).fetchone()
        if existing:
            return render_template(
                'register.html', error='Этот никнейм уже занят'
            )

        conn.execute(
            'INSERT INTO users (username, full_name, bio, password_hash, created_at) '
            'VALUES (?, ?, ?, ?, ?)',
            (
                username,
                full_name,
                '',
                generate_password_hash(password),
                datetime.now().isoformat(timespec='seconds'),
            )
        )
        conn.commit()
        # Сразу логиним — достаём свежесозданного пользователя
        user = conn.execute(
            'SELECT * FROM users WHERE username = ?', (username,)
        ).fetchone()

        session['user_id'] = user['id']
        return redirect(url_for('feed'))

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    """Вход по username + паролю."""
    if request.method == 'POST':
        username = request.form.get('username', '').strip().lower()
        password = request.form.get('password', '')

        user = get_db().execute(
            'SELECT * FROM users WHERE username = ?', (username,)
        ).fetchone()

        # check_password_hash вернёт True только если хеш совпадает.
        # Если пользователя нет или password_hash NULL — тоже отказ.
        if (not user
                or not user['password_hash']
                or not check_password_hash(user['password_hash'], password)):
            # Security-событие: неудачный вход. Статус ответа 200 (форма
            # перерисовывается), поэтому after_request его не пометит —
            # логируем явно. Логируем ТОЛЬКО username: он и так публичный
            # (в URL профиля), а пароль в лог попасть не должен никогда.
            log_security('failed login', username=username or '<empty>')
            return render_template(
                'login.html', error='Неверный логин или пароль'
            )

        # Регенерируем сессию на входе — защита от session fixation: атакующий
        # не может подсунуть жертве известную ему cookie и ехать на ней после
        # логина. Старая сессия (в т.ч. csrf_token) сбрасывается, csrf_protect
        # перевыпустит токен на следующем запросе.
        # SAFE-15: заодно фиксируем session_version из БД — будущие revoke-all
        # инкрементируют users.session_version, и эта сессия (со старой версией)
        # будет сброшена validate_session_version при следующем запросе.
        session.clear()
        session['user_id'] = user['id']
        session['session_version'] = user['session_version'] if 'session_version' in user.keys() else 0  # noqa: SIM118
        return redirect(url_for('feed'))

    return render_template('login.html')


@app.route('/staff')
def staff_login():
    """Скрытый вход для персонала строго по одноразовому CLI-токену (?t=...).

    Браузерной формы входа нет вообще — без валидного, непросроченного и
    неиспользованного токена всегда отдаётся 404."""
    raw = request.args.get('t', '').strip()
    if not raw:
        abort(404)

    token_hash = hashlib.sha256(raw.encode('utf-8')).hexdigest()
    conn = get_db()
    row = conn.execute(
        'SELECT id, user_id, expires_at, used_at FROM staff_tokens '
        'WHERE token_hash = ?',
        (token_hash,),
    ).fetchone()
    now_iso = datetime.now().isoformat(timespec='seconds')
    if not row or row['used_at'] is not None or row['expires_at'] <= now_iso:
        abort(404)

    user = conn.execute(
        'SELECT * FROM users WHERE id = ?', (row['user_id'],)
    ).fetchone()
    if not user or not is_moderator(user):
        abort(404)

    cur = conn.execute(
        'UPDATE staff_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL',
        (now_iso, row['id']),
    )
    conn.commit()
    if cur.rowcount != 1:
        abort(404)

    session.clear()
    session['user_id'] = user['id']
    session['session_version'] = int(user['session_version'] or 0) if 'session_version' in user.keys() else 0  # noqa: SIM118
    return redirect(url_for('moderation'))


@app.route('/logout', methods=['POST'])
def logout():
    """Выход — полностью очищаем сессию (user_id, csrf_token и пр.)."""
    session.clear()
    return redirect(url_for('feed'))
