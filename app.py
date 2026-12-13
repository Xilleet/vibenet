"""
VibeNet — мини-соцсеть на Flask.

Маршруты:
  GET  /                      — лента всех постов (постранично: /?page=N)
  POST /post                  — создать пост (только залогиненный)
  POST /post/<id>/like        — поставить/снять лайк (HTMX, ответ — фрагмент)
  GET  /post/<id>/comments    — ветка комментариев (HTMX; ?state=collapsed — свёрнутая пилюля)
  POST /post/<id>/comments    — добавить комментарий (HTMX, ответ — фрагмент)
  GET  /profile/<username>   — страница пользователя, стена (постранично)
  POST /profile/<username>/avatar — загрузить аватарку на своём профиле (HTMX)
  GET  /profile/<username>/edit  — форма редактирования имени и bio (только своё)
  POST /profile/<username>/edit  — сохранить имя и bio, редирект на профиль (PRG)
  POST /friend/<username>         — переключатель дружбы: заявка / отмена / удаление
  POST /friend/<username>/accept  — принять входящую заявку
  POST /friend/<username>/decline  — отклонить входящую заявку
  GET  /friends/<username>       — список друзей; владельцу — ещё и входящие заявки

  GET  /register              — форма регистрации
  POST /register              — создать нового пользователя
  GET  /login                 — форма входа
  POST /login                 — залогиниться
  POST /logout                — выйти
"""

import argparse
import getpass
import hashlib
import html
import os
import re
import secrets
import socket
import sys
import threading
import time
import webbrowser
import zlib
from datetime import datetime, timedelta

from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from markupsafe import Markup
from PIL import Image, ImageOps, UnidentifiedImageError

# Защита от PIL decompression-bomb (DoS): крошечный файл, распаковывающийся
# в гигантский растр во время img.load()/thumbnail(). 25 МП достаточно для
# любой разумной фотографии — больше отбивается DecompressionBombError.
Image.MAX_IMAGE_PIXELS = 25_000_000
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

import logging_config
from db import close_db, connect_db, get_db
from logging_config import (
    log_access as log_access_event,
)
from logging_config import (
    log_error as log_error_event,
)
from logging_config import (
    log_security,
    security_label_for_status,
    setup_logging,
)
from migrate import run as run_migrations
from ratelimit import (
    check as rl_check,
)
from ratelimit import (
    cleanup as rl_cleanup,
)
from ratelimit import (
    group_for_endpoint as rl_group_for_endpoint,
)
from ratelimit import (
    is_enabled as rl_is_enabled,
)

app = Flask(__name__)

# SECRET_KEY подписывает сессионные cookies (в т.ч. CSRF-токен внутри сессии).
# Сначала читаем переменную окружения SECRET_KEY, иначе — dev-значение.
# Для прода: python -c "import secrets; print(secrets.token_hex(32))"
DEFAULT_DEV_SECRET_KEY = 'vibenet-dev-secret-change-this-in-production'
app.secret_key = os.environ.get('SECRET_KEY', DEFAULT_DEV_SECRET_KEY)


def _enforce_production_secret_key(env=os.environ):
    """Fail-fast (security): в production refuse to start с деволтным SECRET_KEY.
    Иначе ключ известен атакующему → он куёт сессионные cookies (user_id, CSRF)
    и получает account takeover без пароля. Вызывается при импорте модуля,
    поэтому срабатывает и под gunicorn, и под `python app.py`."""
    if env.get('VIBENET_ENV') == 'production' and app.secret_key == DEFAULT_DEV_SECRET_KEY:
        raise RuntimeError(
            'VIBENET_ENV=production, но SECRET_KEY не задан (или равен dev-умолчанию). '
            'Сгенерируйте: python -c "import secrets; print(secrets.token_hex(32))" '
            'и передайте через переменную окружения SECRET_KEY.'
        )


_enforce_production_secret_key()

# Безопасность сессионных cookie:
# HttpOnly защищает от XSS (JS не может прочитать cookie сессии).
# SameSite='Lax' защищает от CSRF при межсайтовых переходах.
# Secure запрещает передачу cookie по открытому HTTP (включается для прода/туннеля).
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = os.environ.get(
    'SESSION_COOKIE_SECURE', 'false'
).lower() in ('1', 'true', 'yes')

# Поддержка Reverse Proxy / Cloudflare Tunnel:
# Заставляет WSGI доверять заголовкам X-Forwarded-For и X-Forwarded-Proto (1 хоп).
# Благодаря этому request.remote_addr видит настоящий IP клиента (для rate limit и логов),
# а request.is_secure корректно определяет HTTPS за туннелем.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

# Потолок тела ЛЮБОГО запроса (не только файлов): Werkzeug сравнивает
# Content-Length и отбивает лишнее кодом 413 ещё ДО того, как данные
# начнут читаться — серверу не придётся жрать гигабайт от «вежливого» клиента.
app.config['MAX_CONTENT_LENGTH'] = 6 * 1024 * 1024  # 6 МБ

# Один запрос — одно соединение с БД: get_db() кэширует его в flask.g,
# а в конце запроса Flask сам вызывает close_db() (даже при исключении).
app.teardown_appcontext(close_db)

# Логирование настраивается НЕ при импорте, а при запуске приложения —
# см. logging_config.setup_logging и блок if __name__ == '__main__' внизу.
# Причина: module-level setup_logging открывал бы vibenet.log даже при
# импорте app под pytest, оставляя пустой файл в репо. Для прода wsgi-точка
# входа (Waitress/Gunicorn) должна сама вызвать logging_config.setup_logging(app).

# Постов на страницу в ленте и на стене профиля.
POSTS_PER_PAGE = 10

# Максимум символов в комментарии. Дублируется в maxlength textarea —
# честному пользователю хватит атрибута, а сервер проверяет ещё раз:
# атрибуты подделываются запросом на раз.
COMMENTS_MAX_LEN = 2000

# Пул реакций для постов и сообщений мессенджера.
REACTION_EMOJIS = ('❤️', '😂', '🔥', '😮', '😢', '👍')

# Типы публикаций. Обычный 'post' отображается без лишнего
# бейджа, остальные типы получают спокойный цветовой маркер (flair).
POST_TYPES = {
    'post': {
        'short': 'Запись',
        'icon': '',
        'badge_class': '',
    },
    'question': {
        'short': 'Вопрос',
        'icon': '❓',
        'badge_class': 'bg-sky-50 text-sky-700 border-sky-200/80 dark:bg-sky-500/15 dark:text-sky-300 dark:border-sky-500/30',
    },
    'idea': {
        'short': 'Идея',
        'icon': '💡',
        'badge_class': 'bg-amber-50 text-amber-700 border-amber-200/80 dark:bg-amber-500/15 dark:text-amber-300 dark:border-amber-500/30',
    },
    'recommendation': {
        'short': 'Рекомендация',
        'icon': '⭐',
        'badge_class': 'bg-emerald-50 text-emerald-700 border-emerald-200/80 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border-emerald-500/30',
    },
    'announcement': {
        'short': 'Объявление',
        'icon': '📢',
        'badge_class': 'bg-rose-50 text-rose-700 border-rose-200/80 dark:bg-rose-500/15 dark:text-rose-300 dark:border-rose-500/30',
    },
    'show': {
        'short': 'Show & Tell',
        'icon': '🚀',
        'badge_class': 'bg-violet-50 text-violet-700 border-violet-200/80 dark:bg-violet-500/15 dark:text-violet-300 dark:border-violet-500/30',
    },
}

# Аватарки: разрешённые расширения, потолок размера и сторона итогового
# квадрата. Расширение — только первый рубеж (его подделывают запросом
# на раз), реальное содержимое проверяет PIL: Image.open не откроет
# переименованный в .png мусор — упадёт с UnidentifiedImageError.
ALLOWED_AVATAR_EXTS = {'png', 'jpg', 'jpeg', 'gif', 'webp'}
MAX_AVATAR_BYTES = 2 * 1024 * 1024   # 2 МБ на файл
AVATAR_SIZE = 256                    # центр-кроп до 256x256 JPEG
MAX_POST_IMAGE_BYTES = 4 * 1024 * 1024  # 4 МБ на картинку поста
POST_IMAGE_MAX_SIDE = 1200

# Политика паролей при регистрации. Минимум 8 символов (было 4),
# запрет совпадения с никнеймом и блок-лист распространённых паролей.
# Вместе с rate limit на /login (5/60с + 20/300с) это сдерживает брутфорс.
MIN_PASSWORD_LEN = 8
COMMON_PASSWORDS = {
    'password', 'password1', 'password123', '12345678', '123456789',
    'qwerty123', '11111111', '00000000', 'abc12345', 'iloveyou',
    'sunshine', 'admin123', 'letmein', 'welcome', 'monkey', 'football',
    'passw0rd', '1q2w3e4r',
}

# SEC-09: зарезервированные никнеймы — нельзя зарегистрировать, чтобы не
# выдавать себя за администрацию/служебные аккаунты (антиимперсонификация).
# Перечисление занятых ников через «никнейм уже занят» оставлено для UX
# регистрации; /login отвечает единым «Неверный логин или пароль» (без
# перечисления), а rate limit на /register (3/60с) капсит массовый перебор.
RESERVED_USERNAMES = {
    'admin', 'administrator', 'root', 'system', 'sys', 'support', 'help',
    'vibenet', 'moderator', 'mod', 'staff', 'official', 'security',
    'noreply', 'no-reply', 'info', 'contact', 'team', 'api', 'null',
}

# Система жалоб. REPORT_TARGETS — допустимые типы объекта
# ('post'/'comment'/'profile'); target_id — id поста/комментария либо users.id
# для профиля. REPORT_REASONS — фиксированный список причин (select в /report).
# Жалоба создаётся POST /report; рассматривать их будет модераторская панель
# SAFE-09 (P1) — отдельная задача, здесь только приём и хранение.
REPORT_TARGETS = ('post', 'comment', 'profile')
REPORT_REASONS = (
    'Спам',
    'Оскорбление или угрозы',
    'NSFW-контент',
    'Нарушение авторских прав',
    'Другое',
)

# Настройки приватности. PRIVACY_OPTIONS —
# общий список значений для select в /settings/privacy (значение → подпись).
# 'everyone' по умолчанию сохраняет текущее поведение. PRIVACY_FIELDS —
# какие колонки на users редактируются на странице (колонка → заголовок).
# Полная модель приватности (онлайн, комментарии, фото, упоминания) — еще не реализована.
PRIVACY_OPTIONS = (
    ('everyone', 'Все пользователи'),
    ('friends', 'Только друзья'),
    ('nobody', 'Никто'),
)
PRIVACY_FIELDS = {
    'privacy_dm': 'Кто может отправлять вам личные сообщения',
    'privacy_friends_list': 'Кто видит список ваших друзей',
}

MAX_COVER_BYTES = 4 * 1024 * 1024       # 4 МБ на обложку
COVER_WIDTH = 1200
COVER_HEIGHT = 360            # сжимаем длинную сторону до 1200px

# Редактирование профиля: потолки длин имени и bio. Двойная проверка —
# та же, что у комментариев: maxlength в инпутах останавливает людей,
# константы в роуте останавливают подделанные запросы.
FULL_NAME_MAX_LEN = 100
BIO_MAX_LEN = 500

# Эндпоинты, доступные без авторизации.
#
# feed — особый: он сам разруливает анонима (рендерит welcome-страницу, а не
#   ленту), поэтому пропускается require_auth; перенаправлять его на /login
#   было бы ошибкой — именно с / аноним должен попасть на welcome.
# login/register/logout — очевидно публичные.
# nav_poll — уже отдаёт 204 без пользователя, редиректить его незачем
#   (он и так тихий).
# static — ассеты; require_auth их не касается.
PUBLIC_ENDPOINTS = {
    'feed', 'login', 'register', 'logout', 'staff_login', 'nav_poll', 'static',
}


# ---------------------------------------------------------------------------
# Вспомогательные функции
# ---------------------------------------------------------------------------

def current_user():
    """Возвращает текущего пользователя (dict-like Row) или None.

    Результат кэшируется в flask.g: сколько бы раз за запрос его ни
    вызвали (в маршруте и в context_processor) — в базу уйдёт один SELECT.

    Заодно проверяет session_version. При входе в сессию кладётся
    текущий users.session_version; если после этого кто-то инкрементировал
    версию (POST /settings/sessions/revoke-all), эта cookie устарела —
    session.clear(), пользователь становится анонимом. Так «завершить все
    остальные сеансы» реально выкидывает устаревшие cookie при следующем
    запросе, без server-side session store. Проверка едет в current_user(),
    а не отдельным before_request: SELECT * FROM users и так уже здесь,
    лишний запрос на каждый request не нужен."""
    if 'current_user' in g:
        return g.current_user

    user = None
    user_id = session.get('user_id')
    if user_id:
        user = get_db().execute(
            'SELECT * FROM users WHERE id = ?', (user_id,)
        ).fetchone()
        if user:
            # Сравниваем версию в сессии с актуальной из БД. Старая cookie
            # имеет session_version < текущей — значит, был revoke-all после
            # её выдачи. session_version может отсутствовать в сессии
            # (cookie, выданная до миграции 025) — трактуем как 0, что
            # корректно валит её, как только хоть один revoke случится.
            db_ver = int(user['session_version'] or 0) if 'session_version' in user.keys() else 0
            raw_ver = session.get('session_version', 0)
            sess_ver = raw_ver if type(raw_ver) is int else -1
            if sess_ver < db_ver:
                # Сессия устарела — сбрасываем. Не abort(403) и не redirect,
                # чтобы behaviour совпадало с обычным «никто не залогинен»:
                # require_auth сам перенаправит анонима на /login, а /feed
                # покажет welcome. current_user() вернёт None.
                session.clear()
                g.current_user = None
                return None
    g.current_user = user
    return user

def is_moderator(user):
    """Может ли пользователь разбирать жалобы (moderator ИЛИ admin).

    Иерархия ролей: user → moderator → admin. Каждый старший умеет всё,
    что младший, поэтому moderator-проверка — это role IN ('moderator','admin').
    None (аноним) и незнакомая роль безопасно дают False. Колонка role
    добавляется миграцией 023; defensively через _role() — если колонки
    вдруг нет (старая база без миграции), не падаем, а считаем 'user'."""
    r = _role(user)
    return r in ('moderator', 'admin')


def is_admin(user):
    """root-права: назначение/снятие модераторов, перманентный бан.
    Только role == 'admin'."""
    return _role(user) == 'admin'


def _role(user):
    """Безопасно достаёт role из user-записи. None → 'user'-эквивалент."""
    if not user:
        return 'user'
    try:
        return user['role'] or 'user'
    except (KeyError, IndexError):
        # На случай базы без миграции 023 — считается обычным пользователем,
        # чтобы сайт не падал, а панель просто была недоступна.
        return 'user'


def is_blocked(conn, user_a_id, user_b_id):
    """Проверяет взаимную или одностороннюю блокировку между двумя пользователями."""
    if not user_a_id or not user_b_id or user_a_id == user_b_id:
        return False
    row = conn.execute('''
        SELECT 1 FROM user_blocks
        WHERE (blocker_id = ? AND blocked_id = ?)
           OR (blocker_id = ? AND blocked_id = ?)
        LIMIT 1
    ''', (user_a_id, user_b_id, user_b_id, user_a_id)).fetchone()
    return row is not None


def is_blocked_by(conn, blocker_id, blocked_id):
    """Проверяет, заблокировал ли blocker_id пользователя blocked_id."""
    if not blocker_id or not blocked_id or blocker_id == blocked_id:
        return False
    row = conn.execute('''
        SELECT 1 FROM user_blocks
        WHERE blocker_id = ? AND blocked_id = ?
        LIMIT 1
    ''', (blocker_id, blocked_id)).fetchone()
    return row is not None


def is_muted_by(conn, muter_id, muted_id):
    """Проверяет, скрыл ли muter_id пользователя muted_id.

    Односторонний: возвращает True только если muter скрыл muted. Обратное
    направление (muted скрыл muter) тут не проверяется — для feed-фильтра
    это и не нужно (фильтруем по 'кого скрыл Я', а не 'кто скрыл меня')."""
    if not muter_id or not muted_id or muter_id == muted_id:
        return False
    row = conn.execute(
        'SELECT 1 FROM user_mutes WHERE muter_id = ? AND muted_id = ? LIMIT 1',
        (muter_id, muted_id),
    ).fetchone()
    return row is not None

def friendship_state(conn, viewer_id, other_id):
    """Состояние дружбы между двумя людьми — ОДНИМ запросом в обе стороны.

    none     — ни заявки, ни дружбы;
    outgoing — заявку отправил viewer (можно отменить);
    incoming — заявку прислал другой (можно принять/отклонить);
    friends  — заявка принята;
    self     — это один и тот же человек (кнопка дружбы не нужна).

    Дружба хранится одной строкей (миграция 007), направление строки
    подсказывает, чья заявка: requester == viewer — исходящая."""
    if viewer_id == other_id:
        return 'self'
    row = conn.execute('''
        SELECT requester_id, status FROM friendships
        WHERE (requester_id = ? AND addressee_id = ?)
           OR (requester_id = ? AND addressee_id = ?)
    ''', (viewer_id, other_id, other_id, viewer_id)).fetchone()
    if row is None:
        return 'none'
    if row['status'] == 'accepted':
        return 'friends'
    return 'outgoing' if row['requester_id'] == viewer_id else 'incoming'


def privacy_allows(conn, viewer_id, owner_id, setting):
    """Решает, может ли viewer видеть объект/взаимодействовать с owner,
    исходя из значения privacy-настройки setting:

      'everyone' — кто угодно;
      'friends'  — только принятые друзья (friendship_state == 'friends');
      'nobody'   — никто, кроме самого владельца.

    Владелец всегда разрешён себе (viewer_id == owner_id → True).
    Неизвестное/пустое значение мягко трактуется как 'everyone' — чтобы
    сбой или старая строка без колонки не закрыли доступ случайно."""
    if viewer_id == owner_id:
        return True
    if not setting or setting == 'everyone':
        return True
    if setting == 'nobody':
        return False
    if setting == 'friends':
        return friendship_state(conn, viewer_id, owner_id) == 'friends'
    return True


def _nav_counts(user_id):
    """Одним SQL-запросом забирает 3 счётчика для левого меню."""
    row = get_db().execute('''
        SELECT
            (SELECT COUNT(*) FROM friendships
             WHERE addressee_id = ? AND status = 'pending'),
            (SELECT COUNT(*) FROM notifications
             WHERE user_id = ? AND is_read = 0),
            (SELECT COUNT(*) FROM messages
             WHERE receiver_id = ? AND is_read = 0)
    ''', (user_id, user_id, user_id)).fetchone()
    return row[0], row[1], row[2]


def _pending_reports_count():
    """Сколько жалоб ждут разбора (status='open'). Для бейджа в нав-баре —
    чтобы модератор видел очередь не заходя на /moderation. Вызывается только
    для is_moderator (см. inject_current_user), анонимам/юзерам счёт не нужен."""
    return get_db().execute(
        "SELECT COUNT(*) FROM reports WHERE status = 'open'"
    ).fetchone()[0]


@app.context_processor
def inject_current_user():
    """Делает current_user() и счётчики меню доступными во ВСЕХ шаблонах."""
    user = current_user()
    if user:
        incoming, unread_notif, unread_msg = _nav_counts(user['id'])
    else:
        incoming, unread_notif, unread_msg = 0, 0, 0
    mod = is_moderator(user)
    pending_reports = _pending_reports_count() if mod else 0
    return {
        'current_user': user,
        'incoming_requests': incoming,
        'unread_notifications': unread_notif,
        'unread_messages': unread_msg,
        'nav_sig': f'{incoming}-{unread_notif}-{unread_msg}',
        'is_moderator': mod,
        'is_admin': is_admin(user),
        'pending_reports': pending_reports,
        'reaction_emojis': REACTION_EMOJIS,
        'post_types': POST_TYPES,
    }


@app.route('/nav-poll')
def nav_poll():
    """Тихий опрос бейджей меню: если ничего не изменилось — 204 без перерисовки."""
    user = current_user()
    if not user:
        return '', 204

    incoming, unread_notif, unread_msg = _nav_counts(user['id'])
    new_sig = f'{incoming}-{unread_notif}-{unread_msg}'
    if request.args.get('sig') == new_sig:
        return '', 204

    return render_template(
        '_nav_poll.html',
        incoming_requests=incoming,
        unread_notifications=unread_notif,
        unread_messages=unread_msg,
        nav_sig=new_sig,
    )

@app.context_processor
def inject_csrf():
    """Делает csrf_token() доступным во всех шаблонах — для скрытого поля
    в POST-формах: <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">.
    Сам токен генерируется в before_request (см. csrf_protect)."""
    return {'csrf_token': lambda: session.get('csrf_token', '')}


@app.template_filter('format_content')
def format_content_filter(text):
    """Превращает #хештеги и веб-ссылки в кликабельные элементы с защитой от XSS."""
    if not text:
        return ''

    # Ищет веб-ссылки (группа 1) или #хештеги (группа 2 на латинице/кириллице)
    pattern = re.compile(
        r'(https?://[^\s<>"\'`]+)|(?<!\w)#([a-zA-Z0-9а-яА-ЯёЁ_]{2,40})'
    )
    parts = []
    last_idx = 0
    for m in pattern.finditer(text):
        start, end = m.span()
        if start > last_idx:
            parts.append(html.escape(text[last_idx:start]))

        url_match, tag_match = m.groups()
        if url_match:
            safe_url = html.escape(url_match)
            parts.append(
                f'<a href="{safe_url}" target="_blank" rel="noopener nofollow" '
                f'class="text-[#0077FF] hover:underline break-all">{safe_url}</a>'
            )
        elif tag_match:
            safe_tag = html.escape(tag_match)
            tag_url = url_for('feed', tag=tag_match.lower())
            parts.append(
                f'<a href="{tag_url}" class="text-[#0077FF] hover:underline font-semibold">#{safe_tag}</a>'
            )
        last_idx = end

    if last_idx < len(text):
        parts.append(html.escape(text[last_idx:]))

    return Markup(''.join(parts))

def _extract_recent_tags(conn, limit=6):
    """Извлекает популярные хештеги из последних публикаций (без N+1 и лишних таблиц)."""
    rows = conn.execute('''
        SELECT content FROM posts
        WHERE in_feed = 1 AND is_hidden = 0 AND content LIKE '%#%'
        ORDER BY id DESC LIMIT 50
    ''').fetchall()
    tag_counts = {}
    for r in rows:
        tags = re.findall(r'(?<!\w)#([a-zA-Z0-9а-яА-ЯёЁ_]{2,40})', r['content'] or '')
        for t in set(tags):
            tl = t.lower()
            tag_counts[tl] = tag_counts.get(tl, 0) + 1
    sorted_tags = sorted(tag_counts.items(), key=lambda x: x[1], reverse=True)
    return [t[0] for t in sorted_tags[:limit]]

@app.template_filter('plural')
def plural_filter(n, one, few, many):
    """Русская плюрализация: {{ n | plural('друг', 'друга', 'друзей') }}.

    Правило: остаток 1 (кроме …11) — «один» (1 друг, 21 друг);
    остаток 2-4 (кроме 12-14) — «пара» (2 друга, 23 друга);
    всё остальное (0, 5-20, 11-14) — «много» (5 друзей, 11 друзей).
    Фильтр общий: в friends.html он же согласует «заявку/заявки/заявок».
    Без него осталась бы наивная конструкция «n==1 ? друг : друзей» —
    а она врёт на «2 друга»."""
    n = int(n)
    if n % 10 == 1 and n % 100 != 11:
        return one
    if 2 <= n % 10 <= 4 and not (12 <= n % 100 <= 14):
        return few
    return many

MONTHS_RU = (
    '', 'янв', 'фев', 'мар', 'апр', 'май', 'июн',
    'июл', 'авг', 'сен', 'окт', 'ноя', 'дек',
)


@app.template_filter('short_dt')
def short_dt_filter(iso_str):
    """2026-12-08T17:06:04 -> 'сегодня в 17:06' / '8 дек в 17:06'."""
    if not iso_str:
        return ''
    try:
        dt = datetime.fromisoformat(iso_str)
    except ValueError:
        return iso_str
    month = MONTHS_RU[dt.month]
    now = datetime.now()
    if dt.year != now.year:
        return f'{dt.day} {month} {dt.year}'
    if dt.date() == now.date():
        return f'сегодня в {dt:%H:%M}'
    return f'{dt.day} {month} в {dt:%H:%M}'

@app.template_filter('chat_day')
def chat_day_filter(iso_str):
    """2026-12-08T17:06:04 -> 'Сегодня' / 'Вчера' / '5 дек'."""
    if not iso_str:
        return ''
    try:
        d = datetime.fromisoformat(iso_str).date()
    except ValueError:
        return iso_str[:10]
    today = datetime.now().date()
    diff = (today - d).days
    if diff == 0:
        return 'Сегодня'
    if diff == 1:
        return 'Вчера'
    month = MONTHS_RU[d.month]
    if d.year != today.year:
        return f'{d.day} {month} {d.year}'
    return f'{d.day} {month}'

# Полные названия месяцев в родительном падеже — для поля «День рождения»
# («9 декабря 1990»), где краткая форма «9 дек» смотрелась бы суховато.
MONTHS_RU_FULL = (
    '', 'января', 'февраля', 'марта', 'апреля', 'мая', 'июня',
    'июля', 'августа', 'сентября', 'октября', 'ноября', 'декабря',
)


@app.template_filter('ru_date')
def ru_date_filter(value):
    """'1990-12-09' -> '9 декабря 1990'. Пусто/невалид -> ''.
    Для поля «День рождения» в блоке «Подробная информация» профиля."""
    if not value:
        return ''
    try:
        d = datetime.fromisoformat(str(value)).date()
    except ValueError:
        return ''
    return f'{d.day} {MONTHS_RU_FULL[d.month]} {d.year}'

# Online-статус: пользователь считается «в сети», если его
# last_seen_at свежее ONLINE_THRESHOLD_SEC секунд. Heartbeat (update_presence)
# пишет last_seen_at не чаще PRESENCE_WRITE_INTERVAL — иначе каждое
# HTMX-поллинг-сообщений плодило бы записи в users.
ONLINE_THRESHOLD_SEC = 300      # 5 минут
PRESENCE_WRITE_INTERVAL = 60    # троттлинг записи heartbeat'а


@app.template_filter('is_online')
def is_online_filter(last_seen_at):
    """last_seen_at (ISO) -> bool: True, если свежее ONLINE_THRESHOLD_SEC секунд.
    Пусто/невалид/отсутствует -> False. В шаблонах: {% if f.last_seen_at|is_online %}."""
    if not last_seen_at:
        return False
    try:
        d = datetime.fromisoformat(last_seen_at)
    except ValueError:
        return False
    return (datetime.now() - d).total_seconds() < ONLINE_THRESHOLD_SEC

# ---------------------------------------------------------------------------
# Логирование запросов
# ---------------------------------------------------------------------------

@app.before_request
def log_request_start():
    """Ставит метку старта запроса в flask.g — после_request считает длительность.

    Зарегистрирован ПЕРВЫМ среди before_request: даже если последующий
    before_request (rate_limit_protect) вернёт ответ и прервёт цепочку,
    метка уже стоит, и after_request сможет посчитать duration. Без этого
    отвергнутые rate-limit'ом запросы логировались бы с duration='- '."""
    g.req_start = time.monotonic()


@app.after_request
def log_request_end(response):
    """Access-лог на каждый запрос + security-лог для 400/403/429.

    /static/ не логируем — шум от ассетов заглушит полезные записи.

    Security-лог реализован централизованно по статусу, а не россыпью
    хуков в каждом роуте: abort(403) разбросан по ~15 местам в app.py,
    и дублировать log_security рядом с каждым — хрупко и легко забыть.
    Здесь же одно место ловит все 403 (и 400-CSRF, и 429-rate-limit)
    единообразно. Неудачный вход (статус 200 — форма перерисовывается)
    статусом не выделяется, его логирует сам роут login()."""
    if request.path.startswith('/static/'):
        return response

    started = getattr(g, 'req_start', None)
    duration_ms = int((time.monotonic() - started) * 1000) if started else 0

    # method/path/status/IP/duration — IP подставляет _IpFilter из формата.
    # path без query-string: в URL VibeNet нет секретов, но defensively
    # не пишем ?token=..., если такое когда-нибудь появится.
    log_access_event(request.method, request.path, response.status_code, duration_ms)

    label = security_label_for_status(response.status_code)
    if label:
        log_security(label, path=request.path)

    return response


@app.after_request
def set_security_headers(response):
    """Базовые security-заголовки на каждый ответ (clickjacking, MIME-sniff,
    referrer-leak, HSTS за HTTPS). setdefault — не перетираем, если прокси
    уже задал значение. HSTS только при request.is_secure (ProxyFix x_proto=1
    видит HTTPS за туннелем) — иначе в dev на http можно заблокировать себе
    доступ к сайту долгой HSTS-инструкцией."""
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'DENY')
    response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    if request.is_secure:
        response.headers.setdefault(
            'Strict-Transport-Security', 'max-age=31536000; includeSubDomains'
        )
    return response


@app.errorhandler(500)
def log_server_error(exc):
    """Логирует необработанное исключение с traceback, затем отдаёт 500.

    В debug-режиме (app.run(debug=True)) и при TESTING Flask НЕ преобразует
    исключения в 500 — вмешивается дебаггер/прокидывается наружу, и этот
    хук не срабатывает. В проде (debug=False) — срабатывает на каждой 5xx."""
    log_error_event(exc)
    return Response('Внутренняя ошибка сервера.', status=500)


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------

@app.before_request
def rate_limit_protect():
    """Ограничение частоты запросов: отбивает brute-force и спам кодом 429.

    Применяется только к POST на auth- и write-эндпоинтах (полный список —
    в ratelimit.ENDPOINT_GROUPS). Ключ — IP клиента (request.remote_addr);
    за NAT один IP на много людей, поэтому лимиты сбалансированные, не
    жёсткие. Подробности и лимиты — в ratelimit.py.

    Зарегистрирован ПЕРЕД csrf_protect: хотим считать ВСЕ попытки входа
    (включая те, что пришли без валидного CSRF), иначе брутфорсер мог бы
    обходить лимит, намеренно портя токен. 429 отдаётся с заголовком
    Retry-After и коротким текстом — он читается и в браузере, и в
    HTMX-target (последний подставит текст в целевой элемент).

    Отключается через app.config['RATE_LIMITING_ENABLED'] = False —
    используется в тестах, которые намеренно шумят одним эндпоинтом."""
    if not rl_is_enabled():
        return None
    if request.method != 'POST':
        return None
    group = rl_group_for_endpoint(request.endpoint)
    if not group:
        return None

    key = request.remote_addr or 'unknown'
    allowed, retry_after = rl_check(group, key)
    if allowed:
        return None

    resp = Response('Слишком много запросов. Подождите немного.', status=429)
    resp.headers['Retry-After'] = str(retry_after)
    return resp


@app.after_request
def rate_limit_cleanup(response):
    """Подчищает протухшие бакеты limiter'а, чтобы in-memory store не рос
    бесконечно. Дёшев и безопасен для не-лимитируемых запросов тоже."""
    rl_cleanup()
    return response


# ---------------------------------------------------------------------------
# CSRF-защита
# ---------------------------------------------------------------------------

@app.before_request
def csrf_protect():
    """Защита от Cross-Site Request Forgery (синхронизатор-токен):

      1. При любом заходе генерируем случайный токен и кладём в сессию
         (cookie подписана SECRET_KEY — подделать токен нельзя).
      2. Каждая POST-форма несёт этот токен в скрытом поле.
      3. Любой POST без совпадающего токена отбивается кодом 400.

    Чужой сайт не может прочитать токен из cookie жертвы (same-origin),
    поэтому собрать валидную форму от чужого имени не может.
    compare_digest сравнивает за постоянное время — защита от timing-атак."""
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)

    if request.method == 'POST':
        sent = request.form.get('csrf_token', '')
        stored = session.get('csrf_token', '')
        if not stored or not secrets.compare_digest(stored, sent):
            abort(400, description='CSRF: неверный или отсутствующий токен')


# ---------------------------------------------------------------------------
# Контроль доступа (контент скрыт от неавторизованных)
# ---------------------------------------------------------------------------

@app.before_request
def require_auth():
    """Анонимов пускает только на публичные эндпоинты (см. PUBLIC_ENDPOINTS);
    всё остальное — редирект на /login.

    Зарегистрирован ПОСЛЕ csrf_protect: для POST без CSRF-токена хотим 400
    (это атака/ошибка), а не тихий редирект; для POST с валидным CSRF от
    анонима — редирект на /login (такой запрос корректен по форме, но
    требует авторизации). Существующие тесты на 400-без-CSRF при анонимном
    POST /post / /post/<id>/like остаются зелёными.

    HTMX-запросы тоже получают 302 — htmx последует за Location и уведёт
    браузер на страницу входа. Спец-фрагмент «войдите» не возвращаем:
    единый редирект проще и предсказуемее для всех клиентов.

    После входа всегда возвращаем на ленту (url_for('feed')), без next-
    параметра — так решил продукт: аноним не теряет контекст «я хотел войти»,
    но и не возвращается на случайный защищённый URL."""
    if request.endpoint in PUBLIC_ENDPOINTS:
        return None
    if current_user() is not None:
        return None
    return redirect(url_for('login'))


@app.before_request
def update_presence():
    """Heartbeat online-статуса (PROF-13): для залогиненного пользователя
    обновляет users.last_seen_at, но не чаще раза в PRESENCE_WRITE_INTERVAL
    секунд. Троттлинг — через session['last_heartbeat']: иначе каждое
    HTMX-поллинговое сообщение о диалогах плодило бы запись в users.

    Зарегистрирован ПОСЛЕ require_auth: если тот перенаправил анонима
    (302 на /login), цепочка before_request прерывается и heartbeat не
    выполнится. Анонимам last_seen_at не нужен. current_user() здесь НЕ
    зовём — лишний SELECT ни к чему, id берём прямо из session."""
    uid = session.get('user_id')
    if not uid:
        return None
    now = datetime.now()
    last_hb = session.get('last_heartbeat')
    if last_hb:
        try:
            if (now - datetime.fromisoformat(last_hb)).total_seconds() < PRESENCE_WRITE_INTERVAL:
                return None
        except ValueError:
            pass  # битая строка в сессии — просто перезапишем
    stamp = now.isoformat(timespec='seconds')
    conn = get_db()
    conn.execute(
        'UPDATE users SET last_seen_at = ? WHERE id = ?', (stamp, uid)
    )
    conn.commit()
    session['last_heartbeat'] = stamp
    return None


# ---------------------------------------------------------------------------
# Лента и посты
# ---------------------------------------------------------------------------

@app.route('/')
def feed():
    """Лента постов от новых к старым: все (?tab=all) или друзья (?tab=friends).

    Анонимов лента не видит (SAFE-13): вместо постов им отдаётся
    welcome-страница с кнопками входа/регистрации. require_auth пропускает
    этот эндпоинт (он в PUBLIC_ENDPOINTS), а разруливает анонима сам роут —
    так welcome живёт на естественном URL '/', а не на отдельном /welcome."""
    if current_user() is None:
        return render_template('welcome.html')

    page = request.args.get('page', 1, type=int) or 1
    page = max(page, 1)

    viewer = current_user()
    viewer_id = viewer['id'] if viewer else 0
    tab = request.args.get('tab', 'all')
    if not viewer or tab != 'friends':
        tab = 'all'

    tag = request.args.get('tag', '').strip().lstrip('#').lower()
    post_type = request.args.get('type', '').strip()
    if post_type not in POST_TYPES:
        post_type = ''

    block_sql = ''
    block_params = ()
    if viewer_id:
        block_sql = '''
            AND posts.user_id NOT IN (
                SELECT blocked_id FROM user_blocks WHERE blocker_id = ?
                UNION
                SELECT blocker_id FROM user_blocks WHERE blocked_id = ?
            )
        '''
        block_params = (viewer_id, viewer_id)

    # Mute-фильтр. Односторонний — скрывает только тех, кого
    # скрыл Я. В отличие от block (двусторонний, UNION оба направления),
    # mute не имеет зеркального направления: если B скрыл A, осты B видны в ленте A
    # Фильтруем «чьи посты Я не хочу видеть» = SELECT muted_id WHERE muter=me.
    mute_sql = ''
    mute_params = ()
    if viewer_id:
        mute_sql = '''
            AND posts.user_id NOT IN (
                SELECT muted_id FROM user_mutes WHERE muter_id = ?
            )
        '''
        mute_params = (viewer_id,)

    tag_sql = ''
    tag_params = ()
    if tag:
        tag_sql = " AND ci_lower(posts.content) LIKE ? ESCAPE '!' "
        tag_params = (_like_pattern(f'#{tag}'),)

    type_sql = ''
    type_params = ()
    if post_type:
        type_sql = ' AND posts.post_type = ? '
        type_params = (post_type,)

    hide_sql = f'{block_sql} {mute_sql} {tag_sql} {type_sql}'
    hide_params = (*block_params, *mute_params, *tag_params, *type_params)

    if tab == 'friends':
        where_sql = f'''
            WHERE posts.in_feed = 1 AND posts.is_hidden = 0
              AND (posts.user_id = ?
               OR posts.user_id IN (
                   SELECT CASE WHEN requester_id = ? THEN addressee_id ELSE requester_id END
                   FROM friendships
                   WHERE status = 'accepted' AND (requester_id = ? OR addressee_id = ?)
               )) {hide_sql}
        '''
        filter_params = (viewer_id, viewer_id, viewer_id, viewer_id, *hide_params)
    else:
        where_sql = f'WHERE posts.in_feed = 1 AND posts.is_hidden = 0 {hide_sql}'
        filter_params = hide_params

    conn = get_db()
    total = conn.execute(
        f'SELECT COUNT(*) FROM posts {where_sql}', filter_params
    ).fetchone()[0]
    total_pages = max(1, (total + POSTS_PER_PAGE - 1) // POSTS_PER_PAGE)
    page = min(page, total_pages)  # ?page=999 прижмётся к последней странице
    offset = (page - 1) * POSTS_PER_PAGE

    posts = conn.execute(f'''
        SELECT posts.*, users.username, users.full_name, users.avatar_path,
               (SELECT COUNT(*) FROM likes WHERE likes.post_id = posts.id) AS like_count,
               (SELECT COUNT(*) FROM comments WHERE comments.post_id = posts.id) AS comment_count,
               EXISTS (
                   SELECT 1 FROM likes
                   WHERE likes.post_id = posts.id AND likes.user_id = ?
               ) AS liked,
               EXISTS (
                   SELECT 1 FROM saved_posts
                   WHERE saved_posts.post_id = posts.id AND saved_posts.user_id = ?
               ) AS saved
        FROM posts
        JOIN users ON posts.user_id = users.id
        {where_sql}
        ORDER BY posts.id DESC
        LIMIT ? OFFSET ?
    ''', (viewer_id, viewer_id, *filter_params, POSTS_PER_PAGE, offset)).fetchall()

    reactions_map = _fetch_reactions_map(
        conn, 'post', [p['id'] for p in posts], viewer_id
    )
    polls_map = _fetch_polls_map(conn, [p['id'] for p in posts], viewer_id)
    popular_tags = _extract_recent_tags(conn)
    return render_template(
        'feed.html', posts=posts, page=page, total_pages=total_pages, tab=tab,
        tag=tag, post_type=post_type, popular_tags=popular_tags,
        reactions_map=reactions_map, polls_map=polls_map,
    )

def _avatar_classes_for_shape(shape):
    """Генерирует CSS-классы для карточки аватара на профиле в зависимости от формы."""
    base = 'w-full text-5xl font-bold ring-4 ring-white dark:ring-[#161b22] shadow-sm'
    if shape == 'circle':
        return f'{base} aspect-square rounded-full'
    if shape == 'rect':
        return f'{base} aspect-[3/4] rounded-2xl'
    return f'{base} aspect-square rounded-2xl'

def _save_post_image(file):
    """Проверяет, поворачивает по EXIF и сжимает картинку поста до 1200px."""
    ext = file.filename.rsplit('.', 1)[-1].lower() if '.' in file.filename else ''
    if ext not in ALLOWED_AVATAR_EXTS:
        return None, ('Разрешены только картинки: '
                      + ', '.join(sorted(ALLOWED_AVATAR_EXTS)))

    file.seek(0, 2)
    if file.tell() > MAX_POST_IMAGE_BYTES:
        return None, f'Картинка больше {MAX_POST_IMAGE_BYTES // (1024 * 1024)} МБ'

    file.seek(0)
    try:
        img = Image.open(file)
        img.load()
    except (UnidentifiedImageError, OSError, SyntaxError, ValueError):
        # SyntaxError поднимает PIL на ломаных PNG (битый chunk и т.п.) —
        # это тоже «не картинка», отбиваем как прочий мусор, а не 500-й.
        return None, 'Файл не похож на картинку'

    dir_path = os.path.join(app.static_folder, 'uploads', 'posts')
    os.makedirs(dir_path, exist_ok=True)

    # Проверяем реальный формат байтов через img.format, а не только расширение.
    # Анимированный GIF сохраняем как есть (лимит 4 МБ уже проверен выше).
    if img.format == 'GIF' and getattr(img, 'is_animated', False):
        name = f'{secrets.token_hex(16)}.gif'
        file.seek(0)
        file.save(os.path.join(dir_path, name))
        return f'uploads/posts/{name}', None

    # Поправляем поворот по EXIF (частая беда фото с телефонов)
    img = ImageOps.exif_transpose(img)
    # Сжимаем с сохранением пропорций, не растягивая маленькие
    img.thumbnail((POST_IMAGE_MAX_SIDE, POST_IMAGE_MAX_SIDE))
    img = img.convert('RGB')

    name = f'{secrets.token_hex(16)}.jpg'
    img.save(os.path.join(dir_path, name), 'JPEG', quality=85)
    return f'uploads/posts/{name}', None

def _fetch_polls_map(conn, post_ids, viewer_id):
    """Забирает опросы и статистику голосов для списка постов без N+1."""
    ids = list(dict.fromkeys(post_ids))
    if not ids:
        return {}

    placeholders = ','.join('?' * len(ids))
    polls = conn.execute(
        f'SELECT * FROM polls WHERE post_id IN ({placeholders})', ids
    ).fetchall()
    if not polls:
        return {}

    poll_ids = [p['id'] for p in polls]
    p_placeholders = ','.join('?' * len(poll_ids))
    options = conn.execute(
        f'SELECT * FROM poll_options WHERE poll_id IN ({p_placeholders}) '
        f'ORDER BY sort_order ASC, id ASC',
        poll_ids,
    ).fetchall()
    votes = conn.execute(
        f'SELECT poll_id, option_id, user_id FROM poll_votes '
        f'WHERE poll_id IN ({p_placeholders})',
        poll_ids,
    ).fetchall()

    options_by_poll = {pid: [] for pid in poll_ids}
    for opt in options:
        options_by_poll[opt['poll_id']].append(opt)

    counts_by_option = {}
    voters_by_poll = {pid: set() for pid in poll_ids}
    viewer_votes_by_poll = {pid: set() for pid in poll_ids}
    for v in votes:
        pid = v['poll_id']
        oid = v['option_id']
        counts_by_option[oid] = counts_by_option.get(oid, 0) + 1
        voters_by_poll[pid].add(v['user_id'])
        if viewer_id and v['user_id'] == viewer_id:
            viewer_votes_by_poll[pid].add(oid)

    result = {}
    for p in polls:
        pid = p['id']
        opts = options_by_poll.get(pid, [])
        total_voters = len(voters_by_poll[pid])
        total_votes = sum(counts_by_option.get(o['id'], 0) for o in opts)
        denom = total_voters if p['multiple'] else total_votes
        user_voted = viewer_votes_by_poll[pid]
        formatted_opts = []
        for o in opts:
            cnt = counts_by_option.get(o['id'], 0)
            pct = round((cnt / denom) * 100) if denom > 0 else 0
            formatted_opts.append({
                'id': o['id'],
                'label': o['label'],
                'count': cnt,
                'percent': pct,
                'selected': o['id'] in user_voted,
            })
        result[p['post_id']] = {
            'id': pid,
            'post_id': p['post_id'],
            'question': p['question'],
            'multiple': bool(p['multiple']),
            'is_closed': bool(p['is_closed']),
            'total_voters': total_voters,
            'has_voted': bool(user_voted),
            'show_results': bool(user_voted) or bool(p['is_closed']),
            'options': formatted_opts,
        }
    return result


def _delete_post_poll(conn, post_id):
    """Удаляет опрос поста вместе с вариантами и голосами (FK без CASCADE)."""
    poll = conn.execute(
        'SELECT id FROM polls WHERE post_id = ?', (post_id,)
    ).fetchone()
    if poll:
        conn.execute('DELETE FROM poll_votes WHERE poll_id = ?', (poll['id'],))
        conn.execute('DELETE FROM poll_options WHERE poll_id = ?', (poll['id'],))
        conn.execute('DELETE FROM polls WHERE id = ?', (poll['id'],))

def _render_poll_widget(conn, poll, viewer_id, error=None):
    """Рендерит обновлённый HTMX-виджет опроса."""
    polls_map = _fetch_polls_map(conn, [poll['post_id']], viewer_id)
    return render_template(
        '_post_poll.html',
        poll=polls_map.get(poll['post_id']),
        post_owner_id=poll['post_user_id'],
        error=error,
    )


@app.route('/poll/<int:poll_id>/vote', methods=['POST'])
def poll_vote(poll_id):
    """Голосование в опросе (одиночное или множественное, HTMX)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    poll = conn.execute(
        'SELECT polls.*, posts.user_id AS post_user_id '
        'FROM polls JOIN posts ON posts.id = polls.post_id '
        'WHERE polls.id = ?',
        (poll_id,),
    ).fetchone()
    if not poll:
        abort(404)
    if is_blocked(conn, user['id'], poll['post_user_id']):
        abort(403)
    if poll['is_closed']:
        return _render_poll_widget(conn, poll, user['id'], error='Опрос уже завершён')

    chosen = request.form.getlist('option_id', type=int)
    if not chosen:
        return _render_poll_widget(conn, poll, user['id'], error='Выберите вариант')

    valid_ids = {
        r['id'] for r in conn.execute(
            'SELECT id FROM poll_options WHERE poll_id = ?', (poll_id,)
        ).fetchall()
    }
    if not set(chosen).issubset(valid_ids):
        abort(400)

    if not poll['multiple']:
        chosen = [chosen[0]]

    now = datetime.now().isoformat(timespec='seconds')
    conn.execute(
        'DELETE FROM poll_votes WHERE poll_id = ? AND user_id = ?',
        (poll_id, user['id']),
    )
    for oid in dict.fromkeys(chosen):
        conn.execute(
            'INSERT INTO poll_votes (poll_id, option_id, user_id, created_at) '
            'VALUES (?, ?, ?, ?)',
            (poll_id, oid, user['id'], now),
        )
    conn.commit()
    return _render_poll_widget(conn, poll, user['id'])


@app.route('/poll/<int:poll_id>/unvote', methods=['POST'])
def poll_unvote(poll_id):
    """Сбросить свой голос, чтобы переголосовать (если опрос не закрыт)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    poll = conn.execute(
        'SELECT polls.*, posts.user_id AS post_user_id '
        'FROM polls JOIN posts ON posts.id = polls.post_id '
        'WHERE polls.id = ?',
        (poll_id,),
    ).fetchone()
    if not poll:
        abort(404)
    if is_blocked(conn, user['id'], poll['post_user_id']):
        abort(403)
    if poll['is_closed']:
        return _render_poll_widget(conn, poll, user['id'], error='Опрос уже завершён')

    conn.execute(
        'DELETE FROM poll_votes WHERE poll_id = ? AND user_id = ?',
        (poll_id, user['id']),
    )
    conn.commit()
    return _render_poll_widget(conn, poll, user['id'])


@app.route('/poll/<int:poll_id>/close', methods=['POST'])
def poll_close(poll_id):
    """Завершить или возобновить опрос (только автор поста)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    poll = conn.execute(
        'SELECT polls.*, posts.user_id AS post_user_id '
        'FROM polls JOIN posts ON posts.id = polls.post_id '
        'WHERE polls.id = ?',
        (poll_id,),
    ).fetchone()
    if not poll:
        abort(404)
    if poll['post_user_id'] != user['id']:
        abort(403)

    new_closed = 0 if poll['is_closed'] else 1
    conn.execute(
        'UPDATE polls SET is_closed = ? WHERE id = ?', (new_closed, poll_id)
    )
    conn.commit()
    return _render_poll_widget(conn, poll, user['id'])

@app.route('/post', methods=['POST'])
def create_post():
    """Создаёт пост (текст, картинка или оба) из ленты или со своей стены."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    next_page = request.form.get('next')
    back_url = (
        url_for('profile', username=user['username'])
        if next_page == 'profile'
        else url_for('feed')
    )

    content = request.form.get('content', '').strip()
    file = request.files.get('image')
    image_path = None

    if file and file.filename:
        image_path, error = _save_post_image(file)
        if error:
            flash(error)
            return redirect(back_url)

    poll_question = request.form.get('poll_question', '').strip()[:200]
    poll_options = [
        o.strip()[:120] for o in request.form.getlist('poll_option') if o.strip()
    ][:6]
    if poll_question and len(poll_options) < 2:
        flash('Для опроса нужен вопрос и минимум 2 варианта ответа')
        return redirect(back_url)
    if not poll_question and poll_options:
        flash('Укажите вопрос опроса')
        return redirect(back_url)

    has_poll = bool(poll_question and len(poll_options) >= 2)
    if content or image_path or has_poll:
        conn = get_db()
        # Чекбокс «Разрешить комментарии». HTML-форма отправляет
        # 'on' когда чекбокс отмечен, и ничего когда снят. Сервер сводит к
        # 1/0: всё, что не пришло явно или не равно 'on'/'1'/'true' → 0.
        # Отключить комментарии минуя
        # форму можно только через БД, что эквивалентно admin-действию.
        raw = request.form.get('comments_enabled', '')
        comments_enabled = 1 if raw in ('on', '1', 'true', 'yes') else 0
        raw_type = request.form.get('post_type', '').strip()
        post_type = raw_type if raw_type in POST_TYPES else 'post'
        now = datetime.now().isoformat(timespec='seconds')
        cur = conn.execute(
            'INSERT INTO posts (user_id, content, image_path, created_at, '
            'comments_enabled, post_type) VALUES (?, ?, ?, ?, ?, ?)',
            (user['id'], content, image_path, now, comments_enabled, post_type)
        )
        if has_poll:
            multiple = 1 if request.form.get('poll_multiple') in ('on', '1', 'true', 'yes') else 0
            p_cur = conn.execute(
                'INSERT INTO polls (post_id, question, multiple, is_closed, created_at) '
                'VALUES (?, ?, ?, 0, ?)',
                (cur.lastrowid, poll_question, multiple, now),
            )
            for idx, label in enumerate(poll_options):
                conn.execute(
                    'INSERT INTO poll_options (poll_id, label, sort_order) '
                    'VALUES (?, ?, ?)',
                    (p_cur.lastrowid, label, idx),
                )
        conn.commit()
    return redirect(back_url)


@app.route('/post/<int:post_id>/body')
def post_body(post_id):
    """Возвращает обычное содержимое поста (при нажатии «Отмена» в редакторе)."""
    post = get_db().execute(
        'SELECT * FROM posts WHERE id = ?', (post_id,)
    ).fetchone()
    if not post:
        abort(404)
    return render_template('_post_body.html', post=post)


@app.route('/post/<int:post_id>/edit', methods=['GET', 'POST'])
def edit_post(post_id):
    """Inline-редактирование своего поста (HTMX)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    post = conn.execute(
        'SELECT * FROM posts WHERE id = ?', (post_id,)
    ).fetchone()
    if not post:
        abort(404)
    if post['user_id'] != user['id']:
        abort(403)

    if request.method == 'POST':
        content = request.form.get('content', '').strip()
        has_poll = conn.execute(
            'SELECT 1 FROM polls WHERE post_id = ?', (post_id,)
        ).fetchone() is not None
        if not content and not post['image_path'] and not has_poll:
            return render_template(
                '_post_edit.html', post=post, content=content,
                error='Пост без картинки не может быть пустым',
            )
        # SAFE-07: чекбокс «Разрешить комментарии» в inline-редакторе —
        # тот же control surface, что и текст. Сводим к 1/0 как в create_post.
        raw = request.form.get('comments_enabled', '')
        comments_enabled = 1 if raw in ('on', '1', 'true', 'yes') else 0
        raw_type = request.form.get('post_type', '').strip()
        post_type = raw_type if raw_type in POST_TYPES else (post['post_type'] or 'post')
        conn.execute(
            'UPDATE posts SET content = ?, comments_enabled = ?, post_type = ? '
            'WHERE id = ?',
            (content, comments_enabled, post_type, post_id),
        )
        conn.commit()
        post = conn.execute(
            'SELECT * FROM posts WHERE id = ?', (post_id,)
        ).fetchone()
        return render_template('_post_body.html', post=post)

    return render_template('_post_edit.html', post=post)


@app.route('/post/<int:post_id>/delete', methods=['POST'])
def delete_post(post_id):
    """Удаление своего поста: сначала лайки и комменты (FK!), потом пост и картинка."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    post = conn.execute(
        'SELECT * FROM posts WHERE id = ?', (post_id,)
    ).fetchone()
    if not post:
        abort(404)
    if post['user_id'] != user['id']:
        abort(403)

    # В likes и comments нет ON DELETE CASCADE, а PRAGMA foreign_keys = ON включён —
    # поэтому дочерние записи сносим явно до удаления самого поста.
    conn.execute('DELETE FROM likes WHERE post_id = ?', (post_id,))
    conn.execute(
        "DELETE FROM reactions WHERE target_type = 'post' AND target_id = ?",
        (post_id,),
    )
    conn.execute('DELETE FROM comments WHERE post_id = ?', (post_id,))
    conn.execute('DELETE FROM notifications WHERE post_id = ?', (post_id,))
    conn.execute('DELETE FROM collection_posts WHERE post_id = ?', (post_id,))
    conn.execute('DELETE FROM saved_posts WHERE post_id = ?', (post_id,))
    conn.execute('UPDATE users SET pinned_post_id = NULL WHERE pinned_post_id = ?',(post_id,))
    _delete_post_poll(conn, post_id)
    conn.execute('DELETE FROM posts WHERE id = ?', (post_id,))
    conn.commit()

    if post['image_path']:
        try:
            os.remove(os.path.join(app.static_folder, post['image_path']))
        except OSError:
            pass

    if request.headers.get('HX-Request'):
        return ''
    return redirect(url_for('feed'))

@app.route('/post/<int:post_id>/pin', methods=['POST'])
def pin_post(post_id):
    """Закрепляет или открепляет свой пост на стене своего профиля (PRG)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    post = conn.execute(
        'SELECT id, user_id FROM posts WHERE id = ?', (post_id,)
    ).fetchone()
    if not post:
        abort(404)
    if post['user_id'] != user['id']:
        abort(403)

    new_pinned = None if user['pinned_post_id'] == post_id else post_id
    conn.execute(
        'UPDATE users SET pinned_post_id = ? WHERE id = ?',
        (new_pinned, user['id'])
    )
    conn.commit()
    return redirect(url_for('profile', username=user['username']))

# ---------------------------------------------------------------------------
# Поиск
# ---------------------------------------------------------------------------

def _like_pattern(q):
    """Готовит безопасный шаблон для LIKE ... ESCAPE '!'."""
    q_esc = (
        q.lower()
        .replace('!', '!!')
        .replace('%', '!%')
        .replace('_', '!_')
    )
    return f'%{q_esc}%'


@app.route('/search')
def search():
    """Поиск пользователей и постов по подстроке (?q=...)."""
    q = request.args.get('q', '').strip()
    users = []
    posts = []

    if q:
        pattern = _like_pattern(q)
        viewer_id = current_user()['id'] if current_user() else 0
        conn = get_db()
        hide_admin_sql = (
            "" if is_moderator(current_user()) else "AND users.username != 'admin'"
        )
        users = conn.execute(f'''
            SELECT id, username, full_name, bio, avatar_path
            FROM users
            WHERE (ci_lower(username) LIKE ? ESCAPE '!'
               OR ci_lower(full_name) LIKE ? ESCAPE '!'
               OR ci_lower(bio) LIKE ? ESCAPE '!')
              {hide_admin_sql}
              AND users.id NOT IN (
                  SELECT blocked_id FROM user_blocks WHERE blocker_id = ?
                  UNION
                  SELECT blocker_id FROM user_blocks WHERE blocked_id = ?
              )
            ORDER BY full_name
            LIMIT 20
        ''', (pattern, pattern, pattern, viewer_id, viewer_id)).fetchall()

        posts = conn.execute('''
            SELECT posts.*, users.username, users.full_name, users.avatar_path,
                   (SELECT COUNT(*) FROM likes WHERE likes.post_id = posts.id) AS like_count,
                   (SELECT COUNT(*) FROM comments WHERE comments.post_id = posts.id) AS comment_count,
                   EXISTS (
                       SELECT 1 FROM likes
                       WHERE likes.post_id = posts.id AND likes.user_id = ?
                   ) AS liked,
                   EXISTS (
                       SELECT 1 FROM saved_posts
                       WHERE saved_posts.post_id = posts.id AND saved_posts.user_id = ?
                   ) AS saved
            FROM posts
            JOIN users ON posts.user_id = users.id
            WHERE posts.in_feed = 1 AND posts.is_hidden = 0 AND ci_lower(posts.content) LIKE ? ESCAPE '!'
              AND posts.user_id NOT IN (
                  SELECT blocked_id FROM user_blocks WHERE blocker_id = ?
                  UNION
                  SELECT blocker_id FROM user_blocks WHERE blocked_id = ?
              )
            ORDER BY posts.id DESC
            LIMIT 30
        ''', (viewer_id, viewer_id, pattern, viewer_id, viewer_id)).fetchall()

    viewer_id = current_user()['id'] if current_user() else 0
    reactions_map = (
        _fetch_reactions_map(get_db(), 'post', [p['id'] for p in posts], viewer_id)
        if posts else {}
    )
    polls_map = (
        _fetch_polls_map(get_db(), [p['id'] for p in posts], viewer_id)
        if posts else {}
    )
    return render_template(
        'search.html', q=q, users=users, posts=posts,
        reactions_map=reactions_map, polls_map=polls_map,
    )

@app.route('/search/quick')
def search_quick():
    """Живой выпадающий список поиска в шапке (HTMX)."""
    q = request.args.get('q', '').strip()
    if not q:
        return ''

    pattern = _like_pattern(q)
    viewer_id = current_user()['id'] if current_user() else 0
    conn = get_db()
    hide_admin_sql = (
        "" if is_moderator(current_user()) else "AND users.username != 'admin'"
    )
    users = conn.execute(f'''
        SELECT id, username, full_name, bio, avatar_path
        FROM users
        WHERE (ci_lower(username) LIKE ? ESCAPE '!'
           OR ci_lower(full_name) LIKE ? ESCAPE '!'
           OR ci_lower(bio) LIKE ? ESCAPE '!')
          {hide_admin_sql}
          AND users.id NOT IN (
              SELECT blocked_id FROM user_blocks WHERE blocker_id = ?
              UNION
              SELECT blocker_id FROM user_blocks WHERE blocked_id = ?
          )
        ORDER BY full_name
        LIMIT 5
    ''', (pattern, pattern, pattern, viewer_id, viewer_id)).fetchall()

    posts = conn.execute('''
        SELECT posts.id, posts.content, users.username, users.full_name
        FROM posts
        JOIN users ON posts.user_id = users.id
        WHERE posts.in_feed = 1 AND posts.is_hidden = 0 AND ci_lower(posts.content) LIKE ? ESCAPE '!'
          AND posts.user_id NOT IN (
              SELECT blocked_id FROM user_blocks WHERE blocker_id = ?
              UNION
              SELECT blocker_id FROM user_blocks WHERE blocked_id = ?
          )
        ORDER BY posts.created_at DESC, posts.id DESC
        LIMIT 3
    ''', (pattern, viewer_id, viewer_id)).fetchall()

    return render_template('_quick_search.html', q=q, users=users, posts=posts)


# ---------------------------------------------------------------------------
# Лайки
# ---------------------------------------------------------------------------

def _fetch_reactions_map(conn, target_type, target_ids, viewer_id):
    """Одним SQL-запросом собирает сводку реакций для списка постов/сообщений.

    Возвращает dict[target_id] -> {
        'total': int,
        'user_emoji': str | None,
        'counts': [{'emoji': str, 'count': int, 'active': bool, 'users': [...]}],
    }."""
    ids = list(dict.fromkeys(target_ids))
    if not ids:
        return {}

    placeholders = ','.join('?' * len(ids))
    rows = conn.execute(f'''
        SELECT r.target_id, r.emoji, r.user_id, u.username, u.full_name
        FROM reactions r
        JOIN users u ON u.id = r.user_id
        WHERE r.target_type = ? AND r.target_id IN ({placeholders})
        ORDER BY r.id ASC
    ''', (target_type, *ids)).fetchall()

    grouped = {tid: {} for tid in ids}
    user_choice = {}
    for row in rows:
        tid = row['target_id']
        emoji = row['emoji']
        grouped[tid].setdefault(emoji, []).append({
            'id': row['user_id'],
            'username': row['username'],
            'full_name': row['full_name'],
        })
        if viewer_id and row['user_id'] == viewer_id:
            user_choice[tid] = emoji

    result = {}
    for tid in ids:
        by_emoji = grouped[tid]
        counts = []
        total = 0
        # Сортируем в фиксированном порядке REACTION_EMOJIS, чтобы кнопки не прыгали
        for emoji in REACTION_EMOJIS:
            users_list = by_emoji.get(emoji)
            if not users_list:
                continue
            total += len(users_list)
            counts.append({
                'emoji': emoji,
                'count': len(users_list),
                'active': user_choice.get(tid) == emoji,
                'users': users_list,
            })
        result[tid] = {
            'total': total,
            'user_emoji': user_choice.get(tid),
            'counts': counts,
        }
    return result


def _toggle_reaction(conn, user_id, target_type, target_id, emoji):
    """Ставит, переключает или снимает реакцию. Возвращает True, если реакция активна."""
    existing = conn.execute(
        'SELECT id, emoji FROM reactions '
        'WHERE user_id = ? AND target_type = ? AND target_id = ?',
        (user_id, target_type, target_id),
    ).fetchone()

    now = datetime.now().isoformat(timespec='seconds')
    if existing and existing['emoji'] == emoji:
        conn.execute('DELETE FROM reactions WHERE id = ?', (existing['id'],))
        return False
    if existing:
        conn.execute(
            'UPDATE reactions SET emoji = ?, created_at = ? WHERE id = ?',
            (emoji, now, existing['id']),
        )
        return True

    conn.execute(
        'INSERT INTO reactions (user_id, target_type, target_id, emoji, created_at) '
        'VALUES (?, ?, ?, ?, ?)',
        (user_id, target_type, target_id, emoji, now),
    )
    return True

@app.route('/post/<int:post_id>/like', methods=['POST'])
def toggle_like(post_id):
    """Совместимость со старым URL лайка: ставит/снимает ❤️ через таблицу reactions."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    post = conn.execute(
        'SELECT id, user_id FROM posts WHERE id = ?', (post_id,)
    ).fetchone()
    if not post:
        abort(404)
    if is_blocked(conn, user['id'], post['user_id']):
        abort(403)

    active = _toggle_reaction(conn, user['id'], 'post', post_id, '❤️')
    if active:
        _notify(conn, post['user_id'], user['id'], 'like', post_id)
    conn.commit()

    rx = _fetch_reactions_map(conn, 'post', [post_id], user['id'])[post_id]
    return render_template(
        '_reactions_bar.html',
        target_type='post', target_id=post_id, rx=rx, just_reacted=active,
    )


@app.route('/react/<target_type>/<int:target_id>', methods=['POST'])
def react_toggle(target_type, target_id):
    """Единый роут постановки/переключения/снятия реакции (посты и сообщения)."""
    if target_type not in ('post', 'message'):
        abort(404)
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    emoji = request.form.get('emoji', '').strip()
    if emoji not in REACTION_EMOJIS:
        abort(400)

    conn = get_db()
    if target_type == 'post':
        post = conn.execute(
            'SELECT id, user_id FROM posts WHERE id = ?', (target_id,)
        ).fetchone()
        if not post:
            abort(404)
        if is_blocked(conn, user['id'], post['user_id']):
            abort(403)
        active = _toggle_reaction(conn, user['id'], 'post', target_id, emoji)
        if active:
            _notify(conn, post['user_id'], user['id'], 'like', target_id)
    else:
        msg = conn.execute(
            'SELECT id, sender_id, receiver_id FROM messages WHERE id = ?',
            (target_id,),
        ).fetchone()
        if not msg:
            abort(404)
        if user['id'] not in (msg['sender_id'], msg['receiver_id']):
            abort(403)
        if is_blocked(conn, msg['sender_id'], msg['receiver_id']):
            abort(403)
        active = _toggle_reaction(conn, user['id'], 'message', target_id, emoji)

    conn.commit()
    rx = _fetch_reactions_map(conn, target_type, [target_id], user['id'])[target_id]
    align_right = (
        target_type == 'message' and msg['sender_id'] == user['id']
    )
    return render_template(
        '_reactions_bar.html',
        target_type=target_type, target_id=target_id, rx=rx,
        just_reacted=active, compact=(target_type == 'message'),
        align_right=align_right,
    )


@app.route('/react/<target_type>/<int:target_id>/users')
def react_users(target_type, target_id):
    """Список пользователей, поставивших реакции на пост или сообщение (HTMX -> модалка)."""
    if target_type not in ('post', 'message'):
        abort(404)
    user = current_user()
    viewer_id = user['id'] if user else 0

    conn = get_db()
    if target_type == 'post':
        post = conn.execute(
            'SELECT id, user_id FROM posts WHERE id = ?', (target_id,)
        ).fetchone()
        if not post:
            abort(404)
        if is_blocked(conn, viewer_id, post['user_id']):
            abort(403)
    else:
        msg = conn.execute(
            'SELECT id, sender_id, receiver_id FROM messages WHERE id = ?',
            (target_id,),
        ).fetchone()
        if not msg:
            abort(404)
        if viewer_id not in (msg['sender_id'], msg['receiver_id']):
            abort(403)

    rx = _fetch_reactions_map(conn, target_type, [target_id], viewer_id)[target_id]
    return render_template(
        '_reactions_users.html', target_type=target_type, target_id=target_id, rx=rx,
    )

@app.route('/post/<int:post_id>/save', methods=['POST'])
def toggle_save(post_id):
    """Сохраняет или убирает пост из закладок (HTMX -> _save_button.html)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    post = conn.execute(
        'SELECT id, user_id FROM posts WHERE id = ?', (post_id,)
    ).fetchone()
    if not post:
        abort(404)
    if is_blocked(conn, user['id'], post['user_id']):
        abort(403)

    already_saved = conn.execute(
        'SELECT 1 FROM saved_posts WHERE post_id = ? AND user_id = ?',
        (post_id, user['id'])
    ).fetchone()

    if already_saved:
        conn.execute('''
            DELETE FROM collection_posts
            WHERE post_id = ? AND collection_id IN (
                SELECT id FROM collections WHERE user_id = ?
            )
        ''', (post_id, user['id']))
        conn.execute(
            'DELETE FROM saved_posts WHERE post_id = ? AND user_id = ?',
            (post_id, user['id'])
        )
        conn.commit()
        if request.args.get('from_saved') == '1':
            total = conn.execute(
                'SELECT COUNT(*) FROM saved_posts WHERE user_id = ?', (user['id'],)
            ).fetchone()[0]
            word = plural_filter(total, 'запись', 'записи', 'записей')
            return (
                f'<p id="saved-count" hx-swap-oob="outerHTML" '
                f'class="text-xs text-gray-500 mt-0.5">{total} {word} в закладках</p>'
            )
    else:
        conn.execute(
            'INSERT INTO saved_posts (user_id, post_id, created_at) VALUES (?, ?, ?)',
            (user['id'], post_id, datetime.now().isoformat(timespec='seconds'))
        )
        conn.commit()

    row = conn.execute('''
        SELECT posts.id,
               EXISTS (
                   SELECT 1 FROM saved_posts
                   WHERE saved_posts.post_id = posts.id AND saved_posts.user_id = ?
               ) AS saved
        FROM posts WHERE posts.id = ?
    ''', (user['id'], post_id)).fetchone()
    return render_template('_save_button.html', post=row)


@app.route('/saved')
def saved_posts_list():
    """Страница сохранённых публикаций с фильтрацией по коллекциям (папкам)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    current_col_id = request.args.get('collection', type=int)

    # Список коллекций пользователя со счётчиками постов в каждой
    collections = conn.execute('''
        SELECT c.*,
               (SELECT COUNT(*) FROM collection_posts cp
                JOIN posts p ON p.id = cp.post_id
                WHERE cp.collection_id = c.id AND p.is_hidden = 0) AS posts_count
        FROM collections c
        WHERE c.user_id = ?
        ORDER BY c.id ASC
    ''', (user['id'],)).fetchall()

    active_collection = None
    if current_col_id:
        active_collection = next(
            (c for c in collections if c['id'] == current_col_id), None
        )
        if not active_collection:
            current_col_id = None

    page = request.args.get('page', 1, type=int) or 1
    page = max(page, 1)

    block_clause = '''
        AND posts.user_id NOT IN (
            SELECT blocked_id FROM user_blocks WHERE blocker_id = ?
            UNION
            SELECT blocker_id FROM user_blocks WHERE blocked_id = ?
        )
    '''

    if current_col_id:
        count_sql = f'''
            SELECT COUNT(*) FROM collection_posts cp
            JOIN posts ON posts.id = cp.post_id
            WHERE cp.collection_id = ? AND posts.is_hidden = 0 {block_clause}
        '''
        total = conn.execute(
            count_sql, (current_col_id, user['id'], user['id'])
        ).fetchone()[0]

        total_pages = max(1, (total + POSTS_PER_PAGE - 1) // POSTS_PER_PAGE)
        page = min(page, total_pages)
        offset = (page - 1) * POSTS_PER_PAGE

        posts_sql = f'''
            SELECT posts.*, users.username, users.full_name, users.avatar_path,
                   (SELECT COUNT(*) FROM likes WHERE likes.post_id = posts.id) AS like_count,
                   (SELECT COUNT(*) FROM comments WHERE comments.post_id = posts.id) AS comment_count,
                   EXISTS (
                       SELECT 1 FROM likes
                       WHERE likes.post_id = posts.id AND likes.user_id = ?
                   ) AS liked,
                   1 AS saved
            FROM collection_posts cp
            JOIN posts ON posts.id = cp.post_id
            JOIN users ON posts.user_id = users.id
            WHERE cp.collection_id = ? AND posts.is_hidden = 0 {block_clause}
            ORDER BY cp.id DESC
            LIMIT ? OFFSET ?
        '''
        params = (
            user['id'], current_col_id, user['id'], user['id'],
            POSTS_PER_PAGE, offset,
        )
    else:
        count_sql = f'''
            SELECT COUNT(*) FROM saved_posts
            JOIN posts ON saved_posts.post_id = posts.id
            WHERE saved_posts.user_id = ? AND posts.is_hidden = 0 {block_clause}
        '''
        total = conn.execute(count_sql, (user['id'], user['id'], user['id'])).fetchone()[0]

        total_pages = max(1, (total + POSTS_PER_PAGE - 1) // POSTS_PER_PAGE)
        page = min(page, total_pages)
        offset = (page - 1) * POSTS_PER_PAGE

        posts_sql = f'''
            SELECT posts.*, users.username, users.full_name, users.avatar_path,
                   (SELECT COUNT(*) FROM likes WHERE likes.post_id = posts.id) AS like_count,
                   (SELECT COUNT(*) FROM comments WHERE comments.post_id = posts.id) AS comment_count,
                   EXISTS (
                       SELECT 1 FROM likes
                       WHERE likes.post_id = posts.id AND likes.user_id = ?
                   ) AS liked,
                   1 AS saved
            FROM saved_posts
            JOIN posts ON saved_posts.post_id = posts.id
            JOIN users ON posts.user_id = users.id
            WHERE saved_posts.user_id = ? AND posts.is_hidden = 0 {block_clause}
            ORDER BY saved_posts.id DESC
            LIMIT ? OFFSET ?
        '''
        params = (
            user['id'], user['id'], user['id'], user['id'],
            POSTS_PER_PAGE, offset,
        )

    posts = conn.execute(posts_sql, params).fetchall()

    # Общий счётчик всех закладок (для плашки «Все»)
    all_saved_total = conn.execute(f'''
        SELECT COUNT(*) FROM saved_posts
        JOIN posts ON saved_posts.post_id = posts.id
        WHERE saved_posts.user_id = ? AND posts.is_hidden = 0 {block_clause}
    ''', (user['id'], user['id'], user['id'])).fetchone()[0]

    reactions_map = _fetch_reactions_map(
        conn, 'post', [p['id'] for p in posts], user['id']
    )
    polls_map = _fetch_polls_map(conn, [p['id'] for p in posts], user['id'])

    return render_template(
        'saved.html',
        posts=posts,
        page=page,
        total_pages=total_pages,
        total=total,
        all_saved_total=all_saved_total,
        on_saved_page=True,
        reactions_map=reactions_map,
        polls_map=polls_map,
        collections=collections,
        active_collection=active_collection,
    )


@app.route('/collections', methods=['POST'])
def collection_create():
    """Создаёт новую коллекцию закладок пользователя (PRG на /saved)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    title = request.form.get('title', '').strip()[:60]
    if not title:
        flash('Название папки не может быть пустым')
        return redirect(url_for('saved_posts_list'))

    conn = get_db()
    existing = conn.execute(
        'SELECT id FROM collections WHERE user_id = ? AND ci_lower(title) = ?',
        (user['id'], title.lower()),
    ).fetchone()
    if existing:
        flash('Папка с таким названием уже существует')
        return redirect(url_for('saved_posts_list'))

    now = datetime.now().isoformat(timespec='seconds')
    conn.execute(
        'INSERT INTO collections (user_id, title, created_at) VALUES (?, ?, ?)',
        (user['id'], title, now),
    )
    conn.commit()
    new_col = conn.execute(
        'SELECT id FROM collections WHERE user_id = ? AND title = ?',
        (user['id'], title),
    ).fetchone()
    return redirect(url_for('saved_posts_list', collection=new_col['id']))


@app.route('/collections/<int:collection_id>/delete', methods=['POST'])
def collection_delete(collection_id):
    """Удаляет коллекцию. Посты остаются в общих закладках."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    col = conn.execute(
        'SELECT id, user_id FROM collections WHERE id = ?', (collection_id,)
    ).fetchone()
    if not col:
        abort(404)
    if col['user_id'] != user['id']:
        abort(403)

    conn.execute(
        'DELETE FROM collection_posts WHERE collection_id = ?', (collection_id,)
    )
    conn.execute('DELETE FROM collections WHERE id = ?', (collection_id,))
    conn.commit()
    return redirect(url_for('saved_posts_list'))


@app.route('/post/<int:post_id>/collections')
def post_collections_menu(post_id):
    """Фрагмент меню коллекций для поста (ленивая загрузка при клике на 📁)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    collections = conn.execute(
        'SELECT id, title FROM collections WHERE user_id = ? ORDER BY id ASC',
        (user['id'],),
    ).fetchall()
    post_col_ids = {
        r['collection_id'] for r in conn.execute(
            'SELECT collection_id FROM collection_posts WHERE post_id = ?',
            (post_id,),
        ).fetchall()
    }
    return render_template(
        '_post_collections_menu.html',
        post_id=post_id,
        collections=collections,
        post_col_ids=post_col_ids,
        on_saved_page=(request.args.get('from_saved') == '1'),
    )


@app.route('/post/<int:post_id>/collection/<int:collection_id>/toggle', methods=['POST'])
def toggle_post_collection(post_id, collection_id):
    """Добавляет или убирает пост из конкретной коллекции (HTMX -> меню папок)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    post = conn.execute(
        'SELECT id, user_id, is_hidden FROM posts WHERE id = ?', (post_id,)
    ).fetchone()
    if not post or post['is_hidden']:
        abort(404)
    if is_blocked(conn, user['id'], post['user_id']):
        abort(403)

    col = conn.execute(
        'SELECT id, user_id FROM collections WHERE id = ?', (collection_id,)
    ).fetchone()
    if not col:
        abort(404)
    if col['user_id'] != user['id']:
        abort(403)

    existing = conn.execute(
        'SELECT id FROM collection_posts WHERE collection_id = ? AND post_id = ?',
        (collection_id, post_id),
    ).fetchone()

    now = datetime.now().isoformat(timespec='seconds')
    if existing:
        conn.execute(
            'DELETE FROM collection_posts WHERE id = ?', (existing['id'],)
        )
    else:
        conn.execute(
            'INSERT OR IGNORE INTO saved_posts (user_id, post_id, created_at) '
            'VALUES (?, ?, ?)',
            (user['id'], post_id, now),
        )
        conn.execute(
            'INSERT INTO collection_posts (collection_id, post_id, created_at) '
            'VALUES (?, ?, ?)',
            (collection_id, post_id, now),
        )
    conn.commit()

    collections = conn.execute(
        'SELECT id, title FROM collections WHERE user_id = ? ORDER BY id ASC',
        (user['id'],),
    ).fetchall()
    post_col_ids = {
        r['collection_id'] for r in conn.execute(
            'SELECT collection_id FROM collection_posts WHERE post_id = ?',
            (post_id,),
        ).fetchall()
    }
    return render_template(
        '_post_collections_menu.html',
        post_id=post_id,
        collections=collections,
        post_col_ids=post_col_ids,
        on_saved_page=(request.args.get('from_saved') == '1'),
    )

# ---------------------------------------------------------------------------
# Комментарии
# ---------------------------------------------------------------------------

@app.route('/post/<int:post_id>/comments', methods=['GET', 'POST'])
def post_comments(post_id):
    """Комментарии поста: GET отдаёт ветку (или свёрнутую пилюлю), POST добавляет.

    Виджет комментариев — самозаменяемый, по схеме кнопки лайка. У него
    два состояния, и оба рендерит сервер:

      * свёрнуто   — пилюля «Комментарии · N» (_comments_toggle.html);
      * развёрнуто — эта ветка (_post_comments.html): шапка со «свернуть»,
        список и форма.

    Клиент лишь меняет СОДЕРЖИМОЕ контейнера #comments-<id>
    (hx-swap="innerHTML settle:150ms"), а сам контейнер из DOM не
    удаляется никогда: развернул — получил ветку; свернул
    (?state=collapsed) — снова пилюлю, зато со свежим счётчиком из базы;
    отправил форму — свежую ветку с новым комментарием.

    Раньше «свернуть» делал hx-swap="delete": контейнер исчезал из DOM,
    и развернуть ветку повторно уже не получалось — цели у hx-target
    больше не было.

    Комментарии идут от старых к новым (ASC), как в ВК: читать ветку
    сверху вниз естественно."""
    conn = get_db()
    post = conn.execute(
        'SELECT id, user_id, comments_enabled, is_hidden FROM posts WHERE id = ?',
        (post_id,),
    ).fetchone()
    if not post:
        abort(404)
    if post['is_hidden'] and not is_moderator(current_user()):
        abort(404)

    # Свёрнутое состояние: та же пилюля, что рендерится в ленте/на стене,
    # только со свежим счётчиком из базы (ровно один COUNT).
    if request.method == 'GET' and request.args.get('state') == 'collapsed':
        comment_count = conn.execute(
            'SELECT COUNT(*) FROM comments WHERE post_id = ?', (post_id,)
        ).fetchone()[0]
        return render_template(
            '_comments_toggle.html',
            post={'id': post_id, 'comment_count': comment_count,
                  'comments_enabled': post['comments_enabled']},
        )

    error = None
    if request.method == 'POST':
        user = current_user()
        if not user:
            # Анониму форма не показывается (ссылка на /login),
            # но и прямой запрос не должен падать:
            return redirect(url_for('login'))
        if is_blocked(conn, user['id'], post['user_id']):
            abort(403)

        # Eсли автор выключил комментарии, сервер не вставляет
        # новый — даже при crafted POST без формы. Возвращаем ветку с
        # ошибкой (как при превышении длины), чтобы HTMX-свайп показал
        # причину. Существующие комментарии остаются видимыми ниже.
        if not post['comments_enabled']:
            error = 'Автор отключил комментарии к этому посту'
        else:
            content = request.form.get('content', '').strip()
            if len(content) > COMMENTS_MAX_LEN:
                error = f'Комментарий слишком длинный (максимум {COMMENTS_MAX_LEN} символов)'
            elif content:
                conn.execute(
                    'INSERT INTO comments (user_id, post_id, content, created_at) '
                    'VALUES (?, ?, ?, ?)',
                    (user['id'], post_id, content,
                     datetime.now().isoformat(timespec='seconds'))
                )
                _notify(conn, post['user_id'], user['id'], 'comment', post_id)
                conn.commit()
            # пустой content молча пропускается — как и в create_post

    comments = conn.execute('''
        SELECT comments.*, users.username, users.full_name, users.avatar_path
        FROM comments
        JOIN users ON comments.user_id = users.id
        WHERE comments.post_id = ?
        ORDER BY comments.created_at ASC, comments.id ASC
    ''', (post_id,)).fetchall()

    return render_template(
        '_post_comments.html', post_id=post_id,
        post_owner_id=post['user_id'], comments=comments, error=error,
        comments_enabled=post['comments_enabled'],
    )

@app.route('/comment/<int:comment_id>/delete', methods=['POST'])
def delete_comment(comment_id):
    """Удалить комментарий может его автор или владелец поста (HTMX)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    comment = conn.execute(
        'SELECT id, user_id, post_id FROM comments WHERE id = ?',
        (comment_id,)
    ).fetchone()
    if not comment:
        abort(404)

    post = conn.execute(
        'SELECT id, user_id, comments_enabled FROM posts WHERE id = ?',
        (comment['post_id'],)
    ).fetchone()
    if user['id'] not in (comment['user_id'], post['user_id']):
        abort(403)

    conn.execute('DELETE FROM comments WHERE id = ?', (comment_id,))
    conn.commit()

    comments = conn.execute('''
        SELECT comments.*, users.username, users.full_name, users.avatar_path
        FROM comments
        JOIN users ON comments.user_id = users.id
        WHERE comments.post_id = ?
        ORDER BY comments.created_at ASC, comments.id ASC
    ''', (post['id'],)).fetchall()

    return render_template(
        '_post_comments.html', post_id=post['id'],
        post_owner_id=post['user_id'], comments=comments, error=None,
        comments_enabled=post['comments_enabled'],
    )

# ---------------------------------------------------------------------------
# Аватарки
# ---------------------------------------------------------------------------

@app.route('/profile/<username>/avatar', methods=['POST'])
def upload_avatar(username):
    """Загрузка аватара с выбором формы (круг / сквиркл / портрет 3:4) и миниатюры."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))
    if user['username'] != username:
        abort(403)

    conn = get_db()
    profile = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not profile:
        abort(404)

    error = None
    file = request.files.get('avatar')
    thumb_file = request.files.get('avatar_thumb')
    avatar_shape = request.form.get('avatar_shape', profile['avatar_shape'] or 'squircle')
    if avatar_shape not in ('circle', 'squircle', 'rect'):
        avatar_shape = 'squircle'

    if not file or not file.filename:
        error = 'Файл не выбран'
    else:
        ext = file.filename.rsplit('.', 1)[-1].lower() if '.' in file.filename else ''
        if ext not in ALLOWED_AVATAR_EXTS:
            error = 'Разрешены только картинки: ' + ', '.join(sorted(ALLOWED_AVATAR_EXTS))
        else:
            file.seek(0, 2)
            if file.tell() > MAX_AVATAR_BYTES:
                error = f'Файл больше {MAX_AVATAR_BYTES // (1024 * 1024)} МБ'
            else:
                file.seek(0)
                try:
                    img = Image.open(file)
                    img.load()
                except (UnidentifiedImageError, OSError):
                    img = None

                if img is None:
                    error = 'Это не похоже на картинку'
                else:
                    dir_path = os.path.join(app.static_folder, 'uploads', 'avatars')
                    os.makedirs(dir_path, exist_ok=True)

                    main_name = None
                    thumb_name = None

                    # Анимированный GIF сохраняем как есть
                    if img.format == 'GIF' and getattr(img, 'is_animated', False):
                        main_name = f'{secrets.token_hex(16)}.gif'
                        file.seek(0)
                        file.save(os.path.join(dir_path, main_name))
                        thumb_name = None  # для GIF миниатюра откатывается на основной файл
                        if avatar_shape == 'rect':
                            avatar_shape = 'squircle'
                    else:
                        img = ImageOps.exif_transpose(img)
                        # Сжимаем длинную сторону до 600px для экономии места
                        img.thumbnail((600, 800))
                        img = img.convert('RGB')
                        main_name = f'{secrets.token_hex(16)}.jpg'
                        img.save(os.path.join(dir_path, main_name), 'JPEG', quality=88)

                        # Обработка миниатюры лица (если передана из модалки)
                        if thumb_file and thumb_file.filename:
                            try:
                                thumb_file.seek(0)
                                t_img = Image.open(thumb_file)
                                t_img.load()
                                t_img = ImageOps.exif_transpose(t_img)
                                t_img.thumbnail((128, 128))
                                t_img = t_img.convert('RGB')
                                thumb_name = f'{secrets.token_hex(16)}_thumb.jpg'
                                t_img.save(os.path.join(dir_path, thumb_name), 'JPEG', quality=85)
                            except (UnidentifiedImageError, OSError):
                                thumb_name = None
                        else:
                            # Автоматический квадратный центр-кроп для миниатюры
                            w, h = img.size
                            side = min(w, h)
                            left, top = (w - side) // 2, (h - side) // 2
                            t_img = img.crop((left, top, left + side, top + side))
                            t_img.thumbnail((128, 128))
                            thumb_name = f'{secrets.token_hex(16)}_thumb.jpg'
                            t_img.save(os.path.join(dir_path, thumb_name), 'JPEG', quality=85)

                    # Удаляем старые файлы аватара и миниатюры
                    for old_path in (profile['avatar_path'], profile['avatar_thumb_path']):
                        if old_path:
                            try:
                                os.remove(os.path.join(app.static_folder, old_path))
                            except OSError:
                                pass

                    new_avatar_path = f'uploads/avatars/{main_name}'
                    new_thumb_path = f'uploads/avatars/{thumb_name}' if thumb_name else None

                    conn.execute(
                        'UPDATE users SET avatar_path = ?, avatar_thumb_path = ?, avatar_shape = ? WHERE id = ?',
                        (new_avatar_path, new_thumb_path, avatar_shape, profile['id'])
                    )
                    conn.commit()

    profile = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()

    av_classes = _avatar_classes_for_shape(profile['avatar_shape'] or 'squircle')
    return render_template(
        '_avatar.html',
        av_user=profile,
        av_size=av_classes,
        av_id=f'avatar-{username}',
        is_profile_card=True,
        error=error,
    )

@app.route('/profile/<username>/cover', methods=['POST'])
def upload_cover(username):
    """Загрузка обложки на СВОЁМ профиле (HTMX -> partial _profile_cover.html)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))
    if user['username'] != username:
        abort(403)

    conn = get_db()
    profile = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not profile:
        abort(404)

    cover_error = None
    file = request.files.get('cover')

    if not file or not file.filename:
        cover_error = 'Файл не выбран'
    else:
        ext = file.filename.rsplit('.', 1)[-1].lower() if '.' in file.filename else ''
        if ext not in ALLOWED_AVATAR_EXTS:
            cover_error = ('Разрешены только картинки: '
                           + ', '.join(sorted(ALLOWED_AVATAR_EXTS)))
        else:
            file.seek(0, 2)
            if file.tell() > MAX_COVER_BYTES:
                cover_error = f'Файл больше {MAX_COVER_BYTES // (1024 * 1024)} МБ'
            else:
                file.seek(0)
                try:
                    img = Image.open(file)
                    img.load()
                except (UnidentifiedImageError, OSError):
                    img = None

                if img is None:
                    cover_error = 'Это не похоже на картинку'
                else:
                    dir_path = os.path.join(app.static_folder, 'uploads', 'covers')
                    os.makedirs(dir_path, exist_ok=True)

                    if img.format == 'GIF' and getattr(img, 'is_animated', False):
                        name = f'{secrets.token_hex(16)}.gif'
                        file.seek(0)
                        file.save(os.path.join(dir_path, name))
                    else:
                        img = ImageOps.exif_transpose(img)
                        # Центр-кроп под пропорции обложки 1200x360 (10:3)
                        w, h = img.size
                        target_ratio = COVER_WIDTH / COVER_HEIGHT
                        if w / h > target_ratio:
                            new_w = int(h * target_ratio)
                            left = (w - new_w) // 2
                            img = img.crop((left, 0, left + new_w, h))
                        else:
                            new_h = int(w / target_ratio)
                            top = (h - new_h) // 2
                            img = img.crop((0, top, w, top + new_h))

                        img.thumbnail((COVER_WIDTH, COVER_HEIGHT))
                        img = img.convert('RGB')

                        name = f'{secrets.token_hex(16)}.jpg'
                        img.save(os.path.join(dir_path, name), 'JPEG', quality=85)

                    if profile['cover_path']:
                        try:
                            os.remove(os.path.join(app.static_folder,
                                                   profile['cover_path']))
                        except OSError:
                            pass

                    conn.execute(
                        'UPDATE users SET cover_path = ? WHERE id = ?',
                        (f'uploads/covers/{name}', profile['id'])
                    )
                    conn.commit()

    profile = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    return render_template(
        '_profile_cover.html', user=profile, cover_error=cover_error
    )

#-----------------------------------------------
# Просмотрщик фото (фотолента профиля)
#-----------------------------------------------

@app.route('/post/<int:post_id>/viewer')
def post_viewer(post_id):
    """Фрагмент модального окна-просмотрщика фото (HTMX -> #global-viewer-content).

    Листание «как в старом ВК»: prev/next — это соседние по времени фото-посты
    ТОГО ЖЕ автора. Одним запросом вытягиваем весь ряд ID фото-постов автора
    (от новых к старым), находим в нём текущий и берём соседей слева/справа.

    Пост без картинки сюда попасть не должен (кнопки фотоленты ведут только
    на фото-посты), но если URL подтянули вручную — отдаём дружелюбный
    фрагмент, а не роняем шаблон на url_for('static', filename=None).

    post_id передаётся в шаблон явно: _post_comments.html строит ссылки вида
    /post/<post_id>/comments, и без этой переменной рендер падает с
    UndefinedError (старая версия роута не передавала её — главный баг,
    из-за которого просмотрщик «сломался»)."""
    viewer_id = current_user()['id'] if current_user() else 0
    conn = get_db()

    post = conn.execute('''
        SELECT posts.*, users.username, users.full_name, users.avatar_path,
               (SELECT COUNT(*) FROM likes WHERE likes.post_id = posts.id) AS like_count,
               (SELECT COUNT(*) FROM comments WHERE comments.post_id = posts.id) AS comment_count,
               EXISTS (SELECT 1 FROM likes WHERE likes.post_id = posts.id AND likes.user_id = ?) AS liked
        FROM posts
        JOIN users ON posts.user_id = users.id
        WHERE posts.id = ?
    ''', (viewer_id, post_id)).fetchone()

    if not post or not post['image_path']:
        return ('<div class="p-10 text-center text-white/80 bg-black/85 rounded-2xl">'
                'Фото не найдено или было удалено.</div>')
    if is_blocked(conn, viewer_id, post['user_id']):
        abort(403)
    if post['is_hidden'] and not is_moderator(current_user()):
        return ('<div class="p-10 text-center text-white/80 bg-black/85 rounded-2xl">'
                'Фото не найдено или было удалено.</div>')

    # Фотолента автора: только посты с картинкой, от новых к старым.
    ids = [r['id'] for r in conn.execute('''
        SELECT id FROM posts
        WHERE user_id = ? AND is_hidden = 0 AND image_path IS NOT NULL AND image_path != ''
        ORDER BY id DESC
    ''', (post['user_id'],)).fetchall()]
    idx = ids.index(post_id) if post_id in ids else 0
    prev_post_id = ids[idx - 1] if idx - 1 >= 0 else None      # новее (слева)
    next_post_id = ids[idx + 1] if idx + 1 < len(ids) else None  # старше (справа)

    comments = conn.execute('''
        SELECT comments.*, users.username, users.full_name, users.avatar_path
        FROM comments
        JOIN users ON comments.user_id = users.id
        WHERE comments.post_id = ?
        ORDER BY comments.created_at ASC, comments.id ASC
    ''', (post_id,)).fetchall()

    return render_template(
        '_post_viewer.html', post=post, post_id=post_id,
        comments=comments, post_owner_id=post['user_id'],
        prev_post_id=prev_post_id, next_post_id=next_post_id,
        photos_total=len(ids), photo_index=idx,
    )


@app.route('/profile/<username>/photos')
def photos_list(username):
    """Страница фотогалереи пользователя (все фото: и из постов, и отдельные)."""
    conn = get_db()
    p_user = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not p_user:
        abort(404)

    me = current_user()
    viewer_id = me['id'] if me else 0
    is_owner = bool(me and me['id'] == p_user['id'])
    am_blocking = is_blocked_by(conn, viewer_id, p_user['id'])
    is_blocking_me = is_blocked_by(conn, p_user['id'], viewer_id)

    if am_blocking or is_blocking_me:
        photos = []
    else:
        photos = conn.execute('''
            SELECT id, image_path, created_at
            FROM posts
            WHERE user_id = ? AND is_hidden = 0 AND image_path IS NOT NULL AND image_path != ''
            ORDER BY id DESC
        ''', (p_user['id'],)).fetchall()

    return render_template(
        'photos.html',
        p_user=p_user,
        photos=photos,
        is_owner=is_owner,
        am_blocking=am_blocking,
        is_blocking_me=is_blocking_me,
    )


@app.route('/profile/<username>/photo', methods=['POST'])
def upload_photo(username):
    """Загрузка отдельного фото в галерею (in_feed = 0: не засоряет ленту и стену)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))
    if user['username'] != username:
        abort(403)

    conn = get_db()
    profile = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not profile:
        abort(404)

    is_htmx = bool(request.headers.get('HX-Request'))
    from_page = request.args.get('from_page', 'profile')

    def _error_response(msg):
        if is_htmx:
            resp = Response(
                f'<div id="upload-photo-error" hx-swap-oob="innerHTML">'
                f'<p class="text-xs text-red-600">{msg}</p></div>'
            )
            resp.headers['HX-Reswap'] = 'none'
            resp.headers['X-Upload-Error'] = '1'
            return resp
        flash(msg)
        return redirect(url_for('profile', username=username))

    file = request.files.get('image') or request.files.get('photo')
    if not file or not file.filename:
        return _error_response('Файл не выбран')

    image_path, error = _save_post_image(file)
    if error:
        return _error_response(error)

    caption = request.form.get('caption', '').strip()[:500]
    conn.execute(
        'INSERT INTO posts (user_id, content, image_path, created_at, in_feed) '
        'VALUES (?, ?, ?, ?, 0)',
        (profile['id'], caption, image_path,
         datetime.now().isoformat(timespec='seconds'))
    )
    conn.commit()

    if is_htmx:
        if from_page == 'gallery':
            photos = conn.execute('''
                SELECT id, image_path, created_at
                FROM posts
                WHERE user_id = ? AND is_hidden = 0 AND image_path IS NOT NULL AND image_path != ''
                ORDER BY id DESC
            ''', (profile['id'],)).fetchall()
            word = plural_filter(len(photos), 'фотография', 'фотографии', 'фотографий')
            gallery_html = render_template('_photos_gallery.html', photos=photos)
            return (
                f'{gallery_html}'
                f'<p id="photos-page-count" hx-swap-oob="outerHTML" '
                f'class="text-xs text-gray-500 mt-0.5">{len(photos)} {word}</p>'
            )

        photos_count = conn.execute('''
            SELECT COUNT(*) FROM posts
            WHERE user_id = ? AND is_hidden = 0 AND image_path IS NOT NULL AND image_path != ''
        ''', (profile['id'],)).fetchone()[0]
        recent_photos = conn.execute('''
            SELECT id, image_path, created_at
            FROM posts
            WHERE user_id = ? AND is_hidden = 0 AND image_path IS NOT NULL AND image_path != ''
            ORDER BY id DESC
            LIMIT 8
        ''', (profile['id'],)).fetchall()
        return render_template(
            '_profile_photos.html',
            user=profile,
            recent_photos=recent_photos,
            photos_count=photos_count,
            is_blocking_me=False,
            am_blocking=False,
        )

    return redirect(url_for('profile', username=username))


@app.route('/post/<int:post_id>/delete-photo', methods=['POST'])
def delete_photo(post_id):
    """Удаляет фото из поста (HTMX, HX-Redirect -> профиль).

    Логика мягче, чем «снести пост»: если у поста есть текст — снимаем
    только картинку (текст остаётся, фото уходит из ленты); если пост
    состоял только из фото — удаляем пост целиком (пустой пост не нужен).
    Дочерние лайки/комментарии сносим явно: FK без CASCADE, как в delete_post."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    post = conn.execute(
        'SELECT id, user_id, content, image_path FROM posts WHERE id = ?',
        (post_id,)
    ).fetchone()
    if not post:
        abort(404)
    if post['user_id'] != user['id']:
        abort(403)
    if not post['image_path']:
        abort(404)

    try:
        os.remove(os.path.join(app.static_folder, post['image_path']))
    except OSError:
        pass

    if post['content'] and post['content'].strip():
        # Пост осмысленный (есть текст) — оставляем, убираем только картинку.
        conn.execute(
            'UPDATE posts SET image_path = NULL WHERE id = ?', (post_id,)
        )
    else:
        # Пост — только фото: удаляем целиком, как delete_post (FK!).
        conn.execute('DELETE FROM likes WHERE post_id = ?', (post_id,))
        conn.execute(
        "DELETE FROM reactions WHERE target_type = 'post' AND target_id = ?",
        (post_id,),
        )
        conn.execute('DELETE FROM comments WHERE post_id = ?', (post_id,))
        conn.execute('DELETE FROM notifications WHERE post_id = ?', (post_id,))
        conn.execute('DELETE FROM collection_posts WHERE post_id = ?', (post_id,))
        conn.execute('DELETE FROM saved_posts WHERE post_id = ?', (post_id,))
        conn.execute(
            'UPDATE users SET pinned_post_id = NULL WHERE pinned_post_id = ?',
            (post_id,)
        )
        _delete_post_poll(conn, post_id)
        conn.execute('DELETE FROM posts WHERE id = ?', (post_id,))
    conn.commit()

    # HX-Redirect: htmx сделает полную навигацию на профиль — модалка
    # просмотрщика закроется вместе с перезагрузкой, сетка фото обновится.
    resp = Response('', status=200)
    resp.headers['HX-Redirect'] = url_for(
        'profile', username=user['username']
    )
    return resp


@app.route('/profile/<username>/cover/delete', methods=['POST'])
def delete_cover(username):
    """Убирает обложку профиля обратно к стандартному градиенту."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))
    if user['username'] != username:
        abort(403)

    conn = get_db()
    profile = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not profile:
        abort(404)

    if profile['cover_path']:
        try:
            os.remove(os.path.join(app.static_folder, profile['cover_path']))
        except OSError:
            pass
        conn.execute(
            'UPDATE users SET cover_path = NULL WHERE id = ?', (profile['id'],)
        )
        conn.commit()

    profile = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    return render_template('_profile_cover.html', user=profile)

@app.route('/profile/<username>/status', methods=['GET', 'POST'])
def profile_status(username):
    """Просмотр и inline HTMX-редактирование статуса под именем."""
    user = current_user()
    conn = get_db()
    target = conn.execute(
        'SELECT id, username, status FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not target:
        abort(404)

    is_owner = bool(user and user['username'] == username)

    if request.method == 'POST':
        if not is_owner:
            abort(403)
        new_status = request.form.get('status', '').strip()[:140]
        conn.execute(
            'UPDATE users SET status = ? WHERE id = ?', (new_status, target['id'])
        )
        conn.commit()
        target = conn.execute(
            'SELECT id, username, status FROM users WHERE id = ?', (target['id'],)
        ).fetchone()
        return render_template(
            '_profile_status.html', p_user=target, is_owner=is_owner, edit_mode=False
        )

    edit_mode = is_owner and request.args.get('edit') == '1'
    return render_template(
        '_profile_status.html', p_user=target, is_owner=is_owner, edit_mode=edit_mode
    )


@app.route('/settings/privacy', methods=['GET', 'POST'])
def settings_privacy():
    """Настройки приватности: кто может
    писать ЛС и кто видит список друзей. Полная модель приватности
    (онлайн, комментарии, фото, упоминания) — позже; 
    Пока здесь первые два параметра + инфраструктура (колонки 022, хелпер
    privacy_allows, эта страница). PRG: после сохранения — ?done=1."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))
    conn = get_db()
    if request.method == 'POST':
        valid = dict(PRIVACY_OPTIONS)
        new = {
            f: (request.form.get(f, '').strip() if request.form.get(f, '').strip() in valid else 'everyone')
            for f in PRIVACY_FIELDS
        }
        conn.execute(
            'UPDATE users SET privacy_dm = ?, privacy_friends_list = ? WHERE id = ?',
            (new['privacy_dm'], new['privacy_friends_list'], user['id']),
        )
        conn.commit()
        return redirect(url_for('settings_privacy', done='1'))
    row = conn.execute(
        'SELECT privacy_dm, privacy_friends_list FROM users WHERE id = ?',
        (user['id'],),
    ).fetchone()
    return render_template(
        'settings_privacy.html', fields=PRIVACY_FIELDS, options=PRIVACY_OPTIONS,
        values=row, done=request.args.get('done') == '1',
    )


# ---------------------------------------------------------------------------
# Завершение всех активных сессий.
#
# POST /settings/sessions/revoke-all — инкремент users.session_version и
# перештамповка ТЕКУЩЕЙ сессии новым значением. Все остальные cookie
# (украденная на другом устройстве, забытый логин на чужом компе) при
# следующем запросе видят рассинхрон session_version < db_version в
# current_user() и сбрасываются. Текущий браузер остаётся в залоге.
#
# GET /settings/sessions — страница с кнопкой. Без server-side session
# store (он — SAFE-14, P1, M) мы не можем перечислить конкретные
# устройства/IP/время последней активности; честно пишем об этом.
# ---------------------------------------------------------------------------

@app.route('/settings/sessions', methods=['GET'])
def settings_sessions():
    """Страница управления сессиями: пока только «выйти на всех устройствах».

    SAFE-14 (P1, M) разовьёт в список устройств с IP/UA/last_seen и
    точечный revoke по каждой; для этого потребуется server-side session
    store (таблица sessions с token + metadata). Здесь — только глобальный
    kill-switch через session_version."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))
    conn = get_db()
    row = conn.execute(
        'SELECT session_version FROM users WHERE id = ?', (user['id'],)
    ).fetchone()
    return render_template(
        'settings_sessions.html',
        session_version=row['session_version'] if row else 0,
        done=request.args.get('done'),
    )


@app.route('/settings/sessions/revoke-all', methods=['POST'])
def settings_sessions_revoke_all():
    """Завершить все активные сессии, КРОМЕ текущей.

    Инкремент users.session_version → все сессии со старой версией
    (включая эту) становятся «устаревшими» по проверке в current_user().
    Но текущую мы сразу перештамповываем новым значением, поэтому она
    живёт. CSRF — общий before_request. PRG обратно на /settings/sessions."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))
    conn = get_db()
    # Атомарный инкремент + чтение нового значения одним запросом.
    # RETURNING поддержано в SQLite 3.35+ (2021), Flask/Python в проде
    # достаточно свежие; на dev-sqlite тоже работает. Запасной вариант —
    # два запроса (UPDATE ... ; SELECT ...), но RETURNING честнее в
    # многопотоке (никто не вклинит инкремент между ними).
    # conn.close() НЕ зовём — get_db() кэширует соединение в flask.g,
    # teardown_appcontext(close_db) закроет в конце запроса. Явный close
    # здесь ломал бы последующие get_db() в context_processor.
    row = conn.execute(
        'UPDATE users SET session_version = session_version + 1 '
        'WHERE id = ? RETURNING session_version',
        (user['id'],),
    ).fetchone()
    new_version = row[0] if row else None
    conn.commit()
    if new_version is None:
        # Пользователя нет в БД (удалён между current_user() и UPDATE) —
        # просто выходим. Сессия при следующем запросе сама сбросится.
        session.clear()
        return redirect(url_for('feed'))
    # Перештамповка текущей сессии — она остаётся в залоге.
    # user_id уже есть в сессии; обновляем только версию.
    session['session_version'] = new_version
    # Сбрасываем g.current_user, чтобы inject_current_user на этом же
    # запросе не подсунул стейт с устаревшей версией (кэш во flask.g
    # мог быть заполнен до инкремента, если current_user() уже звался).
    g.current_user = None
    return redirect(url_for('settings_sessions', done='revoked'))


# Редактируемые поля блока «Подробная информация». Ключ field
# прошит в этом словаре, поэтому подстановка {field} в SQL ниже безопасна —
# пользовательский ввод туда не попадает, только значения из whitelist.
PROFILE_DETAIL_FIELDS = {
    'birthday': {'label': 'День рождения', 'max_len': 10, 'input_type': 'date'},
    'city':     {'label': 'Город',         'max_len': 60, 'input_type': 'text'},
}


# ---------------------------------------------------------------------------
# Дополнительные ссылки профиля (website, telegram, vk_url).
#
# Отдельный whitelist от PROFILE_DETAIL_FIELDS: ссылки требуют нормализации
# (дописать https://, убрать @ у Telegram, привести VK к полному URL) и
# валидации (Telegram handle имеет формат [a-z0-9_]{5,32}; URL должен
# начинаться с http(s)://). Рендерятся кликабельным <a>, не простым текстом,
# поэтому отдельный partial _profile_link_field.html и отдельный роут
# profile_link — по образцу profile_detail, но с нормализацией при сохранении.
# ---------------------------------------------------------------------------

_TELEGRAM_RE = re.compile(r'^[a-z0-9_]{5,32}$')


def _normalize_website(raw):
    """Приводит введённый website к полному URL. Bare domain → https://...
    Возвращает '' если поле пустое или после нормализации осталось мусором."""
    v = (raw or '').strip()[:200]
    if not v:
        return ''
    if not v.startswith(('http://', 'https://')):
        v = 'https://' + v
    # Минимальная проверка: после scheme:// должен быть хоть один символ,
    # и где-то должна быть точка (домен). Не URL-валидатор полноценный —
    # это pet-project, не каталог; full RFC 3986 тут избыточен.
    rest = v.split('://', 1)[1] if '://' in v else ''
    if not rest or '.' not in rest:
        return ''
    return v


def _normalize_telegram(raw):
    """Telegram username без @, lowercase, валидация [a-z0-9_]{5,32}.
    Возвращает '' если пусто или не похоже на handle."""
    v = (raw or '').strip().lstrip('@').lower()[:32]
    if not v:
        return ''
    if not _TELEGRAM_RE.match(v):
        return ''
    return v


def _normalize_vk(raw):
    """VK URL или numeric id → https://vk.com/... .
    Принимает: '12345678' (id), 'durov' (screen name),
    'https://vk.com/durov', 'vk.com/id123'. Возвращает '' если пусто."""
    v = (raw or '').strip()[:200]
    if not v:
        return ''
    # Чистый numeric id → https://vk.com/id<digits>
    if v.isdigit():
        return f'https://vk.com/id{v}'
    # Уже полный URL
    if v.startswith(('http://', 'https://')):
        if 'vk.com/' in v:
            return v
        return ''  # URL, но не VK — не сохраняем
    # bare 'vk.com/...' → https://vk.com/...
    if v.startswith('vk.com/'):
        return 'https://' + v
    # bare screen name (латиница/цифры/точка, без слешей) → https://vk.com/<name>
    if re.match(r'^[a-zA-Z0-9.]+$', v) and len(v) <= 64:
        return f'https://vk.com/{v}'
    return ''


PROFILE_LINK_FIELDS = {
    'website':  {
        'label': 'Сайт', 'max_len': 200, 'input_type': 'url',
        'normalize': _normalize_website,
        'href': lambda v: v,  # уже полный URL после нормализации
        'display': lambda v: v.split('://', 1)[1] if '://' in v else v,
    },
    'telegram': {
        'label': 'Telegram', 'max_len': 32, 'input_type': 'text',
        'normalize': _normalize_telegram,
        'href': lambda v: f'https://t.me/{v}',
        'display': lambda v: f'@{v}',
    },
    'vk_url':   {
        'label': 'ВКонтакте', 'max_len': 200, 'input_type': 'text',
        'normalize': _normalize_vk,
        'href': lambda v: v,
        'display': lambda v: v.split('vk.com/', 1)[1] if 'vk.com/' in v else v,
    },
}


@app.route('/profile/<username>/detail/<field>', methods=['GET', 'POST'])
def profile_detail(username, field):
    """Inline HTMX-редактирование полей «Подробной информации» (город, день
    рождения) — точная копия механики profile_status, но для произвольного
    поля из whitelist PROFILE_DETAIL_FIELDS.

      * GET  /profile/<user>/detail/<field>          — отображение значения;
      * GET  ...?edit=1 (только владелец)            — форма inline-редактирования;
      * POST ...                                       — сохранение, ответ — фрагмент отображения.

    Дата рождения хранится как 'YYYY-MM-DD' (input type=date), отображается
    через фильтр ru_date («9 декабря 1990»). Невалидная/подделанная дата
    молча сбрасывается в пусто (= «не указан»). Город — простой текст ≤60.
    """
    spec = PROFILE_DETAIL_FIELDS.get(field)
    if not spec:
        abort(404)
    user = current_user()
    conn = get_db()
    target = conn.execute(
        'SELECT id, username, birthday, city FROM users WHERE username = ?',
        (username,)
    ).fetchone()
    if not target:
        abort(404)

    is_owner = bool(user and user['username'] == username)

    if request.method == 'POST':
        if not is_owner:
            abort(403)
        value = request.form.get('value', '').strip()[:spec['max_len']]
        if field == 'birthday' and value:
            try:
                datetime.strptime(value, '%Y-%m-%d')
            except ValueError:
                value = ''
        conn.execute(
            f'UPDATE users SET {field} = ? WHERE id = ?', (value, target['id'])
        )
        conn.commit()
        target = conn.execute(
            'SELECT id, username, birthday, city FROM users WHERE id = ?',
            (target['id'],)
        ).fetchone()
        return render_template(
            '_profile_detail_field.html', p_user=target, field=field,
            label=spec['label'], value=target[field],
            input_type=spec['input_type'], max_len=spec['max_len'],
            is_owner=is_owner, edit_mode=False,
        )

    edit_mode = is_owner and request.args.get('edit') == '1'
    return render_template(
        '_profile_detail_field.html', p_user=target, field=field,
        label=spec['label'], value=target[field],
        input_type=spec['input_type'], max_len=spec['max_len'],
        is_owner=is_owner, edit_mode=edit_mode,
    )


@app.route('/profile/<username>/link/<field>', methods=['GET', 'POST'])
def profile_link(username, field):
    """Inline HTMX-редактирование ссылок профиля (PROF-03): website,
    telegram, vk_url. Точная копия механики profile_detail, но при
    сохранении значение пропускается через нормализатор (_normalize_website
    и т.п.) — это отличает ссылки от простых текстовых полей: bare domain
    дописывается до https://, @ у Telegram срезается, VK id становится
    полным URL. Невалидный ввод молча сбрасывается в '' (= «не указано»),
    как у birthday при кривой дате.

      * GET  /profile/<user>/link/<field>          — отображение (кликабельный <a>);
      * GET  ...?edit=1 (только владелец)          — форма inline-редактирования;
      * POST ...                                    — нормализация + сохранение.
    """
    spec = PROFILE_LINK_FIELDS.get(field)
    if not spec:
        abort(404)
    user = current_user()
    conn = get_db()
    # Тянем все три link-колонки — partial для display-режима может захотеть
    # соседние значения (на случай будущей «сводки» в одну строку).
    target = conn.execute(
        'SELECT id, username, website, telegram, vk_url FROM users '
        'WHERE username = ?',
        (username,),
    ).fetchone()
    if not target:
        abort(404)

    is_owner = bool(user and user['username'] == username)

    if request.method == 'POST':
        if not is_owner:
            abort(403)
        raw = request.form.get('value', '')
        value = spec['normalize'](raw)
        conn.execute(
            f'UPDATE users SET {field} = ? WHERE id = ?',
            (value, target['id']),
        )
        conn.commit()
        target = conn.execute(
            'SELECT id, username, website, telegram, vk_url FROM users '
            'WHERE id = ?',
            (target['id'],),
        ).fetchone()
        return render_template(
            '_profile_link_field.html', p_user=target, field=field,
            label=spec['label'], value=target[field],
            href=spec['href'](target[field]) if target[field] else '',
            display=spec['display'](target[field]) if target[field] else '',
            input_type=spec['input_type'], max_len=spec['max_len'],
            is_owner=is_owner, edit_mode=False,
            invalid=bool(raw.strip()) and not value,
        )

    edit_mode = is_owner and request.args.get('edit') == '1'
    return render_template(
        '_profile_link_field.html', p_user=target, field=field,
        label=spec['label'], value=target[field],
        href=spec['href'](target[field]) if target[field] else '',
        display=spec['display'](target[field]) if target[field] else '',
        input_type=spec['input_type'], max_len=spec['max_len'],
        is_owner=is_owner, edit_mode=edit_mode, invalid=False,
    )

@app.route('/profile/<username>/edit', methods=['GET', 'POST'])
def profile_edit(username):
    """Редактирование СВОЕГО профиля: имя и bio.

    Единственная фича на классических формах, без HTMX — осознанно:
    форме из двух полей не нужен partial-виджет, а перезагрузка после
    «Сохранить» здесь уместна. Схема Post/Redirect/Get (PRG):

      * GET  /profile/<user>/edit — форма, заполненная текущими значениями;
      * POST туда же            — валидация, UPDATE, и РЕДИРЕКТ на профиль.

    Почему редирект, а не рендер в ответ на POST: на F5 после сохранения
    браузер предложит «отправить данные заново?» и повторит запрос —
    то же bio запишется ещё раз. После редиректа в истории остаётся
    обычный GET, его можно обновлять сколько угодно.

    Валидация двойная: maxlength в инпутах для людей, константы
    FULL_NAME_MAX_LEN / BIO_MAX_LEN в роуте для подделанных запросов.
    Пустое имя не проходит; пустое bio — проходит и просто очищает графу.

    username НЕ редактируется: он зашит в URL профиля, в id аватарки
    (#avatar-<username>) и в проверку «мой ли профиль» — переименование
    логина это отдельная фича (с редиректами со старых URL)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    # Чужой профиль — 403; несуществующий — тоже 403 (имя-то не твоё),
    # ровно тот же порядок проверок, что в upload_avatar.
    if user['username'] != username:
        abort(403)

    conn = get_db()
    profile = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not profile:
        abort(404)

    if request.method == 'POST':
        full_name = request.form.get('full_name', '').strip()
        bio = request.form.get('bio', '').strip()

        error = None
        if not full_name:
            error = 'Имя не может быть пустым'
        elif len(full_name) > FULL_NAME_MAX_LEN:
            error = f'Имя длиннее {FULL_NAME_MAX_LEN} символов'
        elif len(bio) > BIO_MAX_LEN:
            error = f'«О себе» длиннее {BIO_MAX_LEN} символов'

        if error:
            # Ошибка — снова форма, но с ВВЕДЁННЫМИ значениями,
            # чтобы после одной опечатки не перепечатывать всё.
            return render_template(
                'profile_edit.html', username=username,
                full_name=full_name, bio=bio, error=error,
            )

        conn.execute(
            'UPDATE users SET full_name = ?, bio = ? WHERE id = ?',
            (full_name, bio, profile['id'])
        )
        conn.commit()
        return redirect(url_for('profile', username=username))

    return render_template(
        'profile_edit.html', username=username,
        full_name=profile['full_name'], bio=profile['bio'],
    )


# ---------------------------------------------------------------------------
# Друзья
# ---------------------------------------------------------------------------

def _friend_button_response(target):
    """Общий хвост роутов дружбы: кнопка + живой счётчик друзей через hx-swap-oob."""
    conn = get_db()
    state = friendship_state(
        conn,
        current_user()['id'] if current_user() else 0,
        target['id'],
    )
    friends_count = conn.execute('''
        SELECT COUNT(*) FROM friendships
        WHERE status = 'accepted'
          AND (requester_id = ? OR addressee_id = ?)
    ''', (target['id'], target['id'])).fetchone()[0]
    return render_template(
        '_friend_button.html', f_user=target, f_state=state,
        friends_count=friends_count, oob_friends_count=True,
    )


@app.route('/friend/<username>', methods=['POST'])
def friend_toggle(username):
    """Главная кнопка дружбы — ПЕРЕКЛЮЧАТЕЛЬ, как кнопка лайка:

      нет заявки  -> отправить (строка pending);
      отправлена  -> отменить (строка удалена);
      уже друзья  -> удалить из друзей.

    Входящую заявку этот роут НЕ трогает: «принять» и «отклонить» —
    два отдельных роута, иначе у переключателя было бы больше двух
    исходов и он перестал бы быть переключателем.

    Один роут — два ответа, по заголовку HX-Request (HTMX кладёт его
    в каждый свой запрос):
      * HTMX-кнопке на профиле — свежий фрагмент кнопки;
      * обычной форме со страницы «Друзья» — редирект (PRG).
    Кнопке лайка такая ветка не нужна: она живёт только в HTMX-виджете.
    Действия дружбы вызываются из обоих миров — поэтому роут умеет оба."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    target = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not target:
        abort(404)
    if target['id'] == user['id']:
        abort(403)  # сам с собой уже дружен; в БД это бережёт CHECK
    if is_blocked(conn, user['id'], target['id']):
        abort(403)

    state = friendship_state(conn, user['id'], target['id'])
    if state == 'none':
        conn.execute(
            'INSERT INTO friendships (requester_id, addressee_id, status, created_at) '
            "VALUES (?, ?, 'pending', ?)",
            (user['id'], target['id'],
             datetime.now().isoformat(timespec='seconds'))
        )
        _notify(conn, target['id'], user['id'], 'friend_request')
        conn.commit()
    elif state in ('outgoing', 'friends'):
        # Универсальный DELETE в обе стороны: отменить можно только СВОЮ
        # исходящую, а вот дружба могла быть создана заявкой с любой из
        # двух сторон — заранее не известно, кто был инициатором.
        conn.execute('''
            DELETE FROM friendships
            WHERE (requester_id = ? AND addressee_id = ?)
               OR (requester_id = ? AND addressee_id = ?)
        ''', (user['id'], target['id'], target['id'], user['id']))
        conn.commit()
    # state == 'incoming' — нарочно без ветки: у входящей заявки свои
    # кнопки (принять/отклонить), переключатель за них не отвечает.

    if request.headers.get('HX-Request'):
        return _friend_button_response(target)
    return redirect(url_for('friends_list', username=user['username']))


@app.route('/friend/<username>/accept', methods=['POST'])
def friend_accept(username):
    """Принять ВХОДЯЩУЮ заявку от <username>: pending -> accepted.

    Если заявки уже нет (кнопка устарела — двойной клик, вторая вкладка),
    UPDATE затрагивает 0 строк и ничего не ломает: состояние пересчитается
    из базы, ответ будет честным. Отдельной ошибки не raise'им — это не
    исключительная ситуация, а гонка кликов."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    target = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not target:
        abort(404)
    if target['id'] == user['id']:
        abort(403)
    if is_blocked(conn, user['id'], target['id']):
        abort(403)

    cur = conn.execute(
        "UPDATE friendships SET status = 'accepted' "
        'WHERE requester_id = ? AND addressee_id = ? AND status = ?',
        (target['id'], user['id'], 'pending')
    )
    if cur.rowcount > 0:
        _notify(conn, target['id'], user['id'], 'friend_accept')
    conn.commit()

    if request.headers.get('HX-Request'):
        return _friend_button_response(target)
    return redirect(url_for('friends_list', username=user['username']))


@app.route('/friend/<username>/decline', methods=['POST'])
def friend_decline(username):
    """Отклонить входящую заявку: строка pending удаляется.

    «Отклонённая» заявка в базе не хранится: history отказов соцсети
    не нужна. Если заявки уже нет — DELETE затрагивает 0 строк,
    UI самозалечивается (см. friend_accept)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    target = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not target:
        abort(404)
    if target['id'] == user['id']:
        abort(403)

    conn.execute(
        'DELETE FROM friendships '
        'WHERE requester_id = ? AND addressee_id = ? AND status = ?',
        (target['id'], user['id'], 'pending')
    )
    conn.commit()

    if request.headers.get('HX-Request'):
        return _friend_button_response(target)
    return redirect(url_for('friends_list', username=user['username']))


@app.route('/friends/<username>')
def friends_list(username):
    """Список друзей пользователя (+ входящие заявки — только владельцу).

    Принятые дружи видны всем, как и сам профиль. А вот секция «Заявки»
    и кнопки действий — только владельцу страницы: принимать чужие
    заявки не имеет смысла, а прятать чужие — честно.

    Пагинации пока нет — как у комментариев, задача лежит в роадмапе.

    CASE в JOIN — трюк для «друга»: дружба хранится одной строкой, и
    «друг владельца страницы» — это вторая сторона строки: если владелец
    был инициатором, друг — addressee, иначе — requester."""
    conn = get_db()
    p_user = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not p_user:
        abort(404)

    # last_seen_at и status — для online-точки и hover-мини-карточки (PROF-13).
    friends = conn.execute('''
        SELECT users.id, users.username, users.full_name, users.avatar_path,
               users.last_seen_at, users.status
        FROM friendships
        JOIN users ON users.id = CASE WHEN friendships.requester_id = ?
                                       THEN friendships.addressee_id
                                       ELSE friendships.requester_id END
        WHERE (friendships.requester_id = ? OR friendships.addressee_id = ?)
          AND friendships.status = 'accepted'
        ORDER BY users.username
    ''', (p_user['id'], p_user['id'], p_user['id'])).fetchall()

    me = current_user()
    is_owner = bool(me and me['id'] == p_user['id'])
    # Если владелец скрыл список друзей настройкой
    # приватности — не отдаём его не-друзьям (сам владелец видит всегда).
    viewer_id = me['id'] if me else 0
    friends_hidden = (not is_owner) and not privacy_allows(
        conn, viewer_id, p_user['id'],
        p_user['privacy_friends_list'] or 'everyone')
    if friends_hidden:
        friends = []

    incoming = []
    if is_owner:
        incoming = conn.execute('''
            SELECT users.id, users.username, users.full_name, users.avatar_path
            FROM friendships
            JOIN users ON users.id = friendships.requester_id
            WHERE friendships.addressee_id = ?
              AND friendships.status = 'pending'
            ORDER BY friendships.created_at DESC, friendships.id DESC
        ''', (p_user['id'],)).fetchall()

    return render_template(
        'friends.html', p_user=p_user, friends=friends,
        incoming=incoming, is_owner=is_owner, friends_hidden=friends_hidden,
    )

@app.route('/block/<username>', methods=['POST'])
def toggle_block(username):
    """Блокировка или разблокировка пользователя (PRG)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    target = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not target:
        abort(404)
    if target['id'] == user['id']:
        abort(403)

    already_blocked = is_blocked_by(conn, user['id'], target['id'])
    if already_blocked:
        conn.execute(
            'DELETE FROM user_blocks WHERE blocker_id = ? AND blocked_id = ?',
            (user['id'], target['id'])
        )
    else:
        conn.execute(
            'INSERT INTO user_blocks (blocker_id, blocked_id, created_at) VALUES (?, ?, ?)',
            (user['id'], target['id'], datetime.now().isoformat(timespec='seconds'))
        )
        # Разрываем дружбу в обе стороны, если была
        conn.execute('''
            DELETE FROM friendships
            WHERE (requester_id = ? AND addressee_id = ?)
               OR (requester_id = ? AND addressee_id = ?)
        ''', (user['id'], target['id'], target['id'], user['id']))
        # Удаляем входящие/исходящие уведомления между ними
        conn.execute('''
            DELETE FROM notifications
            WHERE (user_id = ? AND actor_id = ?)
               OR (user_id = ? AND actor_id = ?)
        ''', (user['id'], target['id'], target['id'], user['id']))

    conn.commit()
    return redirect(url_for('profile', username=username))


@app.route('/mute/<username>', methods=['POST'])
def toggle_mute(username):
    """Скрыть/показать пользователя. Односторонний toggle.

    Mute ≠ Block: не разрывает дружбу, не мешает переписке, не скрывает
    контент при прямом заходе на профиль. Только убирает посты этого
    пользователя из МОЕЙ ленты (feed all + friends). Если был friend —
    остаётся friend; если потом un-mute — посты снова в ленте."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    target = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not target:
        abort(404)
    if target['id'] == user['id']:
        abort(403)

    if is_muted_by(conn, user['id'], target['id']):
        conn.execute(
            'DELETE FROM user_mutes WHERE muter_id = ? AND muted_id = ?',
            (user['id'], target['id'])
        )
    else:
        conn.execute(
            'INSERT INTO user_mutes (muter_id, muted_id, created_at) '
            'VALUES (?, ?, ?)',
            (user['id'], target['id'],
             datetime.now().isoformat(timespec='seconds'))
        )
    conn.commit()
    return redirect(url_for('profile', username=username))


@app.route('/settings/mutes', methods=['GET'])
def settings_mutes():
    """Список скрытых пользователей с кнопкой «Показать».

    Одностраничный список: кто скрыт, когда, и un-mute. Дружба и блокировки
    тут не учитываются — только mute. Если скрытый пользователь удалён из
    БД (account deletion в будущем), его посты и так не появятся, но строка
    в user_mutes останется; LEFT JOIN + WHERE users.id IS NOT NULL
    отфильтрует такие призраки."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))
    conn = get_db()
    muted = conn.execute('''
        SELECT user_mutes.muted_id, user_mutes.created_at,
               users.username, users.full_name, users.avatar_path
        FROM user_mutes
        LEFT JOIN users ON users.id = user_mutes.muted_id
        WHERE user_mutes.muter_id = ?
          AND users.id IS NOT NULL
        ORDER BY user_mutes.created_at DESC
    ''', (user['id'],)).fetchall()
    return render_template(
        'settings_mutes.html', muted=muted,
        done=request.args.get('done'),
    )


@app.route('/report', methods=['GET', 'POST'])
def report():
    """Жалоба на публикацию/комментарий/профиль.

    GET /report?type=<post|comment|profile>&id=<int> — форма с выбором причины;
    POST — создаёт запись в reports и редиректит (PRG) на ?done=1. Нельзя
    жаловаться на свой контент (403) и на несуществующий объект (404). На один
    объект — одна жалоба от пользователя (UNIQUE-индекс страхует на уровне БД,
    здесь — pre-check с дружележным сообщением). Rate limit: write-группа."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    is_post = request.method == 'POST'
    src = request.form if is_post else request.args
    target_type = src.get('type', '').strip()
    target_id_raw = src.get('id', '').strip()

    if target_type not in REPORT_TARGETS:
        abort(400)
    try:
        target_id = int(target_id_raw)
    except (TypeError, ValueError):
        abort(400)
    if target_id <= 0:
        abort(400)

    conn = get_db()
    # Загружаем объект + его владельца; 404, если не существует.
    if target_type == 'post':
        row = conn.execute(
            'SELECT id, user_id FROM posts WHERE id = ?', (target_id,)
        ).fetchone()
        owner_id = row['user_id'] if row else None
        label = 'публикацию'
    elif target_type == 'comment':
        row = conn.execute(
            'SELECT id, user_id FROM comments WHERE id = ?', (target_id,)
        ).fetchone()
        owner_id = row['user_id'] if row else None
        label = 'комментарий'
    else:  # profile
        row = conn.execute(
            'SELECT id, username, full_name FROM users WHERE id = ?', (target_id,)
        ).fetchone()
        owner_id = row['id'] if row else None
        label = 'пользователя'
    if not row:
        abort(404)
    if owner_id == user['id']:
        abort(403)

    if is_post:
        reason = request.form.get('reason', '').strip()
        if reason not in REPORT_REASONS:
            return render_template(
                'report.html', target_type=target_type, target_id=target_id,
                label=label, reasons=REPORT_REASONS, done=False,
                error='Выберите причину из списка.',
            )
        already = conn.execute(
            'SELECT 1 FROM reports WHERE reporter_id = ? AND target_type = ? '
            'AND target_id = ?',
            (user['id'], target_type, target_id),
        ).fetchone()
        if already:
            return render_template(
                'report.html', target_type=target_type, target_id=target_id,
                label=label, reasons=REPORT_REASONS, done=False,
                error='Вы уже отправляли жалобу на этот объект.',
            )
        conn.execute(
            'INSERT INTO reports (reporter_id, target_type, target_id, reason, '
            'status, created_at) VALUES (?, ?, ?, ?, ?, ?)',
            (user['id'], target_type, target_id, reason, 'open',
             datetime.now().isoformat(timespec='seconds')),
        )
        conn.commit()
        return redirect(url_for('report', type=target_type, id=target_id, done='1'))

    return render_template(
        'report.html', target_type=target_type, target_id=target_id,
        label=label, reasons=REPORT_REASONS,
        done=request.args.get('done') == '1', error=None,
    )


# ---------------------------------------------------------------------------
# Vодераторская панель.
#
# /moderation (GET)            — очередь жалоб (open первыми), moderator+;
#                                иначе явный 403 (не редирект — чтобы было
#                                понятно «нет прав», а не «ой, вход»).
# /moderation/<id>/resolve      — закрыть жалобу как обоснованную ('reviewed'):
#                                модератор принял меры (скрыл контент и т.п.).
# /moderation/<id>/dismiss      — отклонить жалобу ('dismissed'):
#                                нарушения нет, контент остаётся.
# Оба POST-роута требуют CSRF (как все POST в проекте), пишут resolved_by
# и resolved_at (аудит), 404 на несуществующую жалобу, 403 на уже закрытую
# (повторно разбирать нельзя — это не undo). v1 не делает скрытие контента
# и муты/баны — это follow-up по roadmap.md (SAFE-10/SAFE-06 hidden flag).
# ---------------------------------------------------------------------------

def _log_mod_action(conn, actor_id, action, target_type, target_id, details=''):
    """Записывает действие модератора/админа в moderation_actions."""
    conn.execute(
        'INSERT INTO moderation_actions '
        '(actor_id, action, target_type, target_id, details, created_at) '
        'VALUES (?, ?, ?, ?, ?, ?)',
        (actor_id, action, target_type, target_id, details,
         datetime.now().isoformat(timespec='seconds')),
    )

@app.route('/moderation')
def moderation():
    """Панель модерации: жалобы, журнал+скрытое, и команда (только для admin)."""
    user = current_user()
    if not is_moderator(user):
        abort(403)

    conn = get_db()
    tab = request.args.get('tab', 'reports').strip()
    if tab not in ('reports', 'log', 'team'):
        tab = 'reports'
    if tab == 'team' and not is_admin(user):
        abort(403)

    status = request.args.get('status', 'open').strip()
    if status not in ('open', 'reviewed', 'dismissed', 'all'):
        status = 'open'

    reports = []
    if tab == 'reports':
        if status == 'all':
            rows = conn.execute('''
                SELECT r.id, r.target_type, r.target_id, r.reason, r.status,
                       r.created_at, r.resolved_by, r.resolved_at,
                       reporter.username AS reporter_username,
                       reporter.full_name AS reporter_full_name,
                       author.username   AS author_username,
                       author.full_name   AS author_full_name
                FROM reports r
                LEFT JOIN users reporter ON reporter.id = r.reporter_id
                LEFT JOIN users author   ON author.id = r.target_id
                                  AND r.target_type = 'profile'
                ORDER BY CASE r.status WHEN 'open' THEN 0 ELSE 1 END,
                         r.created_at DESC
            ''').fetchall()
        else:
            rows = conn.execute('''
                SELECT r.id, r.target_type, r.target_id, r.reason, r.status,
                       r.created_at, r.resolved_by, r.resolved_at,
                       reporter.username AS reporter_username,
                       reporter.full_name AS reporter_full_name,
                       author.username   AS author_username,
                       author.full_name   AS author_full_name
                FROM reports r
                LEFT JOIN users reporter ON reporter.id = r.reporter_id
                LEFT JOIN users author   ON author.id = r.target_id
                                  AND r.target_type = 'profile'
                WHERE r.status = ?
                ORDER BY r.created_at DESC
            ''', (status,)).fetchall()

        for r in rows:
            target = _describe_report_target(conn, r['target_type'], r['target_id'])
            reports.append({
                'id': r['id'],
                'target_type': r['target_type'],
                'target_id': r['target_id'],
                'reason': r['reason'],
                'status': r['status'],
                'created_at': r['created_at'],
                'resolved_by': r['resolved_by'],
                'resolved_at': r['resolved_at'],
                'reporter_username': r['reporter_username'],
                'reporter_full_name': r['reporter_full_name'],
                'author_username': r['author_username'],
                'author_full_name': r['author_full_name'],
                'target_label': target,
            })

    counts = conn.execute('''
        SELECT
            SUM(CASE WHEN status='open' THEN 1 ELSE 0 END)      AS open,
            SUM(CASE WHEN status='reviewed' THEN 1 ELSE 0 END)  AS reviewed,
            SUM(CASE WHEN status='dismissed' THEN 1 ELSE 0 END) AS dismissed,
            COUNT(*) AS total
        FROM reports
    ''').fetchone()

    actions_log = []
    hidden_posts = []
    hidden_comments = []
    if tab == 'log':
        actions_log = conn.execute('''
            SELECT ma.*, u.username AS actor_username
            FROM moderation_actions ma
            LEFT JOIN users u ON u.id = ma.actor_id
            ORDER BY ma.id DESC
            LIMIT 100
        ''').fetchall()
        hidden_posts = conn.execute('''
            SELECT p.id, p.content, p.created_at, u.username, u.full_name
            FROM posts p
            JOIN users u ON u.id = p.user_id
            WHERE p.is_hidden = 1
            ORDER BY p.id DESC
        ''').fetchall()
        hidden_comments = conn.execute('''
            SELECT c.id, c.post_id, c.content, c.created_at, u.username, u.full_name
            FROM comments c
            JOIN users u ON u.id = c.user_id
            WHERE c.is_hidden = 1
            ORDER BY c.id DESC
        ''').fetchall()

    staff_users = []
    if tab == 'team' and is_admin(user):
        staff_users = conn.execute('''
            SELECT id, username, full_name, role, created_at
            FROM users
            WHERE role IN ('admin', 'moderator')
            ORDER BY CASE role WHEN 'admin' THEN 0 ELSE 1 END, username ASC
        ''').fetchall()

    return render_template(
        'moderation.html',
        tab=tab,
        reports=reports,
        status=status,
        counts=counts,
        actions_log=actions_log,
        hidden_posts=hidden_posts,
        hidden_comments=hidden_comments,
        staff_users=staff_users,
    )


def _describe_report_target(conn, target_type, target_id):
    """Описание объекта жалобы для таблицы в /moderation.

    Возвращает dict с ключами: kind (подпись), text (превью содержимого или
    имя пользователя), href (ссылка на объект в сайте — чтобы модератор
    мог одним кликом посмотреть контекст). Для несуществующего объекта
    (например, пост удалили уже после жалобы) — пометку «удалён», чтобы
    модератор понимал, что разбирать, по сути, нечего → dismiss."""
    if target_type == 'post':
        row = conn.execute(
            'SELECT id, user_id, content FROM posts WHERE id = ?',
            (target_id,),
        ).fetchone()
        if not row:
            return {'kind': 'публикация', 'text': '(удалён)',
                    'href': None}
        text = (row['content'] or '').strip().replace('\n', ' ')
        if len(text) > 120:
            text = text[:120].rstrip() + '…'
        return {'kind': 'публикация', 'text': text,
                'href': url_for('post_detail', post_id=row['id'])}
    if target_type == 'comment':
        row = conn.execute(
            'SELECT id, post_id, user_id, content FROM comments WHERE id = ?',
            (target_id,),
        ).fetchone()
        if not row:
            return {'kind': 'комментарий', 'text': '(удалён)',
                    'href': None}
        text = (row['content'] or '').strip().replace('\n', ' ')
        if len(text) > 120:
            text = text[:120].rstrip() + '…'
        return {'kind': f'комментарий к посту #{row["post_id"]}',
                'text': text,
                'href': url_for('post_detail', post_id=row['post_id'])}
    # profile
    row = conn.execute(
        'SELECT id, username, full_name FROM users WHERE id = ?',
        (target_id,),
    ).fetchone()
    if not row:
        return {'kind': 'профиль', 'text': '(удалён)', 'href': None}
    return {'kind': 'профиль',
            'text': f'{row["full_name"]} (@{row["username"]})',
            'href': url_for('profile', username=row['username'])}


def _close_report(report_id, new_status):
    """Общая логика resolve/dismiss + запись в журнал действий."""
    user = current_user()
    if not is_moderator(user):
        abort(403)

    conn = get_db()
    row = conn.execute(
        'SELECT id, status, target_type, target_id FROM reports WHERE id = ?',
        (report_id,),
    ).fetchone()
    if not row:
        abort(404)
    if row['status'] != 'open':
        return redirect(url_for('moderation', done='already-closed'))

    conn.execute(
        'UPDATE reports SET status = ?, resolved_by = ?, resolved_at = ? '
        'WHERE id = ?',
        (new_status, user['id'],
         datetime.now().isoformat(timespec='seconds'), report_id),
    )
    _log_mod_action(
        conn, user['id'], f'report_{new_status}',
        row['target_type'], row['target_id'], f'жалоба #{report_id}',
    )
    conn.commit()
    return redirect(url_for('moderation', done='closed'))


@app.route('/moderation/<int:report_id>/resolve', methods=['POST'])
def moderation_resolve(report_id):
    return _close_report(report_id, 'reviewed')


@app.route('/moderation/<int:report_id>/dismiss', methods=['POST'])
def moderation_dismiss(report_id):
    return _close_report(report_id, 'dismissed')


@app.route('/moderation/<int:report_id>/hide', methods=['POST'])
def moderation_hide(report_id):
    """Скрыть объект жалобы (пост/комментарий) и закрыть открытые жалобы на него."""
    user = current_user()
    if not is_moderator(user):
        abort(403)

    conn = get_db()
    row = conn.execute(
        'SELECT id, status, target_type, target_id, reason FROM reports WHERE id = ?',
        (report_id,),
    ).fetchone()
    if not row:
        abort(404)
    if row['target_type'] not in ('post', 'comment'):
        abort(400)

    table = 'posts' if row['target_type'] == 'post' else 'comments'
    conn.execute(
        f'UPDATE {table} SET is_hidden = 1 WHERE id = ?', (row['target_id'],)
    )
    now = datetime.now().isoformat(timespec='seconds')
    conn.execute(
        "UPDATE reports SET status = 'reviewed', resolved_by = ?, resolved_at = ? "
        "WHERE target_type = ? AND target_id = ? AND status = 'open'",
        (user['id'], now, row['target_type'], row['target_id']),
    )
    _log_mod_action(
        conn, user['id'], f"hide_{row['target_type']}",
        row['target_type'], row['target_id'],
        f"по жалобе #{report_id} ({row['reason']})",
    )
    conn.commit()
    return redirect(url_for('moderation', done='hidden'))


@app.route('/moderation/content/<target_type>/<int:target_id>/unhide', methods=['POST'])
def moderation_unhide(target_type, target_id):
    """Восстановить ранее скрытый пост или комментарий."""
    user = current_user()
    if not is_moderator(user):
        abort(403)
    if target_type not in ('post', 'comment'):
        abort(400)

    conn = get_db()
    table = 'posts' if target_type == 'post' else 'comments'
    cur = conn.execute(
        f'UPDATE {table} SET is_hidden = 0 WHERE id = ?', (target_id,)
    )
    if cur.rowcount == 0:
        abort(404)

    _log_mod_action(conn, user['id'], f'unhide_{target_type}', target_type, target_id)
    conn.commit()
    return redirect(url_for('moderation', tab='log', done='unhidden'))


@app.route('/moderation/roles', methods=['POST'])
def moderation_roles():
    """Назначение/снятие роли moderator (только root-admin)."""
    user = current_user()
    if not is_admin(user):
        abort(403)

    username = request.form.get('username', '').strip().lower().lstrip('@')
    role = request.form.get('role', '').strip()
    if role not in ('user', 'moderator'):
        abort(400)

    conn = get_db()
    target = conn.execute(
        'SELECT id, username, role FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not target:
        return redirect(url_for('moderation', tab='team', done='not-found'))
    if target['id'] == user['id'] or target['role'] == 'admin':
        return redirect(url_for('moderation', tab='team', done='protected'))

    conn.execute('UPDATE users SET role = ? WHERE id = ?', (role, target['id']))
    _log_mod_action(
        conn, user['id'], 'set_role', 'profile', target['id'],
        f"@{target['username']}: {target['role']} -> {role}",
    )
    conn.commit()
    return redirect(url_for('moderation', tab='team', done='role-updated'))

@app.route('/profile/<username>')
def profile(username):
    """Страница пользователя и его стена (постранично)."""
    page = request.args.get('page', 1, type=int) or 1
    page = max(page, 1)

    conn = get_db()
    user = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not user:
        abort(404)

    total = conn.execute(
        'SELECT COUNT(*) FROM posts WHERE user_id = ? AND in_feed = 1 AND is_hidden = 0',
        (user['id'],)
    ).fetchone()[0]
    total_pages = max(1, (total + POSTS_PER_PAGE - 1) // POSTS_PER_PAGE)
    page = min(page, total_pages)

    viewer_id = current_user()['id'] if current_user() else 0

    am_blocking = is_blocked_by(conn, viewer_id, user['id'])
    is_blocking_me = is_blocked_by(conn, user['id'], viewer_id)
    am_muting = is_muted_by(conn, viewer_id, user['id'])

    # Если кто-то заблокирован, посты стены не загружаем
    if am_blocking or is_blocking_me:
        posts = []
        total_pages = 1
    else:
        posts = conn.execute('''
            SELECT posts.*, users.username, users.full_name, users.avatar_path,
                   (SELECT COUNT(*) FROM likes WHERE likes.post_id = posts.id) AS like_count,
                   (SELECT COUNT(*) FROM comments WHERE comments.post_id = posts.id) AS comment_count,
                   EXISTS (
                       SELECT 1 FROM likes
                       WHERE likes.post_id = posts.id AND likes.user_id = ?
                   ) AS liked,
                   EXISTS (
                       SELECT 1 FROM saved_posts
                       WHERE saved_posts.post_id = posts.id AND saved_posts.user_id = ?
                   ) AS saved
            FROM posts
            JOIN users ON posts.user_id = users.id
            WHERE posts.user_id = ? AND posts.in_feed = 1 AND posts.is_hidden = 0
            ORDER BY (posts.id = ?) DESC, posts.id DESC
            LIMIT ? OFFSET ?
        ''', (viewer_id, viewer_id, user['id'], user['pinned_post_id'] or 0, POSTS_PER_PAGE, (page - 1) * POSTS_PER_PAGE)).fetchall()

    friends_count = conn.execute('''
        SELECT COUNT(*) FROM friendships
        WHERE status = 'accepted'
          AND (requester_id = ? OR addressee_id = ?)
    ''', (user['id'], user['id'])).fetchone()[0]

    # Виджет друзей: до 6 человек для сетки 3x2 в левой колонке.
    # last_seen_at и status — для online-точки и hover-мини-карточки (PROF-13).
    friends_preview = conn.execute('''
        SELECT users.id, users.username, users.full_name, users.avatar_path,
               users.last_seen_at, users.status
        FROM friendships
        JOIN users ON users.id = CASE WHEN friendships.requester_id = ?
                                       THEN friendships.addressee_id
                                       ELSE friendships.requester_id END
        WHERE (friendships.requester_id = ? OR friendships.addressee_id = ?)
          AND friendships.status = 'accepted'
        ORDER BY friendships.id DESC
        LIMIT 6
    ''', (user['id'], user['id'], user['id'])).fetchall()

    # Фотостатус: последние фото/граффити из постов автора (до 8 штук —
    # две строки сетки 4×N). Просмотрщик по клику листает ВСЕ фото автора,
    # а не только эти 8, поэтому превью больше делать не нужно.
    photos_count = conn.execute('''
        SELECT COUNT(*) FROM posts
        WHERE user_id = ? AND is_hidden = 0 AND image_path IS NOT NULL AND image_path != ''
    ''', (user['id'],)).fetchone()[0]

    recent_photos = conn.execute('''
        SELECT id, image_path, created_at
        FROM posts
        WHERE user_id = ? AND is_hidden = 0 AND image_path IS NOT NULL AND image_path != ''
        ORDER BY id DESC
        LIMIT 8
    ''', (user['id'],)).fetchall()

    reactions_map = _fetch_reactions_map(
            conn, 'post', [p['id'] for p in posts], viewer_id
        )

    polls_map = _fetch_polls_map(conn, [p['id'] for p in posts], viewer_id)
    return render_template(
        'profile.html', user=user, posts=posts,
        polls_map=polls_map,
        page=page, total_pages=total_pages,
        friends_count=friends_count,
        friends_preview=friends_preview,
        photos_count=photos_count,
        recent_photos=recent_photos,
        friend_state=friendship_state(conn, viewer_id, user['id']),
        on_profile_wall=True,
        pinned_post_id=user['pinned_post_id'],
        am_blocking=am_blocking,
        is_blocking_me=is_blocking_me,
        am_muting=am_muting,
        reactions_map=reactions_map,
    )
    

# ---------------------------------------------------------------------------
# Уведомления и страница одного поста
# ---------------------------------------------------------------------------

def _notify(conn, user_id, actor_id, kind, post_id=None):
    """Пишет уведомление, игнорируя свои действия под своими же постами."""
    if user_id == actor_id:
        return
    # На случай «лайкнул -> снял -> снова лайкнул» не плодим дубликаты
    if kind in ('like', 'friend_request'):
        conn.execute(
            'DELETE FROM notifications '
            'WHERE user_id = ? AND actor_id = ? AND kind = ? AND post_id IS ?',
            (user_id, actor_id, kind, post_id)
        )
    conn.execute(
        'INSERT INTO notifications (user_id, actor_id, kind, post_id, is_read, created_at) '
        'VALUES (?, ?, ?, ?, 0, ?)',
        (user_id, actor_id, kind, post_id,
         datetime.now().isoformat(timespec='seconds'))
    )


@app.route('/post/<int:post_id>')
def post_detail(post_id):
    """Отдельная страница одного поста (удобно для переходов из уведомлений)."""
    viewer_id = current_user()['id'] if current_user() else 0
    conn = get_db()
    post = conn.execute('''
        SELECT posts.*, users.username, users.full_name, users.avatar_path,
               (SELECT COUNT(*) FROM likes WHERE likes.post_id = posts.id) AS like_count,
               (SELECT COUNT(*) FROM comments WHERE comments.post_id = posts.id) AS comment_count,
               EXISTS (
                   SELECT 1 FROM likes
                   WHERE likes.post_id = posts.id AND likes.user_id = ?
               ) AS liked,
               EXISTS (
                   SELECT 1 FROM saved_posts
                   WHERE saved_posts.post_id = posts.id AND saved_posts.user_id = ?
               ) AS saved
        FROM posts
        JOIN users ON posts.user_id = users.id
        WHERE posts.id = ?
    ''', (viewer_id, viewer_id, post_id)).fetchone()
    if not post:
        abort(404)
    # Блокировка скрывает контент. Лента уже фильтрует посты
    # заблокированных, но прямая ссылка /post/<id> обходила фильтр —
    # закрываем этот путь. is_blocked проверяет оба направления.
    if is_blocked(conn, viewer_id, post['user_id']):
        abort(403)
    if post['is_hidden'] and not is_moderator(current_user()):
        abort(404)
    reactions_map = _fetch_reactions_map(conn, 'post', [post['id']], viewer_id)
    polls_map = _fetch_polls_map(conn, [post['id']], viewer_id)
    return render_template(
        'post_detail.html', post=post,
        reactions_map=reactions_map, polls_map=polls_map,
    )


@app.route('/notifications')
def notifications_list():
    """Список уведомлений; при открытии сразу помечает все прочитанными."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    items = conn.execute('''
        SELECT n.*, u.username AS actor_username, u.full_name, u.avatar_path,
               p.content AS post_content
        FROM notifications n
        JOIN users u ON n.actor_id = u.id
        LEFT JOIN posts p ON n.post_id = p.id
        WHERE n.user_id = ?
        ORDER BY n.id DESC
        LIMIT 50
    ''', (user['id'],)).fetchall()

    conn.execute(
        'UPDATE notifications SET is_read = 1 WHERE user_id = ? AND is_read = 0',
        (user['id'],)
    )
    conn.commit()
    return render_template('notifications.html', items=items)

# ---------------------------------------------------------------------------
# Мессенджер (личные сообщения)
# ---------------------------------------------------------------------------

def _dialog_pair(user_a_id, user_b_id):
    return (min(user_a_id, user_b_id), max(user_a_id, user_b_id))


def _get_pinned_message(conn, user_a_id, user_b_id):
    """Возвращает закреплённое сообщение диалога или None."""
    u_a, u_b = _dialog_pair(user_a_id, user_b_id)
    return conn.execute('''
        SELECT pm.message_id AS id, pm.pinned_by_id, pm.pinned_at,
               m.content, m.sender_id, u.full_name AS sender_full_name
        FROM pinned_messages pm
        JOIN messages m ON m.id = pm.message_id
        JOIN users u ON u.id = m.sender_id
        WHERE pm.user_a_id = ? AND pm.user_b_id = ?
    ''', (u_a, u_b)).fetchone()

def _get_dialogs(conn, user_id):
    """Список всех диалогов пользователя, отсортированный по свежести."""
    return conn.execute('''
        SELECT u.id, u.username, u.full_name, u.avatar_path,
               m.content AS last_content,
               m.sender_id AS last_sender_id,
               m.is_read AS last_is_read,
               m.created_at AS last_at,
               (SELECT COUNT(*) FROM messages m2
                WHERE m2.sender_id = u.id
                  AND m2.receiver_id = ?
                  AND m2.is_read = 0) AS unread_count
        FROM messages m
        JOIN users u
          ON u.id = CASE WHEN m.sender_id = ? THEN m.receiver_id ELSE m.sender_id END
        WHERE m.id IN (
            SELECT MAX(id)
            FROM messages
            WHERE sender_id = ? OR receiver_id = ?
            GROUP BY CASE WHEN sender_id = ? THEN receiver_id ELSE sender_id END
        )
        ORDER BY m.id DESC
    ''', (user_id, user_id, user_id, user_id, user_id)).fetchall()

def _get_thread(conn, user_id, partner_id, search_q=None):
    """Сообщения диалога с подтянутой цитатой (с поддержкой поиска по тексту)."""
    search_sql = ''
    search_params = ()
    if search_q:
        search_sql = "AND ci_lower(m.content) LIKE ? ESCAPE '!' "
        search_params = (_like_pattern(search_q),)

    return conn.execute(f'''
        SELECT m.*,
               u.username, u.full_name,
               r.content AS reply_content,
               ru.full_name AS reply_author
        FROM messages m
        JOIN users u ON m.sender_id = u.id
        LEFT JOIN messages r ON m.reply_to_id = r.id
        LEFT JOIN users ru ON r.sender_id = ru.id
        WHERE ((m.sender_id = ? AND m.receiver_id = ?)
           OR (m.sender_id = ? AND m.receiver_id = ?))
           {search_sql}
        ORDER BY m.id DESC
        LIMIT 100
    ''', (user_id, partner_id, partner_id, user_id, *search_params)).fetchall()


@app.template_filter('highlight')
def highlight_filter(text, query):
    """Подсвечивает совпадение поиска внутри текста сообщения (безопасно для HTML)."""
    if not text:
        return ''
    if not query:
        return text
    escaped_text = html.escape(str(text))
    escaped_query = html.escape(query.strip())
    pattern = re.compile(re.escape(escaped_query), re.IGNORECASE)
    highlighted = pattern.sub(
        lambda m: f'<mark class="bg-amber-200 dark:bg-amber-500/40 text-inherit rounded px-0.5">{m.group(0)}</mark>',
        escaped_text,
    )
    return Markup(highlighted)


@app.template_filter('thread_sig')
def _thread_sig(thread, pinned_id=0):
    """Единая сигнатура диалога (len-latest_id-read_count-rx_sig) для chat() и _messages_thread.html.

    ВАЖНО: не дублировать расчёт в Jinja (например через selectattr на sqlite3.Row)!
    Если шаблон и Python посчитают разную строку sig, поллинг будет каждый раз
    не совпадать с current_sig, возвращать 200 вместо 204 и перерисовывать чат
    каждые 3 секунды. Любые новые поля в sig (редактирование, реакции и т.д.)
    добавляются строго здесь — оба места сразу получат одинаковое значение."""
    latest_id = thread[0]['id'] if thread else 0
    read_count = sum(1 for m in thread if m['is_read'])
    rx_sig = 0
    if thread:
        ids = [m['id'] for m in thread]
        placeholders = ','.join('?' * len(ids))
        rows = get_db().execute(
            f"SELECT target_id, emoji FROM reactions "
            f"WHERE target_type = 'message' AND target_id IN ({placeholders}) "
            f"ORDER BY id ASC",
            ids,
        ).fetchall()
        if rows:
            blob = '|'.join(f'{r[0]}:{r[1]}' for r in rows)
            rx_sig = zlib.crc32(blob.encode('utf-8'))
    edit_sig = 0
    if thread:
        edits = '|'.join(
            f"{m['id']}:{m['edited_at']}:{m['content']}"
            for m in thread if m['edited_at']
        )
        if edits:
            edit_sig = zlib.crc32(edits.encode('utf-8'))
    return f'{len(thread)}-{latest_id}-{read_count}-{rx_sig}-{edit_sig}-{pinned_id or 0}'


@app.route('/messages')
def messages_inbox():
    """Страница мессенджера со списком диалогов."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    dialogs = _get_dialogs(get_db(), user['id'])
    return render_template('messages.html', dialogs=dialogs, partner=None, thread=[])


@app.route('/messages/<username>', methods=['GET', 'POST'])
def chat(username):
    """Переписка с <username>: отправка (с reply_to_id) + 204-поллинг."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    partner = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not partner:
        abort(404)
    if partner['id'] == user['id']:
        return redirect(url_for('messages_inbox'))

    is_chat_blocked = is_blocked(conn, user['id'], partner['id'])
    # Получатель мог ограничить круг лиц, которые могут писать ему ЛС.
    can_dm = privacy_allows(
        conn, user['id'], partner['id'], partner['privacy_dm'] or 'everyone')

    if request.method == 'POST':
        if is_chat_blocked or not can_dm:
            abort(403)
        content = request.form.get('content', '').strip()
        reply_to_id = request.form.get('reply_to_id', type=int)

        # Проверяем, что цитируемое сообщение принадлежит именно этому диалогу
        if reply_to_id:
            valid_reply = conn.execute('''
                SELECT id FROM messages
                WHERE id = ?
                  AND ((sender_id = ? AND receiver_id = ?)
                    OR (sender_id = ? AND receiver_id = ?))
            ''', (reply_to_id, user['id'], partner['id'], partner['id'], user['id'])).fetchone()
            if not valid_reply:
                reply_to_id = None

        if content and len(content) <= COMMENTS_MAX_LEN:
            conn.execute(
                'INSERT INTO messages (sender_id, receiver_id, content, reply_to_id, is_read, created_at) '
                'VALUES (?, ?, ?, ?, 0, ?)',
                (user['id'], partner['id'], content, reply_to_id,
                 datetime.now().isoformat(timespec='seconds'))
            )
            conn.commit()
        if request.headers.get('HX-Request'):
            thread = _get_thread(conn, user['id'], partner['id'])
            pinned_msg = _get_pinned_message(conn, user['id'], partner['id'])
            msg_reactions = _fetch_reactions_map(
                conn, 'message', [m['id'] for m in thread], user['id']
            )
            return render_template(
                '_messages_thread.html', partner=partner, thread=thread,
                msg_reactions=msg_reactions, pinned_msg=pinned_msg,
                is_chat_blocked=is_chat_blocked, oob_pin=True,
            )
        return redirect(url_for('chat', username=username))

    conn.execute(
        'UPDATE messages SET is_read = 1 '
        'WHERE sender_id = ? AND receiver_id = ? AND is_read = 0',
        (partner['id'], user['id'])
    )
    conn.commit()

    search_q = request.args.get('q', '').strip()
    thread = _get_thread(conn, user['id'], partner['id'], search_q=search_q)
    pinned_msg = _get_pinned_message(conn, user['id'], partner['id'])

    if request.args.get('partial') == '1':
        latest_id = thread[0]['id'] if thread else 0
        current_sig = _thread_sig(thread, pinned_msg['id'] if pinned_msg else 0)
        sig = request.args.get('sig')
        after = request.args.get('after', type=int)

        if sig is not None and sig == current_sig:
            return '', 204
        if sig is None and after is not None and latest_id == after:
            return '', 204
        msg_reactions = _fetch_reactions_map(
            conn, 'message', [m['id'] for m in thread], user['id']
        )
        return render_template(
            '_messages_thread.html', partner=partner, thread=thread,
            msg_reactions=msg_reactions, search_q=search_q,
            pinned_msg=pinned_msg, is_chat_blocked=is_chat_blocked,
            oob_pin=True,
        )

    dialogs = _get_dialogs(conn, user['id'])
    msg_reactions = _fetch_reactions_map(
        conn, 'message', [m['id'] for m in thread], user['id']
    )
    return render_template(
        'messages.html', dialogs=dialogs, partner=partner, thread=thread,
        is_chat_blocked=is_chat_blocked, can_dm=can_dm,
        msg_reactions=msg_reactions, search_q=search_q,
        pinned_msg=pinned_msg,
    )

@app.route('/messages/edit/<int:msg_id>', methods=['GET', 'POST'])
def edit_message(msg_id):
    """Inline-редактирование своего сообщения в диалоге (HTMX)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    msg = conn.execute(
        'SELECT * FROM messages WHERE id = ?', (msg_id,)
    ).fetchone()
    if not msg:
        abort(404)
    if msg['sender_id'] != user['id']:
        abort(403)
    if is_blocked(conn, msg['sender_id'], msg['receiver_id']):
        abort(403)

    if request.method == 'GET':
        if request.args.get('cancel') == '1':
            return render_template('_message_edit.html', msg=msg, cancel=True)
        return render_template('_message_edit.html', msg=msg, error=None)

    content = request.form.get('content', '').strip()
    error = None
    if not content:
        error = 'Сообщение не может быть пустым'
    elif len(content) > COMMENTS_MAX_LEN:
        error = f'Сообщение длиннее {COMMENTS_MAX_LEN} символов'

    partner = conn.execute(
        'SELECT * FROM users WHERE id = ?', (msg['receiver_id'],)
    ).fetchone()

    if error:
        if request.headers.get('HX-Request'):
            resp = Response(render_template(
                '_message_edit.html', msg=msg, content=content, error=error,
            ))
            resp.headers['HX-Retarget'] = f'#msg-body-{msg_id}'
            resp.headers['HX-Reswap'] = 'innerHTML'
            return resp
        return redirect(url_for('chat', username=partner['username']))

    conn.execute(
        'UPDATE messages SET content = ?, edited_at = ? WHERE id = ?',
        (content, datetime.now().isoformat(timespec='seconds'), msg_id),
    )
    conn.commit()

    if request.headers.get('HX-Request'):
        thread = _get_thread(conn, user['id'], partner['id'])
        pinned_msg = _get_pinned_message(conn, user['id'], partner['id'])
        msg_reactions = _fetch_reactions_map(
            conn, 'message', [m['id'] for m in thread], user['id']
        )
        return render_template(
            '_messages_thread.html', partner=partner, thread=thread,
            msg_reactions=msg_reactions, pinned_msg=pinned_msg,
            is_chat_blocked=False, oob_pin=True,
        )
    return redirect(url_for('chat', username=partner['username']))

@app.route('/messages/delete/<int:msg_id>', methods=['POST'])
def delete_message(msg_id):
    """Удаление своего сообщения из диалога (HTMX -> свежий тред)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    msg = conn.execute(
        'SELECT id, sender_id, receiver_id FROM messages WHERE id = ?',
        (msg_id,)
    ).fetchone()
    if not msg:
        abort(404)
    if msg['sender_id'] != user['id']:
        abort(403)

    partner = conn.execute(
        'SELECT * FROM users WHERE id = ?', (msg['receiver_id'],)
    ).fetchone()

    conn.execute('DELETE FROM pinned_messages WHERE message_id = ?', (msg_id,))
    conn.execute(
        'UPDATE messages SET reply_to_id = NULL WHERE reply_to_id = ?', (msg_id,)
    )
    conn.execute('DELETE FROM messages WHERE id = ?', (msg_id,))
    conn.execute(
        "DELETE FROM reactions WHERE target_type = 'message' AND target_id = ?",
        (msg_id,),
    )
    conn.commit()

    if request.headers.get('HX-Request'):
        thread = _get_thread(conn, user['id'], partner['id'])
        pinned_msg = _get_pinned_message(conn, user['id'], partner['id'])
        msg_reactions = _fetch_reactions_map(
            conn, 'message', [m['id'] for m in thread], user['id']
        )
        return render_template(
            '_messages_thread.html', partner=partner, thread=thread,
            msg_reactions=msg_reactions, pinned_msg=pinned_msg,
            is_chat_blocked=is_blocked(conn, user['id'], partner['id']),
            oob_pin=True,
        )
    return redirect(url_for('chat', username=partner['username']))


@app.route('/messages/pin/<int:msg_id>', methods=['POST'])
def pin_message(msg_id):
    """Закрепляет или открепляет сообщение в диалоге 1-на-1 (HTMX / PRG)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    msg = conn.execute(
        'SELECT id, sender_id, receiver_id FROM messages WHERE id = ?',
        (msg_id,),
    ).fetchone()
    if not msg:
        abort(404)
    if user['id'] not in (msg['sender_id'], msg['receiver_id']):
        abort(403)
    if is_blocked(conn, msg['sender_id'], msg['receiver_id']):
        abort(403)

    partner_id = (
        msg['receiver_id'] if msg['sender_id'] == user['id'] else msg['sender_id']
    )
    partner = conn.execute(
        'SELECT * FROM users WHERE id = ?', (partner_id,)
    ).fetchone()
    u_a, u_b = _dialog_pair(user['id'], partner_id)

    existing = conn.execute(
        'SELECT id, message_id FROM pinned_messages '
        'WHERE user_a_id = ? AND user_b_id = ?',
        (u_a, u_b),
    ).fetchone()

    now = datetime.now().isoformat(timespec='seconds')
    if existing and existing['message_id'] == msg_id:
        conn.execute('DELETE FROM pinned_messages WHERE id = ?', (existing['id'],))
    elif existing:
        conn.execute(
            'UPDATE pinned_messages '
            'SET message_id = ?, pinned_by_id = ?, pinned_at = ? '
            'WHERE id = ?',
            (msg_id, user['id'], now, existing['id']),
        )
    else:
        conn.execute(
            'INSERT INTO pinned_messages '
            '(user_a_id, user_b_id, message_id, pinned_by_id, pinned_at) '
            'VALUES (?, ?, ?, ?, ?)',
            (u_a, u_b, msg_id, user['id'], now),
        )
    conn.commit()

    if request.headers.get('HX-Request'):
        thread = _get_thread(conn, user['id'], partner_id)
        pinned_msg = _get_pinned_message(conn, user['id'], partner_id)
        msg_reactions = _fetch_reactions_map(
            conn, 'message', [m['id'] for m in thread], user['id']
        )
        return render_template(
            '_messages_thread.html', partner=partner, thread=thread,
            msg_reactions=msg_reactions, pinned_msg=pinned_msg,
            is_chat_blocked=False, oob_pin=True,
        )
    return redirect(url_for('chat', username=partner['username']))

# ---------------------------------------------------------------------------
# Авторизация
# ---------------------------------------------------------------------------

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
        session['session_version'] = user['session_version'] if 'session_version' in user.keys() else 0
        return redirect(url_for('feed'))

    return render_template('login.html')

def _issue_staff_token(conn, user_id, ttl_seconds=60):
    """Создаёт одноразовый токен входа в панель (в БД пишется только sha256)."""
    raw = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw.encode('utf-8')).hexdigest()
    now = datetime.now()
    expires = (now + timedelta(seconds=ttl_seconds)).isoformat(timespec='seconds')
    conn.execute(
        'INSERT INTO staff_tokens (token_hash, user_id, expires_at, created_at) '
        'VALUES (?, ?, ?, ?)',
        (token_hash, user_id, expires, now.isoformat(timespec='seconds')),
    )
    return raw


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
    session['session_version'] = int(user['session_version'] or 0) if 'session_version' in user.keys() else 0
    return redirect(url_for('moderation'))

@app.route('/logout', methods=['POST'])
def logout():
    """Выход — полностью очищаем сессию (user_id, csrf_token и пр.)."""
    session.clear()
    return redirect(url_for('feed'))


def _prepare_cli_staff_url(target_username, require_admin, port):
    """Проверяет пароль в терминале и возвращает одноразовую ссылку /staff?t=..."""
    conn = connect_db()
    user = conn.execute(
        'SELECT * FROM users WHERE username = ?', (target_username,)
    ).fetchone()
    if not user or not user['password_hash']:
        conn.close()
        print(f'Аккаунт @{target_username} не найден или не имеет пароля.', file=sys.stderr)
        sys.exit(1)

    allowed = is_admin(user) if require_admin else is_moderator(user)
    if not allowed:
        conn.close()
        print(f'У @{target_username} недостаточно прав.', file=sys.stderr)
        sys.exit(1)

    password = getpass.getpass(f'Пароль для @{target_username}: ')
    if not check_password_hash(user['password_hash'], password):
        conn.close()
        print('Неверный пароль.', file=sys.stderr)
        sys.exit(1)

    raw_token = _issue_staff_token(conn, user['id'], ttl_seconds=60)
    conn.commit()
    conn.close()
    return f'http://127.0.0.1:{port}/staff?t={raw_token}'


def _port_is_open(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        return s.connect_ex(('127.0.0.1', port)) == 0


if __name__ == '__main__':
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