"""Левое меню: контекст-процессоры (current_user/счётчики/CSRF) и тихий
эндпоинт /nav-poll для поллинга бейджей.

Контекст-процессоры — это функции, чей возвращённый dict Jinja подмешивает
в контекст КАЖДОГО шаблона. Здесь два таких:

  inject_current_user — current_user(), счётчики входящих заявок/непрочитанных
                        уведомлений и сообщений, флаги is_moderator/is_admin,
                        реакция-эмодзи и POST_TYPES — для отрисовки меню и
                        бейджей во всех шаблонах сразу;
  inject_csrf         — делает доступным {{ csrf_token() }} в POST-формах.

/nav-poll — тихий poll-эндпоинт: браузер раз в N секунд спрашивает «изменились
ли счётчики?»; если сигнатура та же — 204 без перерисовки, иначе свежий
фрагмент _nav_poll.html.
"""

from flask import render_template, request, session

from app import app
from app.config import POST_TYPES, REACTION_EMOJIS
from app.security import current_user, is_admin, is_moderator
from db import get_db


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
    Сам токен генерируется в before_request (см. csrf_protect в app.security)."""
    return {'csrf_token': lambda: session.get('csrf_token', '')}
