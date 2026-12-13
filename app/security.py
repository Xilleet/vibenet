"""Контекст пользователя и доступ: роли, блокировки, mute, дружба,
приватность, CSRF и требование авторизации.

Все функции здесь — чистые хелперы, которые либо читают flask.g/session,
либо дёргают базу. Сами по себе они НЕ регистрируются как before_request:
регистрацию делает app.middleware, чтобы сохранить исторический порядок
хуков (log_request_start → rate_limit_protect → csrf_protect →
require_auth → update_presence).

Зависимости: только db, flask и app.config. Никаких view-модулей —
это нижний слой стека, на который опираются все остальные.
"""

import secrets

from flask import g, redirect, request, session, url_for

from app.config import PUBLIC_ENDPOINTS
from db import get_db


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
            db_ver = int(user['session_version'] or 0) if 'session_version' in user.keys() else 0  # noqa: SIM118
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

    Дружба хранится одной строкой (миграция 007), направление строки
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


def csrf_protect():
    """Защита от Cross-Site Request Forgery (синхронизатор-токен):

      1. При любом заходе генерируем случайный токен и кладём в сессию
         (cookie подписана SECRET_KEY — подделать токен нельзя).
      2. Каждая POST-форма несёт этот токен в скрытом поле.
      3. Любой POST без совпадающего токена отбивается кодом 400.

    Чужой сайт не может прочитать токен из cookie жертвы (same-origin),
    поэтому собрать валидную форму от чужого имени не может.
    compare_digest сравнивает за постоянное время — защита от timing-атак.

    Регистрируется как before_request из app.middleware — НЕ здесь."""
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)

    if request.method == 'POST':
        sent = request.form.get('csrf_token', '')
        stored = session.get('csrf_token', '')
        if not stored or not secrets.compare_digest(stored, sent):
            from flask import abort
            abort(400, description='CSRF: неверный или отсутствующий токен')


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
    но и не возвращается на случайный защищённый URL.

    Регистрируется как before_request из app.middleware — НЕ здесь."""
    if request.endpoint in PUBLIC_ENDPOINTS:
        return None
    if current_user() is not None:
        return None
    return redirect(url_for('login'))
