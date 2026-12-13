"""Жизенный цикл запроса: before_request / after_request / errorhandler.

Хуки регистрируются в ИСТОРИЧЕСКОМ порядке (тот же, что был в монолитном
app.py):

  before_request:
    1. log_request_start    — метка старта (для duration в access-логе);
    2. rate_limit_protect    — 429 на brute-force/spam РАНЬШЕ, чем CSRF-проверка,
                               чтобы считать ВСЕ попытки, даже без валидного токена;
    3. csrf_protect          — из app.security (импортируется, не определяется здесь);
    4. require_auth          — из app.security;
    5. update_presence       — heartbeat online-статуса, только для залогиненных.

  after_request:
    log_request_end          — access-лог + security-лог на 4xx;
    set_security_headers     — X-Content-Type-Options, X-Frame-Options, HSTS;
    rate_limit_cleanup       — сбор протухших бакетов limiter'а.

  errorhandler(500):
    log_server_error          — лог с traceback + 500-я страница.

Порядок after_request менее критичен (все проходят), но сохранён как в
оригинале ради идентичных логов.
"""

import time
from datetime import datetime

from flask import Response, g, request, session

from app import app
from app.config import PRESENCE_WRITE_INTERVAL
from app.security import csrf_protect, require_auth
from db import get_db
from logging_config import (
    log_access as log_access_event,
)
from logging_config import (
    log_error as log_error_event,
)
from logging_config import (
    log_security,
    security_label_for_status,
)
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


@app.before_request
def log_request_start():
    """Ставит метку старта запроса в flask.g — после_request считает длительность.

    Зарегистрирован ПЕРВЫМ среди before_request: даже если последующий
    before_request (rate_limit_protect) вернёт ответ и прервёт цепочку,
    метка уже стоит, и after_request сможет посчитать duration. Без этого
    отвергнутые rate-limit'ом запросы логировались бы с duration='- '."""
    g.req_start = time.monotonic()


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


# csrf_protect и require_auth — из app.security. Регистрируем их здесь,
# чтобы сохранить исторический порядок before_request (rate_limit →
# csrf → require_auth → update_presence).
app.before_request(csrf_protect)
app.before_request(require_auth)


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
        return
    now = datetime.now()
    last_hb = session.get('last_heartbeat')
    if last_hb:
        try:
            if (now - datetime.fromisoformat(last_hb)).total_seconds() < PRESENCE_WRITE_INTERVAL:
                return
        except ValueError:
            pass  # битая строка в сессии — просто перезапишем
    stamp = now.isoformat(timespec='seconds')
    conn = get_db()
    conn.execute(
        'UPDATE users SET last_seen_at = ? WHERE id = ?', (stamp, uid)
    )
    conn.commit()
    session['last_heartbeat'] = stamp
    return


@app.after_request
def log_request_end(response):
    """Access-лог на каждый запрос + security-лог для 400/403/429.

    /static/ не логируем — шум от ассетов заглушит полезные записи.

    Security-лог реализован централизованно по статусу, а не россыпью
    хуков в каждом роуте: abort(403) разбросан по ~15 местам в проекте,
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


@app.after_request
def rate_limit_cleanup(response):
    """Подчищает протухшие бакеты limiter'а, чтобы in-memory store не рос
    бесконечно. Дёшев и безопасен для не-лимитируемых запросов тоже."""
    rl_cleanup()
    return response


@app.errorhandler(500)
def log_server_error(exc):
    """Логирует необработанное исключение с traceback, затем отдаёт 500.

    В debug-режиме (app.run(debug=True)) и при TESTING Flask НЕ преобразует
    исключения в 500 — вмешивается дебаггер/прокидывается наружу, и этот
    хук не срабатывает. В проде (debug=False) — срабатывает на каждой 5xx."""
    log_error_event(exc)
    return Response('Внутренняя ошибка сервера.', status=500)


# Пустая экспорт-переменная — чтобы модуль было удобно импортировать
# через `from app.middleware import *` без побочных эффектов, и
# pyflakes не считал current_user/require_auth «неиспользуемым импортом».
__all__ = [
    'log_request_end',
    'log_request_start',
    'log_server_error',
    'rate_limit_cleanup',
    'rate_limit_protect',
    'set_security_headers',
    'update_presence',
]
