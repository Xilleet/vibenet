"""
In-memory rate limiting для VibeNet.

Зачем:
  Защищает auth-эндпоинты от brute-force паролей (/login) и спама аккаунтов
  (/register), а write-эндпоинты — от спама контентом и flood-лайков
  (/post, /post/<id>/comments, /post/<id>/like, загрузки аватара/обложки).

Как:
  Fixed-window counters. Для каждого (группа, ключ, окно) храним счётчик
  запросов и стартовое время окна. Первый запрос в окне открывает его со
  счётчиком 1; каждый следующий в пределах окна инкрементирует счётчик;
  при превышении лимита запрос отбивается 429. Окно сбрасывается, когда с
  его старта прошло больше window секунд.

  Запрос считается разрешённым, только если он ОДНОВРЕМЕННО укладывается
  во все окна своей группы: auth_login имеет короткое окно (5/60с — ловит
  всплеск) и длинное (20/300с — ловит медленный перебор).

  Хранилище — процессная память (dict + threading.Lock). Соответствует
  текущему однопроцессному dev-стеку VibeNet (Flask app.run + SQLite).
  При рестарте процесса счётчики обнуляются — это приемлемо: лимит
  защищает от краткосрочных атак, а не ведёт долгую историю. При переходе
  на несколько воркеров хранилище нужно вынести в Redis/БД.

  Ключ — IP клиента (request.remote_addr). За NAT один IP на много людей,
  поэтому лимиты выбраны с запасом (сбалансированный профиль).

Отключение:
  app.config['RATE_LIMITING_ENABLED'] = False — например, в тестах,
  которые намеренно делают много запросов к одному эндпоинту и не должны
  упираться в лимит. По умолчанию (ключ отсутствует) — включён.
"""

import threading
import time

# Лимиты по группам: имя -> список (max_count, window_seconds).
# Несколько окон на группу работают как логическое И: запрос проходит,
# только если укладывается в КАЖДОЕ окно.
LIMITS = {
    # Короткое окно ловит всплеск (5 попыток входа за минуту),
    # длинное — медленный перебор (не больше 20 за 5 минут).
    'auth_login': [(5, 60), (20, 300)],
    # Регистрация: 3 аккаунта в минуту с одного IP — хватает одному
    # человеку, мало спам-боту.
    'auth_register': [(3, 60)],
    # Write-действия: 10 за минуту. Покрывает посты, комменты, лайки,
    # загрузки аватара/обложки и дружбу — всё, чем можно зафлудить ленту.
    'write': [(10, 60)],
    # Личные сообщения: 20 в минуту. Позволяет активный живой диалог,
    # но полностью останавливает скриптовую спам-рассылку по пользователям.
    'messages': [(20, 60)],
}

# Сопоставление имени view-функции Flask -> группа лимита.
# request.endpoint отдаёт именно имя функции, что надёжнее парсинга path:
# не путает /post/123/edit (не лимитируется) с /post (лимитируется)
# и не ломается на динамических сегментах /post/123/comments.
ENDPOINT_GROUPS = {
    'login': 'auth_login',
    'staff_login': 'auth_login',
    'register': 'auth_register',
    'create_post': 'write',
    'post_comments': 'write',
    'toggle_like': 'write',
    'react_toggle': 'write',
    'poll_vote': 'write',
    'poll_unvote': 'write',
    'poll_close': 'write',
    'collection_create': 'write',
    'collection_delete': 'write',
    'toggle_post_collection': 'write',
    'upload_avatar': 'write',
    'upload_cover': 'write',
    'friend_toggle': 'write',
    'friend_accept': 'write',
    'friend_decline': 'write',
    'toggle_block': 'write',
    'profile_status': 'write',
    'profile_detail': 'write',
    'profile_link': 'write',
    'upload_photo': 'write',
    'toggle_mute': 'write',
    'chat': 'messages',
    'edit_message': 'messages',
    'pin_message': 'messages',
    'report': 'write',
}

_lock = threading.Lock()
# store: (group, key, window_seconds) -> [count, window_start_monotonic]
_store = {}


def _now():
    """monotonic-время — не зависит от перевода системных часов."""
    return time.monotonic()


def check(group, key):
    """Проверяет, разрешён ли запрос, и инкрементирует счётчики если да.

    Возвращает кортеж (allowed: bool, retry_after: int).
    retry_after — сколько секунд подождать до сброса ближайшего
    заблокировавшего окна (для HTTP-заголовка Retry-After); 0, если
    запрос разрешён.

    Потокобезопасно: всё под одним Lock. Fixed-window не требует сложной
    синхронизации — окно стартует атомарно вместе с первым счётчиком."""
    limits = LIMITS.get(group)
    if not limits:
        return True, 0

    now = _now()
    retry_after = 0

    with _lock:
        # Первый проход — проверка всех окон. Считаем retry_after как
        # максимум по всем окнам, где превышен лимит.
        for max_count, window in limits:
            bucket = _store.get((group, key, window))
            if bucket is None:
                continue  # новое окно — точно пройдёт
            count, started = bucket
            elapsed = now - started
            if elapsed >= window:
                continue  # окно протухло — при инкременте будет сброшено
            if count >= max_count:
                wait = int(window - elapsed) + 1  # +1 — округление вверх
                retry_after = max(retry_after, wait)

        if retry_after:
            # Хотя бы одно окно превышено — запрос не пропускаем.
            # ВАЖНО: счётчики не трогаем, иначе отвергнутые запросы
            # сами себя продлевали бы, блокируя пользователя навсегда.
            return False, retry_after

        # Второй проход — все окна прошли, инкрементируем.
        for max_count, window in limits:
            bkey = (group, key, window)
            bucket = _store.get(bkey)
            if bucket is None:
                _store[bkey] = [1, now]
            else:
                count, started = bucket
                if now - started >= window:
                    _store[bkey] = [1, now]  # протухло — новое окно
                else:
                    _store[bkey][0] = count + 1

        return True, 0


def group_for_endpoint(endpoint):
    """Имя группы по имени view-функции Flask, или None если эндпоинт
    не лимитируется (большинство GET и прочие POST вне списка)."""
    return ENDPOINT_GROUPS.get(endpoint)


def reset():
    """Очищает все счётчики. Тесты вызывают между сценариями, чтобы
    один тест не влиял на другой."""
    with _lock:
        _store.clear()


def cleanup():
    """Удаляет протухшие бакеты, чтобы in-memory store не рос бесконечно.

    Вызывается из after_request после каждого запроса. Дёшев: один проход
    по dict, выкидывает только записи, чьё окно давно истекло. На типичной
    нагрузке в store десятки-сотни записей, не тысячи."""
    now = _now()
    with _lock:
        dead = [
            key for key, bucket in _store.items()
            if now - bucket[1] >= key[2]  # key[2] == window
        ]
        for key in dead:
            del _store[key]


def is_enabled():
    """Уважает app.config['RATE_LIMITING_ENABLED']. По умолчанию — True."""
    from flask import current_app
    try:
        return current_app.config.get('RATE_LIMITING_ENABLED', True)
    except RuntimeError:
        # Вне request-контекста (например, прямой вызов check из скрипта)
        # считаем, что лимит включён.
        return True
