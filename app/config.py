"""Глобальные настройки и константы VibeNet.

В этом модуле — только «плоские» данные и пороги: размеры страниц,
списки эмодзи/типов постов, whitelist-ы никнеймов и паролей, лимиты
загрузок, настройки приватности. Никаких импортов Flask, db или
ratelimit: модуль должен быть безопасно импортируем с любого уровня
стека (в т.ч. из app/__init__.py ещё до создания Flask-инстанса).

Логика «fail-fast на деволтном SECRET_KEY» тоже живёт здесь —
_enforce_production_secret_key(app, env) вызывается из app/__init__.py
сразу после настройки app.secret_key.
"""

import os

# Деволтный SECRET_KEY — ТОЛЬКО для локальной разработки. В production
# обязан быть переопределён через переменную окружения SECRET_KEY
# (см. _enforce_production_secret_key ниже).
DEFAULT_DEV_SECRET_KEY = 'vibenet-dev-secret-change-this-in-production'


def _enforce_production_secret_key(app, env=os.environ):
    """Fail-fast (security): в production refuse to start с деволтным SECRET_KEY.

    Иначе ключ известен атакующему → он куёт сессионные cookies (user_id, CSRF)
    и получает account takeover без пароля. Вызывается при импорте модуля
    app/__init__.py — срабатывает и под gunicorn, и под `python -m app`."""
    if env.get('VIBENET_ENV') == 'production' and app.secret_key == DEFAULT_DEV_SECRET_KEY:
        raise RuntimeError(
            'VIBENET_ENV=production, но SECRET_KEY не задан (или равен dev-умолчанию). '
            'Сгенерируйте: python -c "import secrets; print(secrets.token_hex(32))" '
            'и передайте через переменную окружения SECRET_KEY.'
        )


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

# Online-статус: пользователь считается «в сети», если его
# last_seen_at свежее ONLINE_THRESHOLD_SEC секунд. Heartbeat (update_presence)
# пишет last_seen_at не чаще PRESENCE_WRITE_INTERVAL — иначе каждое
# HTMX-поллинг-сообщений плодило бы записи в users.
ONLINE_THRESHOLD_SEC = 300      # 5 минут
PRESENCE_WRITE_INTERVAL = 60    # троттлинг записи heartbeat'а
