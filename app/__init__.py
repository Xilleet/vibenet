"""VibeNet — Flask-приложение, разрезанное на подмодули.

Этот пакет заменил бывший монолитный app.py (4775 строк). Структура:

  app/__init__.py        — точка входа: создаёт Flask, настраивает
                           (secret_key, cookies, ProxyFix, MAX_CONTENT_LENGTH,
                           teardown_appcontext), импортирует все подмодули в
                           порядке, исключающем циклы, и реэкспортирует
                           символов, на которые опираются внешние импортёры
                           (test_vibenet.py: app, is_admin, is_moderator,
                           is_muted_by, _issue_staff_token);
  app/__main__.py        — CLI-блок (бывший `if __name__ == '__main__'`):
                           argparse, run_migrations, setup_logging, app.run();
                           запуск: `python -m app` (или `python run.py`);
  app/config.py          — константы и _enforce_production_secret_key;
  app/security.py        — current_user, роли, блокировки, дружба, приватность,
                           csrf_protect и require_auth (как функции — без
                           декоратора, регистрируются из middleware);
  app/helpers.py         — общие хелперы, используемые несколькими view-модулями;
  app/filters.py         — Jinja-фильтры;
  app/middleware.py      — before/after_request + errorhandler, в историческом
                           порядке (log_request_start → rate_limit_protect →
                           csrf_protect → require_auth → update_presence);
  app/nav.py             — контекст-процессоры и /nav-poll;
  app/views_auth.py      — register / login / logout / staff;
  app/views_feed.py      — /, /search, /post/<id>, /notifications;
  app/views_posts.py     — /post (CRUD), /poll/*, /post/<id>/comments,
                           /profile/<u>/photos, /post/<id>/viewer;
  app/views_reactions.py — /post/<id>/like, /react/*, /post/<id>/save, /saved,
                           /collections*;
  app/views_profile.py   — /profile/<u>, /profile/<u>/{edit,status,detail,link,
                           avatar,cover}, /settings/{privacy,sessions}*;
  app/views_friends.py   — /friend/*, /friends/<u>, /block/<u>, /mute/<u>,
                           /settings/mutes, /report;
  app/views_moderation.py — /moderation*;
  app/views_messages.py  — /messages*.

Порядок импортов ниже выстроен так, чтобы:

  1. app (Flask-инстанс) создавался первым — все подмодули делают
     `from app import app` и регистрируют маршруты/хуки на нём;
  2. сначала config (нет зависимостей), затем security (нужен только
     db и config), helpers (нужен security + app), filters/middleware/nav
     (регистрируют фильтры/хуки/context-процессоры);
  3. view-модули импортируются последними — они только регистрируют
     @app.route и зависят от security/helpers, но не друг от друга.

Так циклов нет: зависимости однонаправленные (config ← security ← helpers
← {filters, middleware, nav, views_*}).

НИ В КОЕМ СЛУЧАЕ НЕ МЕНЯТЬ ПОРЯДОК ИМПОРТОВ!!!

"""

import os

from flask import Flask
from PIL import Image
from werkzeug.middleware.proxy_fix import ProxyFix

# Защита от PIL decompression-bomb (DoS): крошечный файл, распаковывающийся
# в гигантский растр во время img.load()/thumbnail(). 25 МП достаточно для
# любой разумной фотографии — больше отбивается DecompressionBombError.
Image.MAX_IMAGE_PIXELS = 25_000_000

from db import close_db

# Константы. Импортируем до создания Flask — это просто данные.
from app.config import DEFAULT_DEV_SECRET_KEY
from app.config import _enforce_production_secret_key as _config_enforce_production_secret_key


# Flask ищет templates/ и static/ относительно root_path инстанса. В
# монолитном app.py root_path был каталог проекта (там же лежал app.py).
# После переезда в пакет app/ root_path по умолчанию стал бы app/, а
# шаблоны и статики лежат ВНЕ пакета — на один уровень выше. Поэтому
# явно поднимаем root_path в каталог проекта (parent of app/).
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

app = Flask(
    __name__,
    root_path=_PROJECT_ROOT,
    template_folder=os.path.join(_PROJECT_ROOT, 'templates'),
    static_folder=os.path.join(_PROJECT_ROOT, 'static'),
)

# SECRET_KEY подписывает сессионные cookies (в т.ч. CSRF-токен внутри сессии).
# Сначала читаем переменную окружения SECRET_KEY, иначе — dev-значение.
# Для прода: python -c "import secrets; print(secrets.token_hex(32))"
app.secret_key = os.environ.get('SECRET_KEY', DEFAULT_DEV_SECRET_KEY)

# Fail-fast (security): в production refuse to start с деволтным SECRET_KEY.


def _enforce_production_secret_key(env=os.environ):
    """Обёртка над app.config._enforce_production_secret_key(app, env),
    сохраняющая ИСХОДНУЮ сигнатуру монолитного app.py: `env` — единственный
    аргумент, app.secret_key читается из модульного app.

    Тесты зовут `app._enforce_production_secret_key({'VIBENET_ENV': ...})`
    и ожидают RuntimeError/молчание в зависимости от secret_key + env.
    Без этой обёртки миграция в пакет app/ сломала бы тест."""
    _config_enforce_production_secret_key(app, env)


# Fail-fast вызывается сразу после настройки app.secret_key — то же
# поведение, что в монолите: импорт app = проверка secret_key.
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
# см. logging_config.setup_logging и блок в app/__main__.py.
# Причина: module-level setup_logging открывал бы vibenet.log даже при
# импорте app под pytest, оставляя пустой файл в репо. Для прода wsgi-точка
# входа (Waitress/Gunicorn) должна сама вызвать logging_config.setup_logging(app).


# ---------------------------------------------------------------------------
# Импорт подмодулей в порядке, исключающем циклы.
# ---------------------------------------------------------------------------

# Уровень 1: security — чистые хелперы (current_user/роли/блокировки/дружба/
# приватность/csrf/require_auth). Импортируем ПЕРВЫМ, потому что helpers и
# middleware зависят от него. Сам security.py делает `from app import app`,
# но к этому моменту app уже определён выше — частично инициализированный
# пакет годится для чтения атрибута app.
from app import security  # noqa: E402,F401

# Уровень 2: helpers — общие хелперы для view-модулей. Зависит от app + security.
from app import helpers  # noqa: E402,F401

# Уровень 3: filters — Jinja-фильтры (регистрируются на app через декоратор).
from app import filters  # noqa: E402,F401

# Уровень 4: middleware — before/after_request + errorhandler. Здесь же
# регистрируются csrf_protect и require_auth (импортом из app.security),
# чтобы сохранить исторический порядок хуков.
from app import middleware  # noqa: E402,F401

# Уровень 5: nav — контекст-процессоры и /nav-poll.
from app import nav  # noqa: E402,F401

# Уровень 6: view-модули. Импорт сам регистрирует @app.route.
from app import views_auth  # noqa: E402,F401
from app import views_feed  # noqa: E402,F401
from app import views_posts  # noqa: E402,F401
from app import views_reactions  # noqa: E402,F401
from app import views_profile  # noqa: E402,F401
from app import views_friends  # noqa: E402,F401
from app import views_moderation  # noqa: E402,F401
from app import views_messages  # noqa: E402,F401


# ---------------------------------------------------------------------------
# Реэкспорт публичного API — для обратной совместимости с test_vibenet.py,
# который делает `from app import app, is_admin, is_moderator, is_muted_by,
# _issue_staff_token`. Названия оставлены как в монолите.
# ---------------------------------------------------------------------------
from app.security import (  # noqa: E402,F401
    current_user,
    is_admin,
    is_blocked,
    is_blocked_by,
    is_moderator,
    is_muted_by,
    friendship_state,
    privacy_allows,
)
from app.helpers import _issue_staff_token  # noqa: E402,F401


__all__ = [
    'app',
    # Реэкспорт хелперов security (нужны тестам `from app import ...`).
    'current_user', 'is_admin', 'is_moderator', 'is_blocked', 'is_blocked_by',
    'is_muted_by', 'friendship_state', 'privacy_allows',
    '_issue_staff_token',
]
