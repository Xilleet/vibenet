"""
Логирование для VibeNet (plain text, stdout + rotating-файл).

Три класса событий:
  access   — каждый запрос: метод, путь, статус, IP, длительность (INFO).
  security — 429 rate-limit, 400 (CSRF/bad request), 403 forbidden,
             неудачный вход (WARNING).
  error    — необработанные исключения и 5xx (ERROR + traceback).

Вывод: stdout + RotatingFileHandler (vibenet.log, 10 МБ × 5 файлов, utf-8).
Уровень по умолчанию INFO.

Чувствительные данные:
  Тела запросов, пароли, CSRF-токены, сессии в лог НЕ пишутся. access-лог
  содержит только method/path/status/IP/duration; путь может включать
  username (/profile/ivan) — это не секрет; query-string НЕ пишется, чтобы
  случайно не залогировать токен из ссылки. security-запись о неудачном
  входе содержит только username, не пароль.

Тесты:
  setup_logging идемпотентна — повторный вызов снимает и закрывает старые
  хендлеры. В тест-фикстуре ставят LOG_TO_STDOUT=False, LOG_TO_FILE=False
  и вызывают setup_logging(app) снова: у логгера не остаётся хендлеров,
  propagate=True, и pytest caplog ловит записи через root.
"""

import logging
import logging.handlers
import os
import sys

from flask import request

LOGGER_NAME = 'vibenet'

# Один формат для всех хендлеров: дата, уровень, IP клиента, сообщение.
# IP почти в каждой записи привязана к клиенту, поэтому выносим её в сам
# формат, а не протаскиваем extra на каждый вызов.
_FORMAT = '%(asctime)s %(levelname)-7s %(ip)s %(message)s'
_DATEFMT = '%Y-%m-%d %H:%M:%S'


class _IpFilter(logging.Filter):
    """Подмешивает record.ip = IP клиента, чтобы %(ip)s в формате не падал
    с KeyError для записей без extra={'ip': ...}.

    IP берётся из request.remote_addr; вне request-контекста (прямой вызов
    хелпера из скрипта) подставляется '-', а не взрывается RuntimeError."""
    def filter(self, record):
        if not hasattr(record, 'ip'):
            try:
                record.ip = request.remote_addr or '-'
            except RuntimeError:
                record.ip = '-'
        return True


def get_logger():
    """Логгер приложения. Все хелперы логируют через него."""
    return logging.getLogger(LOGGER_NAME)


def setup_logging(app):
    """Конфигурирует logger 'vibenet': stdout + rotating-файл.

    Параметры через app.config (все с дефолтами):
      LOG_LEVEL         'INFO'
      LOG_TO_STDOUT     True
      LOG_TO_FILE       True
      LOG_FILE          путь (дефолт: vibenet.log рядом с приложением)
      LOG_FILE_BYTES    10 * 1024 * 1024  (10 МБ)
      LOG_FILE_BACKUPS  5

    Идемпотентна: повторный вызов снимает и ЗАКРЫВАЕТ старые хендлеры
    (важно для тест-фикстуры, которая перенастраивает логгер под caplog,
    и чтобы RotatingFileHandler не держал открытый файл между запусками).

    propagate=True: записи доходят до root, где их ловит pytest caplog.
    В проде у root нет хендлеров (Flask настраивает только 'flask'-логгер),
    поэтому дублирования не возникает."""
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(app.config.get('LOG_LEVEL', 'INFO'))
    logger.propagate = True

    # Снимаем и закрываем старые хендлеры — функция безопасна для
    # повторного вызова (тест-фикстура вызывает её после выставления
    # LOG_TO_*=False, чтобы переключиться на caplog).
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
    for flt in list(logger.filters):
        logger.removeFilter(flt)

    formatter = logging.Formatter(_FORMAT, _DATEFMT)
    ip_filter = _IpFilter()
    logger.addFilter(ip_filter)

    if app.config.get('LOG_TO_STDOUT', True):
        stream = logging.StreamHandler(sys.stdout)
        stream.setFormatter(formatter)
        stream.addFilter(ip_filter)
        logger.addHandler(stream)

    if app.config.get('LOG_TO_FILE', True):
        path = app.config.get(
            'LOG_FILE',
            os.path.join(os.path.dirname(os.path.abspath(__file__)), 'vibenet.log'),
        )
        # Папку создаём заранее: RotatingFileHandler падает на открытии,
        # если директории не существует.
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        file_handler = logging.handlers.RotatingFileHandler(
            path,
            maxBytes=app.config.get('LOG_FILE_BYTES', 10 * 1024 * 1024),
            backupCount=app.config.get('LOG_FILE_BACKUPS', 5),
            encoding='utf-8',
        )
        file_handler.setFormatter(formatter)
        file_handler.addFilter(ip_filter)
        logger.addHandler(file_handler)

    return logger


# ---------------------------------------------------------------------------
# Хелперы для классов событий
# ---------------------------------------------------------------------------

def log_access(method, path, status, duration_ms):
    """Access-запись на каждый запрос (INFO).

    Формат сообщения: 'GET / 200 12ms' — IP подставляет _IpFilter из формата."""
    get_logger().info('%s %s %d %sms', method, path, status, duration_ms)


def log_security(message, **extra):
    """Security-событие (WARNING): rate-limit, CSRF, forbidden, неудачный вход.

    extra попадают в сообщение как 'key=value' — для username и подобного.
    Пароли сюда передавать запрещено проектным правилом; вызов controls это."""
    parts = [message]
    for key, value in extra.items():
        parts.append(f'{key}={value}')
    get_logger().warning(' '.join(parts))


# Метка статуса → человекочитаемый ярлык для security-записи в after_request.
# 400 здесь — «возможно CSRF»: в VibeNet единственный источник 400 на POST —
# csrf_protect; прочие 400 в роутах почти не встречаются, поэтому метка
# уместна и не вводит в заблуждение.
_STATUS_SECURITY_LABELS = {
    400: 'bad request (possible CSRF)',
    403: 'forbidden',
    429: 'rate limited',
}


def security_label_for_status(status):
    """Ярлык security-события по HTTP-статусу, или None если статус не
    security-значимый (200, 302, 404, 500 — не здесь)."""
    return _STATUS_SECURITY_LABELS.get(status)


def log_error(exc):
    """Необработанное исключение (ERROR) с traceback.

    exc_info=True заставляет logging приложить traceback к записи —
    для 5xx это главное, ради чего лог включают."""
    get_logger().error('unhandled exception: %s', exc, exc_info=True)
