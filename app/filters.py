"""Шаблонные фильтры Jinja2 для VibeNet.

Импорт этого модуля регистрирует все фильтры на app через декоратор
@app.template_filter. Поэтому импортировать app.filters можно только
ПОСЛЕ того, как app/__init__.py создал Flask-инстанс и настроил его.

Фильтры:
  format_content   — превращает #хештеги и веб-ссылки в кликабельные элементы;
  plural           — русская плюрализация (1 друг / 2 друга / 5 друзей);
  short_dt         — «сегодня в 17:06» / «8 дек в 17:06»;
  chat_day         — «Сегодня» / «Вчера» / «5 дек»;
  ru_date          — «9 декабря 1990» (для дня рождения);
  is_online        — True, если last_seen_at свежее ONLINE_THRESHOLD_SEC;
  highlight        — подсвечивает совпадение поиска в тексте сообщения;
  thread_sig       — единая сигнатура диалога для 204-поллинга.
"""

import html
import re
import zlib
from datetime import datetime

from flask import url_for
from markupsafe import Markup

from app import app
from app.config import ONLINE_THRESHOLD_SEC
from db import get_db

MONTHS_RU = (
    '', 'янв', 'фев', 'мар', 'апр', 'май', 'июн',
    'июл', 'авг', 'сен', 'окт', 'ноя', 'дек',
)

# Полные названия месяцев в родительном падеже — для поля «День рождения»
# («9 декабря 1990»), где краткая форма «9 дек» смотрелась бы суховато.
MONTHS_RU_FULL = (
    '', 'января', 'февраля', 'марта', 'апреля', 'мая', 'июня',
    'июля', 'августа', 'сентября', 'октября', 'ноября', 'декабря',
)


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
