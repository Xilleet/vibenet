"""Общие хелперы, которые нужны сразу нескольким view-модулям.

Здесь живут:
  * _save_post_image   — загрузка картинки поста (views_posts + views_profile);
  * _avatar_classes_for_shape — CSS-классы аватара-карточки (views_profile);
  * _fetch_reactions_map — сводка реакций для списка постов/сообщений
                          (views_feed, views_posts, views_reactions, views_messages);
  * _fetch_polls_map / _delete_post_poll / _render_poll_widget — опросы
                          (views_feed, views_posts);
  * _like_pattern       — безопасный шаблон LIKE ... ESCAPE '!'
                          (views_feed, views_messages);
  * _notify             — запись уведомления (views_reactions, views_posts, views_friends);
  * _extract_recent_tags — популярные хештеги для ленты (views_feed);
  * _issue_staff_token / _prepare_cli_staff_url / _port_is_open — staff-вход
                          (views_auth + app/__main__).

Зависимости: app (Flask — для static_folder в _save_post_image),
app.config, app.security. Никаких view-модулей.
"""

import hashlib
import os
import re
import secrets
import socket
import sys
from datetime import datetime, timedelta

from flask import render_template
from PIL import Image, ImageOps, UnidentifiedImageError

from app import app
from app.config import (
    ALLOWED_AVATAR_EXTS,
    MAX_POST_IMAGE_BYTES,
    POST_IMAGE_MAX_SIDE,
    REACTION_EMOJIS,
)
from app.security import is_admin, is_moderator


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


def _like_pattern(q):
    """Готовит безопасный шаблон для LIKE ... ESCAPE '!'."""
    q_esc = (
        q.lower()
        .replace('!', '!!')
        .replace('%', '!%')
        .replace('_', '!_')
    )
    return f'%{q_esc}%'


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


def _prepare_cli_staff_url(target_username, require_admin, port):
    """Проверяет пароль в терминале и возвращает одноразовую ссылку /staff?t=...

    Используется из app/__main__.py при запуске с --admin / --moderator:
    CLI спрашивает пароль, вбивает staff_tokens и печатает URL для браузера."""
    import getpass

    from werkzeug.security import check_password_hash

    from db import connect_db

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
    """Быстрая проверка, занят ли порт (используется CLI-блоком в __main__)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        return s.connect_ex(('127.0.0.1', port)) == 0
