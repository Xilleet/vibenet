"""Профиль пользователя: просмотр, редактирование (имя, bio, статус,
«подробная информация», ссылки), настройки приватности и сессий,
загрузка/удаление аватара и обложки.

Эндпоинты:
  GET  /profile/<username>                  — стена с постами (постранично);
  GET  /profile/<username>/edit             — форма (имя, bio);
  POST /profile/<username>/edit             — сохранить (PRG);
  GET/POST /profile/<username>/status       — inline HTMX-редактор статуса;
  GET/POST /profile/<username>/detail/<field> — inline-редактор «Подробной информации»;
  GET/POST /profile/<username>/link/<field>  — inline-редактор ссылок (website/tg/vk);
  POST /profile/<username>/avatar           — загрузка аватара (HTMX);
  POST /profile/<username>/cover            — загрузка обложки (HTMX);
  POST /profile/<username>/cover/delete     — убрать обложку (HTMX);
  GET/POST /settings/privacy                — настройки приватности (ЛС, друзья);
  GET  /settings/sessions                   — страница «выйти на всех устройствах»;
  POST /settings/sessions/revoke-all        — инкремент session_version.
"""

import os
import re
import secrets
from datetime import datetime

from flask import (
    abort,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from PIL import Image, ImageOps, UnidentifiedImageError

from app import app
from app.config import (
    ALLOWED_AVATAR_EXTS,
    BIO_MAX_LEN,
    COVER_HEIGHT,
    COVER_WIDTH,
    FULL_NAME_MAX_LEN,
    MAX_AVATAR_BYTES,
    MAX_COVER_BYTES,
    POSTS_PER_PAGE,
    PRIVACY_FIELDS,
    PRIVACY_OPTIONS,
)
from app.helpers import (
    _avatar_classes_for_shape,
    _fetch_polls_map,
    _fetch_reactions_map,
)
from app.security import (
    current_user,
    friendship_state,
    is_blocked_by,
    is_muted_by,
)
from db import get_db

# Редактируемые поля блока «Подробная информация». Ключ field
# прошит в этом словаре, поэтому подстановка {field} в SQL ниже безопасна —
# пользовательский ввод туда не попадает, только значения из whitelist.
PROFILE_DETAIL_FIELDS = {
    'birthday': {'label': 'День рождения', 'max_len': 10, 'input_type': 'date'},
    'city':     {'label': 'Город',         'max_len': 60, 'input_type': 'text'},
}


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
    profile_row = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not profile_row:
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
            (full_name, bio, profile_row['id'])
        )
        conn.commit()
        return redirect(url_for('profile', username=username))

    return render_template(
        'profile_edit.html', username=username,
        full_name=profile_row['full_name'], bio=profile_row['bio'],
    )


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


@app.route('/profile/<username>/avatar', methods=['POST'])
def upload_avatar(username):
    """Загрузка аватара с выбором формы (круг / сквиркл / портрет 3:4) и миниатюры."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))
    if user['username'] != username:
        abort(403)

    conn = get_db()
    p_user = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not p_user:
        abort(404)

    error = None
    file = request.files.get('avatar')
    thumb_file = request.files.get('avatar_thumb')
    avatar_shape = request.form.get('avatar_shape', p_user['avatar_shape'] or 'squircle')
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
                    for old_path in (p_user['avatar_path'], p_user['avatar_thumb_path']):
                        if old_path:
                            try:
                                os.remove(os.path.join(app.static_folder, old_path))
                            except OSError:
                                pass

                    new_avatar_path = f'uploads/avatars/{main_name}'
                    new_thumb_path = f'uploads/avatars/{thumb_name}' if thumb_name else None

                    conn.execute(
                        'UPDATE users SET avatar_path = ?, avatar_thumb_path = ?, avatar_shape = ? WHERE id = ?',
                        (new_avatar_path, new_thumb_path, avatar_shape, p_user['id'])
                    )
                    conn.commit()

    p_user = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()

    av_classes = _avatar_classes_for_shape(p_user['avatar_shape'] or 'squircle')
    return render_template(
        '_avatar.html',
        av_user=p_user,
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
    p_user = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not p_user:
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

                    if p_user['cover_path']:
                        try:
                            os.remove(os.path.join(app.static_folder,
                                                   p_user['cover_path']))
                        except OSError:
                            pass

                    conn.execute(
                        'UPDATE users SET cover_path = ? WHERE id = ?',
                        (f'uploads/covers/{name}', p_user['id'])
                    )
                    conn.commit()

    p_user = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    return render_template(
        '_profile_cover.html', user=p_user, cover_error=cover_error
    )


@app.route('/profile/<username>/cover/delete', methods=['POST'])
def delete_cover(username):
    """Убирает обложку профиля обратно к стандартному градиенту."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))
    if user['username'] != username:
        abort(403)

    conn = get_db()
    p_user = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not p_user:
        abort(404)

    if p_user['cover_path']:
        try:
            os.remove(os.path.join(app.static_folder, p_user['cover_path']))
        except OSError:
            pass
        conn.execute(
            'UPDATE users SET cover_path = NULL WHERE id = ?', (p_user['id'],)
        )
        conn.commit()

    p_user = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    return render_template('_profile_cover.html', user=p_user)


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
