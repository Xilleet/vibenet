"""Посты: создание, правка, удаление, закрепление, body-фрагмент,
комментарии, опросы (vote/unvote/close), фотогалерея (загрузка/удаление/
просмотрщик).

Хелперы _save_post_image / _fetch_polls_map / _delete_post_poll /
_render_poll_widget / _avatar_classes_for_shape / _notify живут в
app.helpers — они нужны и другим view-модулям.
"""

import os
from datetime import datetime

from flask import Response, abort, flash, redirect, render_template, request, url_for

from app import app
from app.config import COMMENTS_MAX_LEN, POST_TYPES
from app.helpers import (
    _delete_post_poll,
    _notify,
    _render_poll_widget,
    _save_post_image,
)
from app.security import current_user, is_blocked, is_blocked_by, is_moderator
from db import get_db


@app.route('/poll/<int:poll_id>/vote', methods=['POST'])
def poll_vote(poll_id):
    """Голосование в опросе (одиночное или множественное, HTMX)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    poll = conn.execute(
        'SELECT polls.*, posts.user_id AS post_user_id '
        'FROM polls JOIN posts ON posts.id = polls.post_id '
        'WHERE polls.id = ?',
        (poll_id,),
    ).fetchone()
    if not poll:
        abort(404)
    if is_blocked(conn, user['id'], poll['post_user_id']):
        abort(403)
    if poll['is_closed']:
        return _render_poll_widget(conn, poll, user['id'], error='Опрос уже завершён')

    chosen = request.form.getlist('option_id', type=int)
    if not chosen:
        return _render_poll_widget(conn, poll, user['id'], error='Выберите вариант')

    valid_ids = {
        r['id'] for r in conn.execute(
            'SELECT id FROM poll_options WHERE poll_id = ?', (poll_id,)
        ).fetchall()
    }
    if not set(chosen).issubset(valid_ids):
        abort(400)

    if not poll['multiple']:
        chosen = [chosen[0]]

    now = datetime.now().isoformat(timespec='seconds')
    conn.execute(
        'DELETE FROM poll_votes WHERE poll_id = ? AND user_id = ?',
        (poll_id, user['id']),
    )
    for oid in dict.fromkeys(chosen):
        conn.execute(
            'INSERT INTO poll_votes (poll_id, option_id, user_id, created_at) '
            'VALUES (?, ?, ?, ?)',
            (poll_id, oid, user['id'], now),
        )
    conn.commit()
    return _render_poll_widget(conn, poll, user['id'])


@app.route('/poll/<int:poll_id>/unvote', methods=['POST'])
def poll_unvote(poll_id):
    """Сбросить свой голос, чтобы переголосовать (если опрос не закрыт)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    poll = conn.execute(
        'SELECT polls.*, posts.user_id AS post_user_id '
        'FROM polls JOIN posts ON posts.id = polls.post_id '
        'WHERE polls.id = ?',
        (poll_id,),
    ).fetchone()
    if not poll:
        abort(404)
    if is_blocked(conn, user['id'], poll['post_user_id']):
        abort(403)
    if poll['is_closed']:
        return _render_poll_widget(conn, poll, user['id'], error='Опрос уже завершён')

    conn.execute(
        'DELETE FROM poll_votes WHERE poll_id = ? AND user_id = ?',
        (poll_id, user['id']),
    )
    conn.commit()
    return _render_poll_widget(conn, poll, user['id'])


@app.route('/poll/<int:poll_id>/close', methods=['POST'])
def poll_close(poll_id):
    """Завершить или возобновить опрос (только автор поста)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    poll = conn.execute(
        'SELECT polls.*, posts.user_id AS post_user_id '
        'FROM polls JOIN posts ON posts.id = polls.post_id '
        'WHERE polls.id = ?',
        (poll_id,),
    ).fetchone()
    if not poll:
        abort(404)
    if poll['post_user_id'] != user['id']:
        abort(403)

    new_closed = 0 if poll['is_closed'] else 1
    conn.execute(
        'UPDATE polls SET is_closed = ? WHERE id = ?', (new_closed, poll_id)
    )
    conn.commit()
    return _render_poll_widget(conn, poll, user['id'])


@app.route('/post', methods=['POST'])
def create_post():
    """Создаёт пост (текст, картинка или оба) из ленты или со своей стены."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    next_page = request.form.get('next')
    back_url = (
        url_for('profile', username=user['username'])
        if next_page == 'profile'
        else url_for('feed')
    )

    content = request.form.get('content', '').strip()
    file = request.files.get('image')
    image_path = None

    if file and file.filename:
        image_path, error = _save_post_image(file)
        if error:
            flash(error)
            return redirect(back_url)

    poll_question = request.form.get('poll_question', '').strip()[:200]
    poll_options = [
        o.strip()[:120] for o in request.form.getlist('poll_option') if o.strip()
    ][:6]
    if poll_question and len(poll_options) < 2:
        flash('Для опроса нужен вопрос и минимум 2 варианта ответа')
        return redirect(back_url)
    if not poll_question and poll_options:
        flash('Укажите вопрос опроса')
        return redirect(back_url)

    has_poll = bool(poll_question and len(poll_options) >= 2)
    if content or image_path or has_poll:
        conn = get_db()
        # Чекбокс «Разрешить комментарии». HTML-форма отправляет
        # 'on' когда чекбокс отмечен, и ничего когда снят. Сервер сводит к
        # 1/0: всё, что не пришло явно или не равно 'on'/'1'/'true' → 0.
        # Отключить комментарии минуя
        # форму можно только через БД, что эквивалентно admin-действию.
        raw = request.form.get('comments_enabled', '')
        comments_enabled = 1 if raw in ('on', '1', 'true', 'yes') else 0
        raw_type = request.form.get('post_type', '').strip()
        post_type = raw_type if raw_type in POST_TYPES else 'post'
        now = datetime.now().isoformat(timespec='seconds')
        cur = conn.execute(
            'INSERT INTO posts (user_id, content, image_path, created_at, '
            'comments_enabled, post_type) VALUES (?, ?, ?, ?, ?, ?)',
            (user['id'], content, image_path, now, comments_enabled, post_type)
        )
        if has_poll:
            multiple = 1 if request.form.get('poll_multiple') in ('on', '1', 'true', 'yes') else 0
            p_cur = conn.execute(
                'INSERT INTO polls (post_id, question, multiple, is_closed, created_at) '
                'VALUES (?, ?, ?, 0, ?)',
                (cur.lastrowid, poll_question, multiple, now),
            )
            for idx, label in enumerate(poll_options):
                conn.execute(
                    'INSERT INTO poll_options (poll_id, label, sort_order) '
                    'VALUES (?, ?, ?)',
                    (p_cur.lastrowid, label, idx),
                )
        conn.commit()
    return redirect(back_url)


@app.route('/post/<int:post_id>/body')
def post_body(post_id):
    """Возвращает обычное содержимое поста (при нажатии «Отмена» в редакторе)."""
    post = get_db().execute(
        'SELECT * FROM posts WHERE id = ?', (post_id,)
    ).fetchone()
    if not post:
        abort(404)
    return render_template('_post_body.html', post=post)


@app.route('/post/<int:post_id>/edit', methods=['GET', 'POST'])
def edit_post(post_id):
    """Inline-редактирование своего поста (HTMX)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    post = conn.execute(
        'SELECT * FROM posts WHERE id = ?', (post_id,)
    ).fetchone()
    if not post:
        abort(404)
    if post['user_id'] != user['id']:
        abort(403)

    if request.method == 'POST':
        content = request.form.get('content', '').strip()
        has_poll = conn.execute(
            'SELECT 1 FROM polls WHERE post_id = ?', (post_id,)
        ).fetchone() is not None
        if not content and not post['image_path'] and not has_poll:
            return render_template(
                '_post_edit.html', post=post, content=content,
                error='Пост без картинки не может быть пустым',
            )
        # SAFE-07: чекбокс «Разрешить комментарии» в inline-редакторе —
        # тот же control surface, что и текст. Сводим к 1/0 как в create_post.
        raw = request.form.get('comments_enabled', '')
        comments_enabled = 1 if raw in ('on', '1', 'true', 'yes') else 0
        raw_type = request.form.get('post_type', '').strip()
        post_type = raw_type if raw_type in POST_TYPES else (post['post_type'] or 'post')
        conn.execute(
            'UPDATE posts SET content = ?, comments_enabled = ?, post_type = ? '
            'WHERE id = ?',
            (content, comments_enabled, post_type, post_id),
        )
        conn.commit()
        post = conn.execute(
            'SELECT * FROM posts WHERE id = ?', (post_id,)
        ).fetchone()
        return render_template('_post_body.html', post=post)

    return render_template('_post_edit.html', post=post)


@app.route('/post/<int:post_id>/delete', methods=['POST'])
def delete_post(post_id):
    """Удаление своего поста: сначала лайки и комменты (FK!), потом пост и картинка."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    post = conn.execute(
        'SELECT * FROM posts WHERE id = ?', (post_id,)
    ).fetchone()
    if not post:
        abort(404)
    if post['user_id'] != user['id']:
        abort(403)

    # В likes и comments нет ON DELETE CASCADE, а PRAGMA foreign_keys = ON включён —
    # поэтому дочерние записи сносим явно до удаления самого поста.
    conn.execute('DELETE FROM likes WHERE post_id = ?', (post_id,))
    conn.execute(
        "DELETE FROM reactions WHERE target_type = 'post' AND target_id = ?",
        (post_id,),
    )
    conn.execute('DELETE FROM comments WHERE post_id = ?', (post_id,))
    conn.execute('DELETE FROM notifications WHERE post_id = ?', (post_id,))
    conn.execute('DELETE FROM collection_posts WHERE post_id = ?', (post_id,))
    conn.execute('DELETE FROM saved_posts WHERE post_id = ?', (post_id,))
    conn.execute('UPDATE users SET pinned_post_id = NULL WHERE pinned_post_id = ?',(post_id,))
    _delete_post_poll(conn, post_id)
    conn.execute('DELETE FROM posts WHERE id = ?', (post_id,))
    conn.commit()

    if post['image_path']:
        try:
            os.remove(os.path.join(app.static_folder, post['image_path']))
        except OSError:
            pass

    if request.headers.get('HX-Request'):
        return ''
    return redirect(url_for('feed'))


@app.route('/post/<int:post_id>/pin', methods=['POST'])
def pin_post(post_id):
    """Закрепляет или открепляет свой пост на стене своего профиля (PRG)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    post = conn.execute(
        'SELECT id, user_id FROM posts WHERE id = ?', (post_id,)
    ).fetchone()
    if not post:
        abort(404)
    if post['user_id'] != user['id']:
        abort(403)

    new_pinned = None if user['pinned_post_id'] == post_id else post_id
    conn.execute(
        'UPDATE users SET pinned_post_id = ? WHERE id = ?',
        (new_pinned, user['id'])
    )
    conn.commit()
    return redirect(url_for('profile', username=user['username']))


@app.route('/post/<int:post_id>/comments', methods=['GET', 'POST'])
def post_comments(post_id):
    """Комментарии поста: GET отдаёт ветку (или свёрнутую пилюлю), POST добавляет.

    Виджет комментариев — самозаменяемый, по схеме кнопки лайка. У него
    два состояния, и оба рендерит сервер:

      * свёрнуто   — пилюля «Комментарии · N» (_comments_toggle.html);
      * развёрнуто — эта ветка (_post_comments.html): шапка со «свернуть»,
        список и форма.

    Клиент лишь меняет СОДЕРЖИМОЕ контейнера #comments-<id>
    (hx-swap="innerHTML settle:150ms"), а сам контейнер из DOM не
    удаляется никогда: развернул — получил ветку; свернул
    (?state=collapsed) — снова пилюлю, зато со свежим счётчиком из базы;
    отправил форму — свежую ветку с новым комментарием.

    Раньше «свернуть» делал hx-swap="delete": контейнер исчезал из DOM,
    и развернуть ветку повторно уже не получалось — цели у hx-target
    больше не было.

    Комментарии идут от старых к новым (ASC), как в ВК: читать ветку
    сверху вниз естественно."""
    conn = get_db()
    post = conn.execute(
        'SELECT id, user_id, comments_enabled, is_hidden FROM posts WHERE id = ?',
        (post_id,),
    ).fetchone()
    if not post:
        abort(404)
    if post['is_hidden'] and not is_moderator(current_user()):
        abort(404)

    # Свёрнутое состояние: та же пилюля, что рендерится в ленте/на стене,
    # только со свежим счётчиком из базы (ровно один COUNT).
    if request.method == 'GET' and request.args.get('state') == 'collapsed':
        comment_count = conn.execute(
            'SELECT COUNT(*) FROM comments WHERE post_id = ?', (post_id,)
        ).fetchone()[0]
        return render_template(
            '_comments_toggle.html',
            post={'id': post_id, 'comment_count': comment_count,
                  'comments_enabled': post['comments_enabled']},
        )

    error = None
    if request.method == 'POST':
        user = current_user()
        if not user:
            # Анониму форма не показывается (ссылка на /login),
            # но и прямой запрос не должен падать:
            return redirect(url_for('login'))
        if is_blocked(conn, user['id'], post['user_id']):
            abort(403)

        # Eсли автор выключил комментарии, сервер не вставляет
        # новый — даже при crafted POST без формы. Возвращаем ветку с
        # ошибкой (как при превышении длины), чтобы HTMX-свайп показал
        # причину. Существующие комментарии остаются видимыми ниже.
        if not post['comments_enabled']:
            error = 'Автор отключил комментарии к этому посту'
        else:
            content = request.form.get('content', '').strip()
            if len(content) > COMMENTS_MAX_LEN:
                error = f'Комментарий слишком длинный (максимум {COMMENTS_MAX_LEN} символов)'
            elif content:
                conn.execute(
                    'INSERT INTO comments (user_id, post_id, content, created_at) '
                    'VALUES (?, ?, ?, ?)',
                    (user['id'], post_id, content,
                     datetime.now().isoformat(timespec='seconds'))
                )
                _notify(conn, post['user_id'], user['id'], 'comment', post_id)
                conn.commit()
            # пустой content молча пропускается — как и в create_post

    comments = conn.execute('''
        SELECT comments.*, users.username, users.full_name, users.avatar_path
        FROM comments
        JOIN users ON comments.user_id = users.id
        WHERE comments.post_id = ?
        ORDER BY comments.created_at ASC, comments.id ASC
    ''', (post_id,)).fetchall()

    return render_template(
        '_post_comments.html', post_id=post_id,
        post_owner_id=post['user_id'], comments=comments, error=error,
        comments_enabled=post['comments_enabled'],
    )


@app.route('/comment/<int:comment_id>/delete', methods=['POST'])
def delete_comment(comment_id):
    """Удалить комментарий может его автор или владелец поста (HTMX)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    comment = conn.execute(
        'SELECT id, user_id, post_id FROM comments WHERE id = ?',
        (comment_id,)
    ).fetchone()
    if not comment:
        abort(404)

    post = conn.execute(
        'SELECT id, user_id, comments_enabled FROM posts WHERE id = ?',
        (comment['post_id'],)
    ).fetchone()
    if user['id'] not in (comment['user_id'], post['user_id']):
        abort(403)

    conn.execute('DELETE FROM comments WHERE id = ?', (comment_id,))
    conn.commit()

    comments = conn.execute('''
        SELECT comments.*, users.username, users.full_name, users.avatar_path
        FROM comments
        JOIN users ON comments.user_id = users.id
        WHERE comments.post_id = ?
        ORDER BY comments.created_at ASC, comments.id ASC
    ''', (post['id'],)).fetchall()

    return render_template(
        '_post_comments.html', post_id=post['id'],
        post_owner_id=post['user_id'], comments=comments, error=None,
        comments_enabled=post['comments_enabled'],
    )


@app.route('/profile/<username>/photos')
def photos_list(username):
    """Страница фотогалереи пользователя (все фото: и из постов, и отдельные)."""
    conn = get_db()
    p_user = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not p_user:
        abort(404)

    me = current_user()
    viewer_id = me['id'] if me else 0
    is_owner = bool(me and me['id'] == p_user['id'])
    am_blocking = is_blocked_by(conn, viewer_id, p_user['id'])
    is_blocking_me = is_blocked_by(conn, p_user['id'], viewer_id)

    if am_blocking or is_blocking_me:
        photos = []
    else:
        photos = conn.execute('''
            SELECT id, image_path, created_at
            FROM posts
            WHERE user_id = ? AND is_hidden = 0 AND image_path IS NOT NULL AND image_path != ''
            ORDER BY id DESC
        ''', (p_user['id'],)).fetchall()

    return render_template(
        'photos.html',
        p_user=p_user,
        photos=photos,
        is_owner=is_owner,
        am_blocking=am_blocking,
        is_blocking_me=is_blocking_me,
    )


@app.route('/profile/<username>/photo', methods=['POST'])
def upload_photo(username):
    """Загрузка отдельного фото в галерею (in_feed = 0: не засоряет ленту и стену)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))
    if user['username'] != username:
        abort(403)

    conn = get_db()
    profile = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not profile:
        abort(404)

    is_htmx = bool(request.headers.get('HX-Request'))
    from_page = request.args.get('from_page', 'profile')

    def _error_response(msg):
        if is_htmx:
            resp = Response(
                f'<div id="upload-photo-error" hx-swap-oob="innerHTML">'
                f'<p class="text-xs text-red-600">{msg}</p></div>'
            )
            resp.headers['HX-Reswap'] = 'none'
            resp.headers['X-Upload-Error'] = '1'
            return resp
        flash(msg)
        return redirect(url_for('profile', username=username))

    file = request.files.get('image') or request.files.get('photo')
    if not file or not file.filename:
        return _error_response('Файл не выбран')

    image_path, error = _save_post_image(file)
    if error:
        return _error_response(error)

    caption = request.form.get('caption', '').strip()[:500]
    conn.execute(
        'INSERT INTO posts (user_id, content, image_path, created_at, in_feed) '
        'VALUES (?, ?, ?, ?, 0)',
        (profile['id'], caption, image_path,
         datetime.now().isoformat(timespec='seconds'))
    )
    conn.commit()

    if is_htmx:
        # plural_filter зарегистрирован как Jinja-фильтр на app — берём
        # через jinja_env, чтобы не тянуть app.filters в импорт (это бы
        # создало цикл, т.к. app.filters импортирует app, который
        # косвенно импортирует views_posts).
        plural_filter = app.jinja_env.filters['plural']
        if from_page == 'gallery':
            photos = conn.execute('''
                SELECT id, image_path, created_at
                FROM posts
                WHERE user_id = ? AND is_hidden = 0 AND image_path IS NOT NULL AND image_path != ''
                ORDER BY id DESC
            ''', (profile['id'],)).fetchall()
            word = plural_filter(len(photos), 'фотография', 'фотографии', 'фотографий')
            gallery_html = render_template('_photos_gallery.html', photos=photos)
            return (
                f'{gallery_html}'
                f'<p id="photos-page-count" hx-swap-oob="outerHTML" '
                f'class="text-xs text-gray-500 mt-0.5">{len(photos)} {word}</p>'
            )

        photos_count = conn.execute('''
            SELECT COUNT(*) FROM posts
            WHERE user_id = ? AND is_hidden = 0 AND image_path IS NOT NULL AND image_path != ''
        ''', (profile['id'],)).fetchone()[0]
        recent_photos = conn.execute('''
            SELECT id, image_path, created_at
            FROM posts
            WHERE user_id = ? AND is_hidden = 0 AND image_path IS NOT NULL AND image_path != ''
            ORDER BY id DESC
            LIMIT 8
        ''', (profile['id'],)).fetchall()
        return render_template(
            '_profile_photos.html',
            user=profile,
            recent_photos=recent_photos,
            photos_count=photos_count,
            is_blocking_me=False,
            am_blocking=False,
        )

    return redirect(url_for('profile', username=username))


@app.route('/post/<int:post_id>/delete-photo', methods=['POST'])
def delete_photo(post_id):
    """Удаляет фото из поста (HTMX, HX-Redirect -> профиль).

    Логика мягче, чем «снести пост»: если у поста есть текст — снимаем
    только картинку (текст остаётся, фото уходит из ленты); если пост
    состоял только из фото — удаляем пост целиком (пустой пост не нужен).
    Дочерние лайки/комментарии сносим явно: FK без CASCADE, как в delete_post."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    post = conn.execute(
        'SELECT id, user_id, content, image_path FROM posts WHERE id = ?',
        (post_id,)
    ).fetchone()
    if not post:
        abort(404)
    if post['user_id'] != user['id']:
        abort(403)
    if not post['image_path']:
        abort(404)

    try:
        os.remove(os.path.join(app.static_folder, post['image_path']))
    except OSError:
        pass

    if post['content'] and post['content'].strip():
        # Пост осмысленный (есть текст) — оставляем, убираем только картинку.
        conn.execute(
            'UPDATE posts SET image_path = NULL WHERE id = ?', (post_id,)
        )
    else:
        # Пост — только фото: удаляем целиком, как delete_post (FK!).
        conn.execute('DELETE FROM likes WHERE post_id = ?', (post_id,))
        conn.execute(
        "DELETE FROM reactions WHERE target_type = 'post' AND target_id = ?",
        (post_id,),
        )
        conn.execute('DELETE FROM comments WHERE post_id = ?', (post_id,))
        conn.execute('DELETE FROM notifications WHERE post_id = ?', (post_id,))
        conn.execute('DELETE FROM collection_posts WHERE post_id = ?', (post_id,))
        conn.execute('DELETE FROM saved_posts WHERE post_id = ?', (post_id,))
        conn.execute(
            'UPDATE users SET pinned_post_id = NULL WHERE pinned_post_id = ?',
            (post_id,)
        )
        _delete_post_poll(conn, post_id)
        conn.execute('DELETE FROM posts WHERE id = ?', (post_id,))
    conn.commit()

    # HX-Redirect: htmx сделает полную навигацию на профиль — модалка
    # просмотрщика закроется вместе с перезагрузкой, сетка фото обновится.
    resp = Response('', status=200)
    resp.headers['HX-Redirect'] = url_for(
        'profile', username=user['username']
    )
    return resp


@app.route('/post/<int:post_id>/viewer')
def post_viewer(post_id):
    """Фрагмент модального окна-просмотрщика фото (HTMX -> #global-viewer-content).

    Листание «как в старом ВК»: prev/next — это соседние по времени фото-посты
    ТОГО ЖЕ автора. Одним запросом вытягиваем весь ряд ID фото-постов автора
    (от новых к старым), находим в нём текущий и берём соседей слева/справа.

    Пост без картинки сюда попасть не должен (кнопки фотоленты ведут только
    на фото-посты), но если URL подтянули вручную — отдаём дружелюбный
    фрагмент, а не роняем шаблон на url_for('static', filename=None).

    post_id передаётся в шаблон явно: _post_comments.html строит ссылки вида
    /post/<post_id>/comments, и без этой переменной рендер падает с
    UndefinedError (старая версия роута не передавала её — главный баг,
    из-за которого просмотрщик «сломался»)."""
    viewer_id = current_user()['id'] if current_user() else 0
    conn = get_db()

    post = conn.execute('''
        SELECT posts.*, users.username, users.full_name, users.avatar_path,
               (SELECT COUNT(*) FROM likes WHERE likes.post_id = posts.id) AS like_count,
               (SELECT COUNT(*) FROM comments WHERE comments.post_id = posts.id) AS comment_count,
               EXISTS (SELECT 1 FROM likes WHERE likes.post_id = posts.id AND likes.user_id = ?) AS liked
        FROM posts
        JOIN users ON posts.user_id = users.id
        WHERE posts.id = ?
    ''', (viewer_id, post_id)).fetchone()

    if not post or not post['image_path']:
        return ('<div class="p-10 text-center text-white/80 bg-black/85 rounded-2xl">'
                'Фото не найдено или было удалено.</div>')
    if is_blocked(conn, viewer_id, post['user_id']):
        abort(403)
    if post['is_hidden'] and not is_moderator(current_user()):
        return ('<div class="p-10 text-center text-white/80 bg-black/85 rounded-2xl">'
                'Фото не найдено или было удалено.</div>')

    # Фотолента автора: только посты с картинкой, от новых к старым.
    ids = [r['id'] for r in conn.execute('''
        SELECT id FROM posts
        WHERE user_id = ? AND is_hidden = 0 AND image_path IS NOT NULL AND image_path != ''
        ORDER BY id DESC
    ''', (post['user_id'],)).fetchall()]
    idx = ids.index(post_id) if post_id in ids else 0
    prev_post_id = ids[idx - 1] if idx - 1 >= 0 else None      # новее (слева)
    next_post_id = ids[idx + 1] if idx + 1 < len(ids) else None  # старше (справа)

    comments = conn.execute('''
        SELECT comments.*, users.username, users.full_name, users.avatar_path
        FROM comments
        JOIN users ON comments.user_id = users.id
        WHERE comments.post_id = ?
        ORDER BY comments.created_at ASC, comments.id ASC
    ''', (post_id,)).fetchall()

    return render_template(
        '_post_viewer.html', post=post, post_id=post_id,
        comments=comments, post_owner_id=post['user_id'],
        prev_post_id=prev_post_id, next_post_id=next_post_id,
        photos_total=len(ids), photo_index=idx,
    )
