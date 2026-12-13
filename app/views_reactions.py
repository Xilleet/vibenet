"""Реакции (❤️/😂/🔥/...), лайки (legacy), закладки и коллекции.

Эндпоинты:
  POST /post/<id>/like                          — совместимый со старым URL
                                                   лайк, дёргает reactions через ❤️;
  POST /react/<target_type>/<target_id>         — единый роут реакций
                                                   (target_type ∈ post/message);
  GET  /react/<target_type>/<target_id>/users   — список пользователей,
                                                   поставивших реакции (HTMX -> модалка);
  POST /post/<id>/save                          — сохранить/убрать из закладок (HTMX);
  GET  /saved                                   — страница сохранённых с фильтром
                                                   по коллекциям;
  POST /collections                             — создать коллекцию;
  POST /collections/<id>/delete                 — удалить коллекцию (посты остаются в «Все»);
  GET  /post/<id>/collections                   — фрагмент меню коллекций (HTMX);
  POST /post/<id>/collection/<col_id>/toggle     — добавить/убрать пост из коллекции.
"""

from datetime import datetime

from flask import abort, flash, redirect, render_template, request, url_for

from app import app
from app.config import POSTS_PER_PAGE, REACTION_EMOJIS
from app.helpers import _fetch_polls_map, _fetch_reactions_map, _notify
from app.security import current_user, is_blocked
from db import get_db


def _toggle_reaction(conn, user_id, target_type, target_id, emoji):
    """Ставит, переключает или снимает реакцию. Возвращает True, если реакция активна."""
    existing = conn.execute(
        'SELECT id, emoji FROM reactions '
        'WHERE user_id = ? AND target_type = ? AND target_id = ?',
        (user_id, target_type, target_id),
    ).fetchone()

    now = datetime.now().isoformat(timespec='seconds')
    if existing and existing['emoji'] == emoji:
        conn.execute('DELETE FROM reactions WHERE id = ?', (existing['id'],))
        return False
    if existing:
        conn.execute(
            'UPDATE reactions SET emoji = ?, created_at = ? WHERE id = ?',
            (emoji, now, existing['id']),
        )
        return True

    conn.execute(
        'INSERT INTO reactions (user_id, target_type, target_id, emoji, created_at) '
        'VALUES (?, ?, ?, ?, ?)',
        (user_id, target_type, target_id, emoji, now),
    )
    return True


@app.route('/post/<int:post_id>/like', methods=['POST'])
def toggle_like(post_id):
    """Совместимость со старым URL лайка: ставит/снимает ❤️ через таблицу reactions."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    post = conn.execute(
        'SELECT id, user_id FROM posts WHERE id = ?', (post_id,)
    ).fetchone()
    if not post:
        abort(404)
    if is_blocked(conn, user['id'], post['user_id']):
        abort(403)

    active = _toggle_reaction(conn, user['id'], 'post', post_id, '❤️')
    if active:
        _notify(conn, post['user_id'], user['id'], 'like', post_id)
    conn.commit()

    rx = _fetch_reactions_map(conn, 'post', [post_id], user['id'])[post_id]
    return render_template(
        '_reactions_bar.html',
        target_type='post', target_id=post_id, rx=rx, just_reacted=active,
    )


@app.route('/react/<target_type>/<int:target_id>', methods=['POST'])
def react_toggle(target_type, target_id):
    """Единый роут постановки/переключения/снятия реакции (посты и сообщения)."""
    if target_type not in ('post', 'message'):
        abort(404)
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    emoji = request.form.get('emoji', '').strip()
    if emoji not in REACTION_EMOJIS:
        abort(400)

    conn = get_db()
    if target_type == 'post':
        post = conn.execute(
            'SELECT id, user_id FROM posts WHERE id = ?', (target_id,)
        ).fetchone()
        if not post:
            abort(404)
        if is_blocked(conn, user['id'], post['user_id']):
            abort(403)
        active = _toggle_reaction(conn, user['id'], 'post', target_id, emoji)
        if active:
            _notify(conn, post['user_id'], user['id'], 'like', target_id)
    else:
        msg = conn.execute(
            'SELECT id, sender_id, receiver_id FROM messages WHERE id = ?',
            (target_id,),
        ).fetchone()
        if not msg:
            abort(404)
        if user['id'] not in (msg['sender_id'], msg['receiver_id']):
            abort(403)
        if is_blocked(conn, msg['sender_id'], msg['receiver_id']):
            abort(403)
        active = _toggle_reaction(conn, user['id'], 'message', target_id, emoji)

    conn.commit()
    rx = _fetch_reactions_map(conn, target_type, [target_id], user['id'])[target_id]
    align_right = (
        target_type == 'message' and msg['sender_id'] == user['id']
    )
    return render_template(
        '_reactions_bar.html',
        target_type=target_type, target_id=target_id, rx=rx,
        just_reacted=active, compact=(target_type == 'message'),
        align_right=align_right,
    )


@app.route('/react/<target_type>/<int:target_id>/users')
def react_users(target_type, target_id):
    """Список пользователей, поставивших реакции на пост или сообщение (HTMX -> модалка)."""
    if target_type not in ('post', 'message'):
        abort(404)
    user = current_user()
    viewer_id = user['id'] if user else 0

    conn = get_db()
    if target_type == 'post':
        post = conn.execute(
            'SELECT id, user_id FROM posts WHERE id = ?', (target_id,)
        ).fetchone()
        if not post:
            abort(404)
        if is_blocked(conn, viewer_id, post['user_id']):
            abort(403)
    else:
        msg = conn.execute(
            'SELECT id, sender_id, receiver_id FROM messages WHERE id = ?',
            (target_id,),
        ).fetchone()
        if not msg:
            abort(404)
        if viewer_id not in (msg['sender_id'], msg['receiver_id']):
            abort(403)

    rx = _fetch_reactions_map(conn, target_type, [target_id], viewer_id)[target_id]
    return render_template(
        '_reactions_users.html', target_type=target_type, target_id=target_id, rx=rx,
    )


@app.route('/post/<int:post_id>/save', methods=['POST'])
def toggle_save(post_id):
    """Сохраняет или убирает пост из закладок (HTMX -> _save_button.html)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    post = conn.execute(
        'SELECT id, user_id FROM posts WHERE id = ?', (post_id,)
    ).fetchone()
    if not post:
        abort(404)
    if is_blocked(conn, user['id'], post['user_id']):
        abort(403)

    already_saved = conn.execute(
        'SELECT 1 FROM saved_posts WHERE post_id = ? AND user_id = ?',
        (post_id, user['id'])
    ).fetchone()

    if already_saved:
        conn.execute('''
            DELETE FROM collection_posts
            WHERE post_id = ? AND collection_id IN (
                SELECT id FROM collections WHERE user_id = ?
            )
        ''', (post_id, user['id']))
        conn.execute(
            'DELETE FROM saved_posts WHERE post_id = ? AND user_id = ?',
            (post_id, user['id'])
        )
        conn.commit()
        if request.args.get('from_saved') == '1':
            total = conn.execute(
                'SELECT COUNT(*) FROM saved_posts WHERE user_id = ?', (user['id'],)
            ).fetchone()[0]
            plural_filter = app.jinja_env.filters['plural']
            word = plural_filter(total, 'запись', 'записи', 'записей')
            return (
                f'<p id="saved-count" hx-swap-oob="outerHTML" '
                f'class="text-xs text-gray-500 mt-0.5">{total} {word} в закладках</p>'
            )
    else:
        conn.execute(
            'INSERT INTO saved_posts (user_id, post_id, created_at) VALUES (?, ?, ?)',
            (user['id'], post_id, datetime.now().isoformat(timespec='seconds'))
        )
        conn.commit()

    row = conn.execute('''
        SELECT posts.id,
               EXISTS (
                   SELECT 1 FROM saved_posts
                   WHERE saved_posts.post_id = posts.id AND saved_posts.user_id = ?
               ) AS saved
        FROM posts WHERE posts.id = ?
    ''', (user['id'], post_id)).fetchone()
    return render_template('_save_button.html', post=row)


@app.route('/saved')
def saved_posts_list():
    """Страница сохранённых публикаций с фильтрацией по коллекциям (папкам)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    current_col_id = request.args.get('collection', type=int)

    # Список коллекций пользователя со счётчиками постов в каждой
    collections = conn.execute('''
        SELECT c.*,
               (SELECT COUNT(*) FROM collection_posts cp
                JOIN posts p ON p.id = cp.post_id
                WHERE cp.collection_id = c.id AND p.is_hidden = 0) AS posts_count
        FROM collections c
        WHERE c.user_id = ?
        ORDER BY c.id ASC
    ''', (user['id'],)).fetchall()

    active_collection = None
    if current_col_id:
        active_collection = next(
            (c for c in collections if c['id'] == current_col_id), None
        )
        if not active_collection:
            current_col_id = None

    page = request.args.get('page', 1, type=int) or 1
    page = max(page, 1)

    block_clause = '''
        AND posts.user_id NOT IN (
            SELECT blocked_id FROM user_blocks WHERE blocker_id = ?
            UNION
            SELECT blocker_id FROM user_blocks WHERE blocked_id = ?
        )
    '''

    if current_col_id:
        count_sql = f'''
            SELECT COUNT(*) FROM collection_posts cp
            JOIN posts ON posts.id = cp.post_id
            WHERE cp.collection_id = ? AND posts.is_hidden = 0 {block_clause}
        '''
        total = conn.execute(
            count_sql, (current_col_id, user['id'], user['id'])
        ).fetchone()[0]

        total_pages = max(1, (total + POSTS_PER_PAGE - 1) // POSTS_PER_PAGE)
        page = min(page, total_pages)
        offset = (page - 1) * POSTS_PER_PAGE

        posts_sql = f'''
            SELECT posts.*, users.username, users.full_name, users.avatar_path,
                   (SELECT COUNT(*) FROM likes WHERE likes.post_id = posts.id) AS like_count,
                   (SELECT COUNT(*) FROM comments WHERE comments.post_id = posts.id) AS comment_count,
                   EXISTS (
                       SELECT 1 FROM likes
                       WHERE likes.post_id = posts.id AND likes.user_id = ?
                   ) AS liked,
                   1 AS saved
            FROM collection_posts cp
            JOIN posts ON posts.id = cp.post_id
            JOIN users ON posts.user_id = users.id
            WHERE cp.collection_id = ? AND posts.is_hidden = 0 {block_clause}
            ORDER BY cp.id DESC
            LIMIT ? OFFSET ?
        '''
        params = (
            user['id'], current_col_id, user['id'], user['id'],
            POSTS_PER_PAGE, offset,
        )
    else:
        count_sql = f'''
            SELECT COUNT(*) FROM saved_posts
            JOIN posts ON saved_posts.post_id = posts.id
            WHERE saved_posts.user_id = ? AND posts.is_hidden = 0 {block_clause}
        '''
        total = conn.execute(count_sql, (user['id'], user['id'], user['id'])).fetchone()[0]

        total_pages = max(1, (total + POSTS_PER_PAGE - 1) // POSTS_PER_PAGE)
        page = min(page, total_pages)
        offset = (page - 1) * POSTS_PER_PAGE

        posts_sql = f'''
            SELECT posts.*, users.username, users.full_name, users.avatar_path,
                   (SELECT COUNT(*) FROM likes WHERE likes.post_id = posts.id) AS like_count,
                   (SELECT COUNT(*) FROM comments WHERE comments.post_id = posts.id) AS comment_count,
                   EXISTS (
                       SELECT 1 FROM likes
                       WHERE likes.post_id = posts.id AND likes.user_id = ?
                   ) AS liked,
                   1 AS saved
            FROM saved_posts
            JOIN posts ON saved_posts.post_id = posts.id
            JOIN users ON posts.user_id = users.id
            WHERE saved_posts.user_id = ? AND posts.is_hidden = 0 {block_clause}
            ORDER BY saved_posts.id DESC
            LIMIT ? OFFSET ?
        '''
        params = (
            user['id'], user['id'], user['id'], user['id'],
            POSTS_PER_PAGE, offset,
        )

    posts = conn.execute(posts_sql, params).fetchall()

    # Общий счётчик всех закладок (для плашки «Все»)
    all_saved_total = conn.execute(f'''
        SELECT COUNT(*) FROM saved_posts
        JOIN posts ON saved_posts.post_id = posts.id
        WHERE saved_posts.user_id = ? AND posts.is_hidden = 0 {block_clause}
    ''', (user['id'], user['id'], user['id'])).fetchone()[0]

    reactions_map = _fetch_reactions_map(
        conn, 'post', [p['id'] for p in posts], user['id']
    )
    polls_map = _fetch_polls_map(conn, [p['id'] for p in posts], user['id'])

    return render_template(
        'saved.html',
        posts=posts,
        page=page,
        total_pages=total_pages,
        total=total,
        all_saved_total=all_saved_total,
        on_saved_page=True,
        reactions_map=reactions_map,
        polls_map=polls_map,
        collections=collections,
        active_collection=active_collection,
    )


@app.route('/collections', methods=['POST'])
def collection_create():
    """Создаёт новую коллекцию закладок пользователя (PRG на /saved)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    title = request.form.get('title', '').strip()[:60]
    if not title:
        flash('Название папки не может быть пустым')
        return redirect(url_for('saved_posts_list'))

    conn = get_db()
    existing = conn.execute(
        'SELECT id FROM collections WHERE user_id = ? AND ci_lower(title) = ?',
        (user['id'], title.lower()),
    ).fetchone()
    if existing:
        flash('Папка с таким названием уже существует')
        return redirect(url_for('saved_posts_list'))

    now = datetime.now().isoformat(timespec='seconds')
    conn.execute(
        'INSERT INTO collections (user_id, title, created_at) VALUES (?, ?, ?)',
        (user['id'], title, now),
    )
    conn.commit()
    new_col = conn.execute(
        'SELECT id FROM collections WHERE user_id = ? AND title = ?',
        (user['id'], title),
    ).fetchone()
    return redirect(url_for('saved_posts_list', collection=new_col['id']))


@app.route('/collections/<int:collection_id>/delete', methods=['POST'])
def collection_delete(collection_id):
    """Удаляет коллекцию. Посты остаются в общих закладках."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    col = conn.execute(
        'SELECT id, user_id FROM collections WHERE id = ?', (collection_id,)
    ).fetchone()
    if not col:
        abort(404)
    if col['user_id'] != user['id']:
        abort(403)

    conn.execute(
        'DELETE FROM collection_posts WHERE collection_id = ?', (collection_id,)
    )
    conn.execute('DELETE FROM collections WHERE id = ?', (collection_id,))
    conn.commit()
    return redirect(url_for('saved_posts_list'))


@app.route('/post/<int:post_id>/collections')
def post_collections_menu(post_id):
    """Фрагмент меню коллекций для поста (ленивая загрузка при клике на 📁)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    collections = conn.execute(
        'SELECT id, title FROM collections WHERE user_id = ? ORDER BY id ASC',
        (user['id'],),
    ).fetchall()
    post_col_ids = {
        r['collection_id'] for r in conn.execute(
            'SELECT collection_id FROM collection_posts WHERE post_id = ?',
            (post_id,),
        ).fetchall()
    }
    return render_template(
        '_post_collections_menu.html',
        post_id=post_id,
        collections=collections,
        post_col_ids=post_col_ids,
        on_saved_page=(request.args.get('from_saved') == '1'),
    )


@app.route('/post/<int:post_id>/collection/<int:collection_id>/toggle', methods=['POST'])
def toggle_post_collection(post_id, collection_id):
    """Добавляет или убирает пост из конкретной коллекции (HTMX -> меню папок)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    post = conn.execute(
        'SELECT id, user_id, is_hidden FROM posts WHERE id = ?', (post_id,)
    ).fetchone()
    if not post or post['is_hidden']:
        abort(404)
    if is_blocked(conn, user['id'], post['user_id']):
        abort(403)

    col = conn.execute(
        'SELECT id, user_id FROM collections WHERE id = ?', (collection_id,)
    ).fetchone()
    if not col:
        abort(404)
    if col['user_id'] != user['id']:
        abort(403)

    existing = conn.execute(
        'SELECT id FROM collection_posts WHERE collection_id = ? AND post_id = ?',
        (collection_id, post_id),
    ).fetchone()

    now = datetime.now().isoformat(timespec='seconds')
    if existing:
        conn.execute(
            'DELETE FROM collection_posts WHERE id = ?', (existing['id'],)
        )
    else:
        conn.execute(
            'INSERT OR IGNORE INTO saved_posts (user_id, post_id, created_at) '
            'VALUES (?, ?, ?)',
            (user['id'], post_id, now),
        )
        conn.execute(
            'INSERT INTO collection_posts (collection_id, post_id, created_at) '
            'VALUES (?, ?, ?)',
            (collection_id, post_id, now),
        )
    conn.commit()

    collections = conn.execute(
        'SELECT id, title FROM collections WHERE user_id = ? ORDER BY id ASC',
        (user['id'],),
    ).fetchall()
    post_col_ids = {
        r['collection_id'] for r in conn.execute(
            'SELECT collection_id FROM collection_posts WHERE post_id = ?',
            (post_id,),
        ).fetchall()
    }
    return render_template(
        '_post_collections_menu.html',
        post_id=post_id,
        collections=collections,
        post_col_ids=post_col_ids,
        on_saved_page=(request.args.get('from_saved') == '1'),
    )
