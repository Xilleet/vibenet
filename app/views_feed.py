"""Лента, поиск, страница одного поста и уведомления.

Эндпоинты:
  GET /                    — лента постов (все/друзья, фильтр по тегу/типу);
  GET /search              — страница поиска пользователей и постов;
  GET /search/quick        — живой dropdown поиска в шапке (HTMX);
  GET /post/<id>           — отдельная страница одного поста;
  GET /notifications       — список уведомлений (при открытии помечает прочитанными).
"""


from flask import abort, redirect, render_template, request, url_for

from app import app
from app.config import POST_TYPES, POSTS_PER_PAGE
from app.helpers import (
    _extract_recent_tags,
    _fetch_polls_map,
    _fetch_reactions_map,
    _like_pattern,
)
from app.security import current_user, is_blocked, is_moderator
from db import get_db


@app.route('/')
def feed():
    """Лента постов от новых к старым: все (?tab=all) или друзья (?tab=friends).

    Анонимов лента не видит (SAFE-13): вместо постов им отдаётся
    welcome-страница с кнопками входа/регистрации. require_auth пропускает
    этот эндпоинт (он в PUBLIC_ENDPOINTS), а разруливает анонима сам роут —
    так welcome живёт на естественном URL '/', а не на отдельном /welcome."""
    if current_user() is None:
        return render_template('welcome.html')

    page = request.args.get('page', 1, type=int) or 1
    page = max(page, 1)

    viewer = current_user()
    viewer_id = viewer['id'] if viewer else 0
    tab = request.args.get('tab', 'all')
    if not viewer or tab != 'friends':
        tab = 'all'

    tag = request.args.get('tag', '').strip().lstrip('#').lower()
    post_type = request.args.get('type', '').strip()
    if post_type not in POST_TYPES:
        post_type = ''

    block_sql = ''
    block_params = ()
    if viewer_id:
        block_sql = '''
            AND posts.user_id NOT IN (
                SELECT blocked_id FROM user_blocks WHERE blocker_id = ?
                UNION
                SELECT blocker_id FROM user_blocks WHERE blocked_id = ?
            )
        '''
        block_params = (viewer_id, viewer_id)

    # Mute-фильтр. Односторонний — скрывает только тех, кого
    # скрыл Я. В отличие от block (двусторонний, UNION оба направления),
    # mute не имеет зеркального направления: если B скрыл A, осты B видны в ленте A
    # Фильтруем «чьи посты Я не хочу видеть» = SELECT muted_id WHERE muter=me.
    mute_sql = ''
    mute_params = ()
    if viewer_id:
        mute_sql = '''
            AND posts.user_id NOT IN (
                SELECT muted_id FROM user_mutes WHERE muter_id = ?
            )
        '''
        mute_params = (viewer_id,)

    tag_sql = ''
    tag_params = ()
    if tag:
        tag_sql = " AND ci_lower(posts.content) LIKE ? ESCAPE '!' "
        tag_params = (_like_pattern(f'#{tag}'),)

    type_sql = ''
    type_params = ()
    if post_type:
        type_sql = ' AND posts.post_type = ? '
        type_params = (post_type,)

    hide_sql = f'{block_sql} {mute_sql} {tag_sql} {type_sql}'
    hide_params = (*block_params, *mute_params, *tag_params, *type_params)

    if tab == 'friends':
        where_sql = f'''
            WHERE posts.in_feed = 1 AND posts.is_hidden = 0
              AND (posts.user_id = ?
               OR posts.user_id IN (
                   SELECT CASE WHEN requester_id = ? THEN addressee_id ELSE requester_id END
                   FROM friendships
                   WHERE status = 'accepted' AND (requester_id = ? OR addressee_id = ?)
               )) {hide_sql}
        '''
        filter_params = (viewer_id, viewer_id, viewer_id, viewer_id, *hide_params)
    else:
        where_sql = f'WHERE posts.in_feed = 1 AND posts.is_hidden = 0 {hide_sql}'
        filter_params = hide_params

    conn = get_db()
    total = conn.execute(
        f'SELECT COUNT(*) FROM posts {where_sql}', filter_params
    ).fetchone()[0]
    total_pages = max(1, (total + POSTS_PER_PAGE - 1) // POSTS_PER_PAGE)
    page = min(page, total_pages)  # ?page=999 прижмётся к последней странице
    offset = (page - 1) * POSTS_PER_PAGE

    posts = conn.execute(f'''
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
        {where_sql}
        ORDER BY posts.id DESC
        LIMIT ? OFFSET ?
    ''', (viewer_id, viewer_id, *filter_params, POSTS_PER_PAGE, offset)).fetchall()

    reactions_map = _fetch_reactions_map(
        conn, 'post', [p['id'] for p in posts], viewer_id
    )
    polls_map = _fetch_polls_map(conn, [p['id'] for p in posts], viewer_id)
    popular_tags = _extract_recent_tags(conn)
    return render_template(
        'feed.html', posts=posts, page=page, total_pages=total_pages, tab=tab,
        tag=tag, post_type=post_type, popular_tags=popular_tags,
        reactions_map=reactions_map, polls_map=polls_map,
    )


@app.route('/search')
def search():
    """Поиск пользователей и постов по подстроке (?q=...)."""
    q = request.args.get('q', '').strip()
    users = []
    posts = []

    if q:
        pattern = _like_pattern(q)
        viewer_id = current_user()['id'] if current_user() else 0
        conn = get_db()
        hide_admin_sql = (
            "" if is_moderator(current_user()) else "AND users.username != 'admin'"
        )
        users = conn.execute(f'''
            SELECT id, username, full_name, bio, avatar_path
            FROM users
            WHERE (ci_lower(username) LIKE ? ESCAPE '!'
               OR ci_lower(full_name) LIKE ? ESCAPE '!'
               OR ci_lower(bio) LIKE ? ESCAPE '!')
              {hide_admin_sql}
              AND users.id NOT IN (
                  SELECT blocked_id FROM user_blocks WHERE blocker_id = ?
                  UNION
                  SELECT blocker_id FROM user_blocks WHERE blocked_id = ?
              )
            ORDER BY full_name
            LIMIT 20
        ''', (pattern, pattern, pattern, viewer_id, viewer_id)).fetchall()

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
            WHERE posts.in_feed = 1 AND posts.is_hidden = 0 AND ci_lower(posts.content) LIKE ? ESCAPE '!'
              AND posts.user_id NOT IN (
                  SELECT blocked_id FROM user_blocks WHERE blocker_id = ?
                  UNION
                  SELECT blocker_id FROM user_blocks WHERE blocked_id = ?
              )
            ORDER BY posts.id DESC
            LIMIT 30
        ''', (viewer_id, viewer_id, pattern, viewer_id, viewer_id)).fetchall()

    viewer_id = current_user()['id'] if current_user() else 0
    reactions_map = (
        _fetch_reactions_map(get_db(), 'post', [p['id'] for p in posts], viewer_id)
        if posts else {}
    )
    polls_map = (
        _fetch_polls_map(get_db(), [p['id'] for p in posts], viewer_id)
        if posts else {}
    )
    return render_template(
        'search.html', q=q, users=users, posts=posts,
        reactions_map=reactions_map, polls_map=polls_map,
    )


@app.route('/search/quick')
def search_quick():
    """Живой выпадающий список поиска в шапке (HTMX)."""
    q = request.args.get('q', '').strip()
    if not q:
        return ''

    pattern = _like_pattern(q)
    viewer_id = current_user()['id'] if current_user() else 0
    conn = get_db()
    hide_admin_sql = (
        "" if is_moderator(current_user()) else "AND users.username != 'admin'"
    )
    users = conn.execute(f'''
        SELECT id, username, full_name, bio, avatar_path
        FROM users
        WHERE (ci_lower(username) LIKE ? ESCAPE '!'
           OR ci_lower(full_name) LIKE ? ESCAPE '!'
           OR ci_lower(bio) LIKE ? ESCAPE '!')
          {hide_admin_sql}
          AND users.id NOT IN (
              SELECT blocked_id FROM user_blocks WHERE blocker_id = ?
              UNION
              SELECT blocker_id FROM user_blocks WHERE blocked_id = ?
          )
        ORDER BY full_name
        LIMIT 5
    ''', (pattern, pattern, pattern, viewer_id, viewer_id)).fetchall()

    posts = conn.execute('''
        SELECT posts.id, posts.content, users.username, users.full_name
        FROM posts
        JOIN users ON posts.user_id = users.id
        WHERE posts.in_feed = 1 AND posts.is_hidden = 0 AND ci_lower(posts.content) LIKE ? ESCAPE '!'
          AND posts.user_id NOT IN (
              SELECT blocked_id FROM user_blocks WHERE blocker_id = ?
              UNION
              SELECT blocker_id FROM user_blocks WHERE blocked_id = ?
          )
        ORDER BY posts.created_at DESC, posts.id DESC
        LIMIT 3
    ''', (pattern, viewer_id, viewer_id)).fetchall()

    return render_template('_quick_search.html', q=q, users=users, posts=posts)


@app.route('/post/<int:post_id>')
def post_detail(post_id):
    """Отдельная страница одного поста (удобно для переходов из уведомлений)."""
    viewer_id = current_user()['id'] if current_user() else 0
    conn = get_db()
    post = conn.execute('''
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
        WHERE posts.id = ?
    ''', (viewer_id, viewer_id, post_id)).fetchone()
    if not post:
        abort(404)
    # Блокировка скрывает контент. Лента уже фильтрует посты
    # заблокированных, но прямая ссылка /post/<id> обходила фильтр —
    # закрываем этот путь. is_blocked проверяет оба направления.
    if is_blocked(conn, viewer_id, post['user_id']):
        abort(403)
    if post['is_hidden'] and not is_moderator(current_user()):
        abort(404)
    reactions_map = _fetch_reactions_map(conn, 'post', [post['id']], viewer_id)
    polls_map = _fetch_polls_map(conn, [post['id']], viewer_id)
    return render_template(
        'post_detail.html', post=post,
        reactions_map=reactions_map, polls_map=polls_map,
    )


@app.route('/notifications')
def notifications_list():
    """Список уведомлений; при открытии сразу помечает все прочитанными."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    items = conn.execute('''
        SELECT n.*, u.username AS actor_username, u.full_name, u.avatar_path,
               p.content AS post_content
        FROM notifications n
        JOIN users u ON n.actor_id = u.id
        LEFT JOIN posts p ON n.post_id = p.id
        WHERE n.user_id = ?
        ORDER BY n.id DESC
        LIMIT 50
    ''', (user['id'],)).fetchall()

    conn.execute(
        'UPDATE notifications SET is_read = 1 WHERE user_id = ? AND is_read = 0',
        (user['id'],)
    )
    conn.commit()
    return render_template('notifications.html', items=items)
