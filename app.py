"""
VibeNet — мини-соцсеть на Flask.

Маршруты:
  GET  /                      — лента всех постов (постранично: /?page=N)
  POST /post                  — создать пост (только залогиненный)
  POST /post/<id>/like        — поставить/снять лайк (HTMX, ответ — фрагмент)
  GET  /post/<id>/comments    — ветка комментариев (HTMX; ?state=collapsed — свёрнутая пилюля)
  POST /post/<id>/comments    — добавить комментарий (HTMX, ответ — фрагмент)
  GET  /profile/<username>   — страница пользователя, стена (постранично)
  POST /profile/<username>/avatar — загрузить аватарку на своём профиле (HTMX)
  GET  /profile/<username>/edit  — форма редактирования имени и bio (только своё)
  POST /profile/<username>/edit  — сохранить имя и bio, редирект на профиль (PRG)
  POST /friend/<username>         — переключатель дружбы: заявка / отмена / удаление
  POST /friend/<username>/accept  — принять входящую заявку
  POST /friend/<username>/decline  — отклонить входящую заявку
  GET  /friends/<username>       — список друзей; владельцу — ещё и входящие заявки

  GET  /register              — форма регистрации
  POST /register              — создать нового пользователя
  GET  /login                 — форма входа
  POST /login                 — залогиниться
  POST /logout                — выйти
"""

import os
import secrets
from datetime import datetime

from flask import Flask, abort, g, redirect, render_template, request, session, url_for
from PIL import Image, UnidentifiedImageError
from werkzeug.security import check_password_hash, generate_password_hash

from db import close_db, get_db
from migrate import run as run_migrations

app = Flask(__name__)

# SECRET_KEY подписывает сессионные cookies (в т.ч. CSRF-токен внутри сессии).
# Сначала читаем переменную окружения SECRET_KEY, иначе — dev-значение.
# Для прода: python -c "import secrets; print(secrets.token_hex(32))"
app.secret_key = os.environ.get('SECRET_KEY', 'vibenet-dev-secret-change-this-in-production')

# Потолок тела ЛЮБОГО запроса (не только файлов): Werkzeug сравнивает
# Content-Length и отбивает лишнее кодом 413 ещё ДО того, как данные
# начнут читаться — серверу не придётся жрать гигабайт от «вежливого» клиента.
app.config['MAX_CONTENT_LENGTH'] = 4 * 1024 * 1024  # 4 МБ

# Один запрос — одно соединение с БД: get_db() кэширует его в flask.g,
# а в конце запроса Flask сам вызывает close_db() (даже при исключении).
app.teardown_appcontext(close_db)

# Постов на страницу в ленте и на стене профиля.
POSTS_PER_PAGE = 10

# Максимум символов в комментарии. Дублируется в maxlength textarea —
# честному пользователю хватит атрибута, а сервер проверяет ещё раз:
# атрибуты подделываются запросом на раз.
COMMENTS_MAX_LEN = 2000

# Аватарки: разрешённые расширения, потолок размера и сторона итогового
# квадрата. Расширение — только первый рубеж (его подделывают запросом
# на раз), реальное содержимое проверяет PIL: Image.open не откроет
# переименованный в .png мусор — упадёт с UnidentifiedImageError.
ALLOWED_AVATAR_EXTS = {'png', 'jpg', 'jpeg', 'gif', 'webp'}
MAX_AVATAR_BYTES = 2 * 1024 * 1024   # 2 МБ на файл
AVATAR_SIZE = 256                    # центр-кроп до 256x256 JPEG

# Редактирование профиля: потолки длин имени и bio. Двойная проверка —
# та же, что у комментариев: maxlength в инпутах останавливает людей,
# константы в роуте останавливают подделанные запросы.
FULL_NAME_MAX_LEN = 100
BIO_MAX_LEN = 500


# ---------------------------------------------------------------------------
# Вспомогательные функции
# ---------------------------------------------------------------------------

def current_user():
    """Возвращает текущего пользователя (dict-like Row) или None.

    Результат кэшируется в flask.g: сколько бы раз за запрос его ни
    вызвали (в маршруте и в context_processor) — в базу уйдёт один SELECT."""
    if 'current_user' in g:
        return g.current_user

    user = None
    user_id = session.get('user_id')
    if user_id:
        user = get_db().execute(
            'SELECT * FROM users WHERE id = ?', (user_id,)
        ).fetchone()
    g.current_user = user
    return user


def friendship_state(conn, viewer_id, other_id):
    """Состояние дружбы между двумя людьми — ОДНИМ запросом в обе стороны.

    none     — ни заявки, ни дружбы;
    outgoing — заявку отправил viewer (можно отменить);
    incoming — заявку прислал другой (можно принять/отклонить);
    friends  — заявка принята;
    self     — это один и тот же человек (кнопка дружбы не нужна).

    Дружба хранится одной строкей (миграция 007), направление строки
    подсказывает, чья заявка: requester == viewer — исходящая."""
    if viewer_id == other_id:
        return 'self'
    row = conn.execute('''
        SELECT requester_id, status FROM friendships
        WHERE (requester_id = ? AND addressee_id = ?)
           OR (requester_id = ? AND addressee_id = ?)
    ''', (viewer_id, other_id, other_id, viewer_id)).fetchone()
    if row is None:
        return 'none'
    if row['status'] == 'accepted':
        return 'friends'
    return 'outgoing' if row['requester_id'] == viewer_id else 'incoming'

@app.context_processor
def inject_current_user():
    """Делает current_user() и число входящих заявок доступными во ВСЕХ шаблонах."""
    user = current_user()
    incoming_requests = 0
    if user:
        incoming_requests = get_db().execute(
            "SELECT COUNT(*) FROM friendships "
            "WHERE addressee_id = ? AND status = 'pending'",
            (user['id'],)
        ).fetchone()[0]
    return {'current_user': user, 'incoming_requests': incoming_requests}

@app.context_processor
def inject_csrf():
    """Делает csrf_token() доступным во всех шаблонах — для скрытого поля
    в POST-формах: <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">.
    Сам токен генерируется в before_request (см. csrf_protect)."""
    return {'csrf_token': lambda: session.get('csrf_token', '')}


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


# ---------------------------------------------------------------------------
# CSRF-защита
# ---------------------------------------------------------------------------

@app.before_request
def csrf_protect():
    """Защита от Cross-Site Request Forgery (синхронизатор-токен):

      1. При любом заходе генерируем случайный токен и кладём в сессию
         (cookie подписана SECRET_KEY — подделать токен нельзя).
      2. Каждая POST-форма несёт этот токен в скрытом поле.
      3. Любой POST без совпадающего токена отбивается кодом 400.

    Чужой сайт не может прочитать токен из cookie жертвы (same-origin),
    поэтому собрать валидную форму от чужого имени не может.
    compare_digest сравнивает за постоянное время — защита от timing-атак."""
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)

    if request.method == 'POST':
        sent = request.form.get('csrf_token', '')
        stored = session.get('csrf_token', '')
        if not stored or not secrets.compare_digest(stored, sent):
            abort(400, description='CSRF: неверный или отсутствующий токен')


# ---------------------------------------------------------------------------
# Лента и посты
# ---------------------------------------------------------------------------

@app.route('/')
def feed():
    """Лента постов от новых к старым: все (?tab=all) или друзья (?tab=friends)."""
    page = request.args.get('page', 1, type=int) or 1
    page = max(page, 1)

    viewer = current_user()
    viewer_id = viewer['id'] if viewer else 0
    tab = request.args.get('tab', 'all')
    if not viewer or tab != 'friends':
        tab = 'all'

    if tab == 'friends':
        where_sql = '''
            WHERE posts.user_id = ?
               OR posts.user_id IN (
                   SELECT CASE WHEN requester_id = ? THEN addressee_id ELSE requester_id END
                   FROM friendships
                   WHERE status = 'accepted' AND (requester_id = ? OR addressee_id = ?)
               )
        '''
        filter_params = (viewer_id, viewer_id, viewer_id, viewer_id)
    else:
        where_sql = ''
        filter_params = ()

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
               ) AS liked
        FROM posts
        JOIN users ON posts.user_id = users.id
        {where_sql}
        ORDER BY posts.created_at DESC, posts.id DESC
        LIMIT ? OFFSET ?
    ''', (viewer_id, *filter_params, POSTS_PER_PAGE, offset)).fetchall()

    return render_template(
        'feed.html', posts=posts, page=page, total_pages=total_pages, tab=tab
    )


@app.route('/post', methods=['POST'])
def create_post():
    """Создаёт пост от имени текущего пользователя.
    Если не залогинен — отправляет на страницу входа."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    content = request.form.get('content', '').strip()
    if content:
        conn = get_db()
        conn.execute(
            'INSERT INTO posts (user_id, content, created_at) '
            'VALUES (?, ?, ?)',
            (user['id'], content, datetime.now().isoformat(timespec='seconds'))
        )
        conn.commit()
    return redirect(url_for('feed'))

# ---------------------------------------------------------------------------
# Поиск
# ---------------------------------------------------------------------------

def _like_pattern(q):
    """Готовит безопасный шаблон для LIKE ... ESCAPE '!'."""
    q_esc = (
        q.lower()
        .replace('!', '!!')
        .replace('%', '!%')
        .replace('_', '!_')
    )
    return f'%{q_esc}%'


@app.route('/search')
def search():
    """Поиск пользователей и постов по подстроке (?q=...)."""
    q = request.args.get('q', '').strip()
    users = []
    posts = []

    if q:
        pattern = _like_pattern(q)
        conn = get_db()
        users = conn.execute('''
            SELECT id, username, full_name, bio, avatar_path
            FROM users
            WHERE ci_lower(username) LIKE ? ESCAPE '!'
               OR ci_lower(full_name) LIKE ? ESCAPE '!'
               OR ci_lower(bio) LIKE ? ESCAPE '!'
            ORDER BY full_name
            LIMIT 20
        ''', (pattern, pattern, pattern)).fetchall()

        viewer_id = current_user()['id'] if current_user() else 0
        posts = conn.execute('''
            SELECT posts.*, users.username, users.full_name, users.avatar_path,
                   (SELECT COUNT(*) FROM likes WHERE likes.post_id = posts.id) AS like_count,
                   (SELECT COUNT(*) FROM comments WHERE comments.post_id = posts.id) AS comment_count,
                   EXISTS (
                       SELECT 1 FROM likes
                       WHERE likes.post_id = posts.id AND likes.user_id = ?
                   ) AS liked
            FROM posts
            JOIN users ON posts.user_id = users.id
            WHERE ci_lower(posts.content) LIKE ? ESCAPE '!'
            ORDER BY posts.created_at DESC, posts.id DESC
            LIMIT 30
        ''', (viewer_id, pattern)).fetchall()

    return render_template('search.html', q=q, users=users, posts=posts)


@app.route('/search/quick')
def search_quick():
    """Живой выпадающий список поиска в шапке (HTMX)."""
    q = request.args.get('q', '').strip()
    if not q:
        return ''

    pattern = _like_pattern(q)
    conn = get_db()
    users = conn.execute('''
        SELECT id, username, full_name, bio, avatar_path
        FROM users
        WHERE ci_lower(username) LIKE ? ESCAPE '!'
           OR ci_lower(full_name) LIKE ? ESCAPE '!'
           OR ci_lower(bio) LIKE ? ESCAPE '!'
        ORDER BY full_name
        LIMIT 5
    ''', (pattern, pattern, pattern)).fetchall()

    posts = conn.execute('''
        SELECT posts.id, posts.content, users.username, users.full_name
        FROM posts
        JOIN users ON posts.user_id = users.id
        WHERE ci_lower(posts.content) LIKE ? ESCAPE '!'
        ORDER BY posts.created_at DESC, posts.id DESC
        LIMIT 3
    ''', (pattern,)).fetchall()

    return render_template('_quick_search.html', q=q, users=users, posts=posts)


# ---------------------------------------------------------------------------
# Лайки
# ---------------------------------------------------------------------------

@app.route('/post/<int:post_id>/like', methods=['POST'])
def toggle_like(post_id):
    """Переключатель лайка: был — снимает, не было — ставит.

    Вызывается HTMX-кнопкой из _like_button.html: hx-post бьёт сюда,
    hx-target="#like-<id>" + hx-swap="outerHTML" заменяют кнопку на
    свежий фрагмент — страница не перезагружается. Ответ — тот же partial
    с обновлёнными like_count и liked."""
    user = current_user()
    if not user:
        # Анониму кнопка в шаблоне не показывается (ссылка на /login),
        # но и прямой запрос не должен падать:
        return redirect(url_for('login'))

    conn = get_db()
    post = conn.execute(
        'SELECT id FROM posts WHERE id = ?', (post_id,)
    ).fetchone()
    if not post:
        abort(404)

    already_liked = conn.execute(
        'SELECT 1 FROM likes WHERE post_id = ? AND user_id = ?',
        (post_id, user['id'])
    ).fetchone()

    if already_liked:
        conn.execute(
            'DELETE FROM likes WHERE post_id = ? AND user_id = ?',
            (post_id, user['id'])
        )
    else:
        conn.execute(
            'INSERT INTO likes (user_id, post_id, created_at) VALUES (?, ?, ?)',
            (user['id'], post_id,
             datetime.now().isoformat(timespec='seconds'))
        )
    conn.commit()

    # Свежее состояние для фрагмента — одним запросом.
    row = conn.execute('''
        SELECT posts.id,
               (SELECT COUNT(*) FROM likes WHERE likes.post_id = posts.id) AS like_count,
               EXISTS (
                   SELECT 1 FROM likes
                   WHERE likes.post_id = posts.id AND likes.user_id = ?
               ) AS liked
        FROM posts WHERE posts.id = ?
    ''', (user['id'], post_id)).fetchone()

    return render_template('_like_button.html', post=row)


# ---------------------------------------------------------------------------
# Комментарии
# ---------------------------------------------------------------------------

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
        'SELECT id FROM posts WHERE id = ?', (post_id,)
    ).fetchone()
    if not post:
        abort(404)

    # Свёрнутое состояние: та же пилюля, что рендерится в ленте/на стене,
    # только со свежим счётчиком из базы (ровно один COUNT).
    if request.method == 'GET' and request.args.get('state') == 'collapsed':
        comment_count = conn.execute(
            'SELECT COUNT(*) FROM comments WHERE post_id = ?', (post_id,)
        ).fetchone()[0]
        return render_template(
            '_comments_toggle.html',
            post={'id': post_id, 'comment_count': comment_count},
        )

    error = None
    if request.method == 'POST':
        user = current_user()
        if not user:
            # Анониму форма не показывается (ссылка на /login),
            # но и прямой запрос не должен падать:
            return redirect(url_for('login'))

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
        '_post_comments.html', post_id=post_id, comments=comments, error=error
    )


# ---------------------------------------------------------------------------
# Аватарки
# ---------------------------------------------------------------------------

@app.route('/profile/<username>/avatar', methods=['POST'])
def upload_avatar(username):
    """Загрузка аватарки на СВОЁМ профиле. HTMX: ответ — partial _avatar.html.

    Принцип хранения: БАЙТЫ — на диске (static/uploads/avatars/), в базе —
    только ПУТЬ (users.avatar_path). Отсюда вся защита:

      1. request.files достаёт файл из multipart/form-data (форма на своём
         профиле шлёт его через hx-encoding — HTMX умеет файлы).
      2. Три рубежа проверки: расширение по белому списку; размер до
         обработки (seek/tell, не читая всё); РЕАЛЬНОЕ содержимое через PIL —
         Image.open падает на переименованном в .png мусоре. Имени файла и
         mimetype клиента не верим вообще.
      3. Обработка: центр-кроп в квадрат + ужим до 256x256 JPEG — аватарка
         не весит мегабайты и не портит вес страницы.
      4. Имя файла СГЕНЕРИРОВАНО (secrets.token_hex): имя клиента не
         используется никогда — оно может быть каким угодно, вплоть до
         '../../app.py' (path traversal). Случайное имя заодно убивает
         коллизии и сбрасывает кэш браузера при смене аватарки.
      5. В базу пишем путь ОТНОСИТЕЛЬНЫЙ static/ — абсолютный привязал бы
         приложение к конкретной машине. Старый файл удаляем, чтобы не
         копить мусор."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    # Чужой профиль — не 404 (профиль-то существует), а 403: «есть, но не твоё».
    if user['username'] != username:
        abort(403)

    conn = get_db()
    profile = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not profile:
        abort(404)

    error = None
    file = request.files.get('avatar')

    if not file or not file.filename:
        error = 'Файл не выбран'
    else:
        ext = file.filename.rsplit('.', 1)[-1].lower() if '.' in file.filename else ''
        if ext not in ALLOWED_AVATAR_EXTS:
            error = ('Разрешены только картинки: '
                     + ', '.join(sorted(ALLOWED_AVATAR_EXTS)))
        else:
            # Размер ДО обработки: seek(0, 2) — в конец файла, tell() —
            # сколько байт прошли (= размер), seek(0) — назад, читать сначала.
            file.seek(0, 2)
            if file.tell() > MAX_AVATAR_BYTES:
                error = ('Файл больше '
                         f'{MAX_AVATAR_BYTES // (1024 * 1024)} МБ')
            else:
                file.seek(0)
                try:
                    img = Image.open(file)
                    img.load()  # Image.open ленивый: грузим байты принудительно
                except (UnidentifiedImageError, OSError):
                    img = None
                if img is None:
                    error = 'Это не похоже на картинку'
                else:
                    # Квадратный центр-кроп: короткая сторона целиком,
                    # лишнее срезаем симметрично (лицо обычно в центре).
                    w, h = img.size
                    side = min(w, h)
                    left, top = (w - side) // 2, (h - side) // 2
                    img = img.crop((left, top, left + side, top + side))
                    if side > AVATAR_SIZE:
                        # thumbnail только уменьшает — маленькие не растягиваем
                        img.thumbnail((AVATAR_SIZE, AVATAR_SIZE))
                    # JPEG не умеет альфу и палитры — конвертируем в RGB
                    # (GIF/PNG часто палитровые или с прозрачностью).
                    img = img.convert('RGB')

                    name = f'{secrets.token_hex(16)}.jpg'
                    dir_path = os.path.join(app.static_folder, 'uploads', 'avatars')
                    os.makedirs(dir_path, exist_ok=True)
                    img.save(os.path.join(dir_path, name), 'JPEG', quality=85)

                    # Старый файл — в мусор, чтобы uploads не пухли.
                    if profile['avatar_path']:
                        try:
                            os.remove(os.path.join(app.static_folder,
                                                   profile['avatar_path']))
                        except OSError:
                            pass  # файла уже нет — не страшно

                    conn.execute(
                        'UPDATE users SET avatar_path = ? WHERE id = ?',
                        (f'uploads/avatars/{name}', profile['id'])
                    )
                    conn.commit()

    # g.current_user закэшировался до UPDATE — рендерим из свежей строки:
    # аватарка видна в ответе сразу, без перезагрузки.
    profile = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    return render_template(
        '_avatar.html',
        av_user=profile,
        av_size='w-20 h-20 text-2xl font-semibold border-4 border-white',
        av_id=f'avatar-{username}',
        error=error,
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
    profile = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not profile:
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
            (full_name, bio, profile['id'])
        )
        conn.commit()
        return redirect(url_for('profile', username=username))

    return render_template(
        'profile_edit.html', username=username,
        full_name=profile['full_name'], bio=profile['bio'],
    )


# ---------------------------------------------------------------------------
# Друзья
# ---------------------------------------------------------------------------

def _friend_button_response(target):
    """Общий хвост всех трёх роутов-действий: свежий фрагмент кнопки.

    Состояние пересчитывается из базы ПОСЛЕ действия — фрагмент всегда
    честный, даже если кнопка на экране устарела (двойной клик, вторая
    вкладка): UI «самозалечивается»."""
    state = friendship_state(
        get_db(),
        current_user()['id'] if current_user() else 0,
        target['id'],
    )
    return render_template('_friend_button.html', f_user=target, f_state=state)


@app.route('/friend/<username>', methods=['POST'])
def friend_toggle(username):
    """Главная кнопка дружбы — ПЕРЕКЛЮЧАТЕЛЬ, как кнопка лайка:

      нет заявки  -> отправить (строка pending);
      отправлена  -> отменить (строка удалена);
      уже друзья  -> удалить из друзей.

    Входящую заявку этот роут НЕ трогает: «принять» и «отклонить» —
    два отдельных роута, иначе у переключателя было бы больше двух
    исходов и он перестал бы быть переключателем.

    Один роут — два ответа, по заголовку HX-Request (HTMX кладёт его
    в каждый свой запрос):
      * HTMX-кнопке на профиле — свежий фрагмент кнопки;
      * обычной форме со страницы «Друзья» — редирект (PRG).
    Кнопке лайка такая ветка не нужна: она живёт только в HTMX-виджете.
    Действия дружбы вызываются из обоих миров — поэтому роут умеет оба."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    target = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not target:
        abort(404)
    if target['id'] == user['id']:
        abort(403)  # сам с собой уже дружен; в БД это бережёт CHECK

    state = friendship_state(conn, user['id'], target['id'])
    if state == 'none':
        conn.execute(
            'INSERT INTO friendships (requester_id, addressee_id, status, created_at) '
            "VALUES (?, ?, 'pending', ?)",
            (user['id'], target['id'],
             datetime.now().isoformat(timespec='seconds'))
        )
        conn.commit()
    elif state in ('outgoing', 'friends'):
        # Универсальный DELETE в обе стороны: отменить можно только СВОЮ
        # исходящую, а вот дружба могла быть создана заявкой с любой из
        # двух сторон — заранее не известно, кто был инициатором.
        conn.execute('''
            DELETE FROM friendships
            WHERE (requester_id = ? AND addressee_id = ?)
               OR (requester_id = ? AND addressee_id = ?)
        ''', (user['id'], target['id'], target['id'], user['id']))
        conn.commit()
    # state == 'incoming' — нарочно без ветки: у входящей заявки свои
    # кнопки (принять/отклонить), переключатель за них не отвечает.

    if request.headers.get('HX-Request'):
        return _friend_button_response(target)
    return redirect(url_for('friends_list', username=user['username']))


@app.route('/friend/<username>/accept', methods=['POST'])
def friend_accept(username):
    """Принять ВХОДЯЩУЮ заявку от <username>: pending -> accepted.

    Если заявки уже нет (кнопка устарела — двойной клик, вторая вкладка),
    UPDATE затрагивает 0 строк и ничего не ломает: состояние пересчитается
    из базы, ответ будет честным. Отдельной ошибки не raise'им — это не
    исключительная ситуация, а гонка кликов."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    target = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not target:
        abort(404)
    if target['id'] == user['id']:
        abort(403)

    conn.execute(
        "UPDATE friendships SET status = 'accepted' "
        'WHERE requester_id = ? AND addressee_id = ? AND status = ?',
        (target['id'], user['id'], 'pending')
    )
    conn.commit()

    if request.headers.get('HX-Request'):
        return _friend_button_response(target)
    return redirect(url_for('friends_list', username=user['username']))


@app.route('/friend/<username>/decline', methods=['POST'])
def friend_decline(username):
    """Отклонить входящую заявку: строка pending удаляется.

    «Отклонённая» заявка в базе не хранится: history отказов соцсети
    не нужна. Если заявки уже нет — DELETE затрагивает 0 строк,
    UI самозалечивается (см. friend_accept)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    target = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not target:
        abort(404)
    if target['id'] == user['id']:
        abort(403)

    conn.execute(
        'DELETE FROM friendships '
        'WHERE requester_id = ? AND addressee_id = ? AND status = ?',
        (target['id'], user['id'], 'pending')
    )
    conn.commit()

    if request.headers.get('HX-Request'):
        return _friend_button_response(target)
    return redirect(url_for('friends_list', username=user['username']))


@app.route('/friends/<username>')
def friends_list(username):
    """Список друзей пользователя (+ входящие заявки — только владельцу).

    Принятые дружи видны всем, как и сам профиль. А вот секция «Заявки»
    и кнопки действий — только владельцу страницы: принимать чужие
    заявки не имеет смысла, а прятать чужие — честно.

    Пагинации пока нет — как у комментариев, задача лежит в роадмапе.

    CASE в JOIN — трюк для «друга»: дружба хранится одной строкой, и
    «друг владельца страницы» — это вторая сторона строки: если владелец
    был инициатором, друг — addressee, иначе — requester."""
    conn = get_db()
    p_user = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not p_user:
        abort(404)

    friends = conn.execute('''
        SELECT users.id, users.username, users.full_name, users.avatar_path
        FROM friendships
        JOIN users ON users.id = CASE WHEN friendships.requester_id = ?
                                       THEN friendships.addressee_id
                                       ELSE friendships.requester_id END
        WHERE (friendships.requester_id = ? OR friendships.addressee_id = ?)
          AND friendships.status = 'accepted'
        ORDER BY users.username
    ''', (p_user['id'], p_user['id'], p_user['id'])).fetchall()

    me = current_user()
    is_owner = bool(me and me['id'] == p_user['id'])

    incoming = []
    if is_owner:
        incoming = conn.execute('''
            SELECT users.id, users.username, users.full_name, users.avatar_path
            FROM friendships
            JOIN users ON users.id = friendships.requester_id
            WHERE friendships.addressee_id = ?
              AND friendships.status = 'pending'
            ORDER BY friendships.created_at DESC, friendships.id DESC
        ''', (p_user['id'],)).fetchall()

    return render_template(
        'friends.html', p_user=p_user, friends=friends,
        incoming=incoming, is_owner=is_owner,
    )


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
        'SELECT COUNT(*) FROM posts WHERE user_id = ?', (user['id'],)
    ).fetchone()[0]
    total_pages = max(1, (total + POSTS_PER_PAGE - 1) // POSTS_PER_PAGE)
    page = min(page, total_pages)

    # как в ленте: like_count, liked и comment_count для каждого поста стены
    viewer_id = current_user()['id'] if current_user() else 0

    posts = conn.execute('''
        SELECT posts.*, users.avatar_path,
               (SELECT COUNT(*) FROM likes WHERE likes.post_id = posts.id) AS like_count,
               (SELECT COUNT(*) FROM comments WHERE comments.post_id = posts.id) AS comment_count,
               EXISTS (
                   SELECT 1 FROM likes
                   WHERE likes.post_id = posts.id AND likes.user_id = ?
               ) AS liked
        FROM posts
        JOIN users ON posts.user_id = users.id
        WHERE posts.user_id = ?
        ORDER BY posts.created_at DESC, posts.id DESC
        LIMIT ? OFFSET ?
    ''', (viewer_id, user['id'], POSTS_PER_PAGE, (page - 1) * POSTS_PER_PAGE)).fetchall()

    # Друзья: счётчик показываем всем, состояние — для кнопки на чужом
    # профиле (сам partial по состоянию решает, что рисовать; анониму
    # он покажет ссылку на вход). viewer_id = 0 у анонима — SELECT
    # не найдёт строк, состояние честно 'none'.
    friends_count = conn.execute('''
        SELECT COUNT(*) FROM friendships
        WHERE status = 'accepted'
          AND (requester_id = ? OR addressee_id = ?)
    ''', (user['id'], user['id'])).fetchone()[0]

    return render_template(
        'profile.html', user=user, posts=posts,
        page=page, total_pages=total_pages,
        friends_count=friends_count,
        friend_state=friendship_state(conn, viewer_id, user['id']),
    )


# ---------------------------------------------------------------------------
# Авторизация
# ---------------------------------------------------------------------------

@app.route('/register', methods=['GET', 'POST'])
def register():
    """Регистрация нового пользователя. После создания — сразу логинит."""
    if request.method == 'POST':
        username = request.form.get('username', '').strip().lower()
        full_name = request.form.get('full_name', '').strip()
        password = request.form.get('password', '')

        # Минимальная валидация
        if not (username and full_name and password):
            return render_template(
                'register.html', error='Заполните все поля'
            )
        if len(password) < 4:
            return render_template(
                'register.html', error='Пароль минимум 4 символа'
            )

        conn = get_db()
        existing = conn.execute(
            'SELECT id FROM users WHERE username = ?', (username,)
        ).fetchone()
        if existing:
            return render_template(
                'register.html', error='Этот никнейм уже занят'
            )

        conn.execute(
            'INSERT INTO users (username, full_name, bio, password_hash, created_at) '
            'VALUES (?, ?, ?, ?, ?)',
            (
                username,
                full_name,
                '',
                generate_password_hash(password),
                datetime.now().isoformat(timespec='seconds'),
            )
        )
        conn.commit()
        # Сразу логиним — достаём свежесозданного пользователя
        user = conn.execute(
            'SELECT * FROM users WHERE username = ?', (username,)
        ).fetchone()

        session['user_id'] = user['id']
        return redirect(url_for('feed'))

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    """Вход по username + паролю."""
    if request.method == 'POST':
        username = request.form.get('username', '').strip().lower()
        password = request.form.get('password', '')

        user = get_db().execute(
            'SELECT * FROM users WHERE username = ?', (username,)
        ).fetchone()

        # check_password_hash вернёт True только если хеш совпадает.
        # Если пользователя нет или password_hash NULL — тоже отказ.
        if (not user
                or not user['password_hash']
                or not check_password_hash(user['password_hash'], password)):
            return render_template(
                'login.html', error='Неверный логин или пароль'
            )

        session['user_id'] = user['id']
        return redirect(url_for('feed'))

    return render_template('login.html')


@app.route('/logout', methods=['POST'])
def logout():
    """Выход — просто выкидываем user_id из сессии."""
    session.pop('user_id', None)
    return redirect(url_for('feed'))


if __name__ == '__main__':
    # Применяем все pending-миграции перед стартом сервера.
    # Если миграций нет — run() просто вернётся сразу.
    run_migrations()
    app.run(debug=True, port=5000)
