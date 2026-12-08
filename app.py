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


@app.context_processor
def inject_current_user():
    """Делает current_user() доступным во ВСЕХ шаблонах автоматически."""
    return {'current_user': current_user()}


@app.context_processor
def inject_csrf():
    """Делает csrf_token() доступным во всех шаблонах — для скрытого поля
    в POST-формах: <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">.
    Сам токен генерируется в before_request (см. csrf_protect)."""
    return {'csrf_token': lambda: session.get('csrf_token', '')}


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
    """Лента всех постов от новых к старым, постранично (?page=N)."""
    page = request.args.get('page', 1, type=int) or 1
    page = max(page, 1)

    conn = get_db()
    total = conn.execute('SELECT COUNT(*) FROM posts').fetchone()[0]
    total_pages = max(1, (total + POSTS_PER_PAGE - 1) // POSTS_PER_PAGE)
    page = min(page, total_pages)  # ?page=999 прижмётся к последней странице
    offset = (page - 1) * POSTS_PER_PAGE

    # id DESC — тай-брейк: у постов, созданных в одну секунду, порядок
    # по одной created_at был бы нестабильным и мог «плавать» между запросами.
    #
    # like_count / liked / comment_count — коррелированные подзапросы: для
    # каждой строки поста SQLite считает лайки, проверяет, лайкнул ли пост
    # текущий читатель, и считает комментарии. Отдельных запросов на пост нет.
    # Для анонима подставляем viewer_id = 0 — пользователей с id 0 нет,
    # EXISTS всегда даёт 0.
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
        ORDER BY posts.created_at DESC, posts.id DESC
        LIMIT ? OFFSET ?
    ''', (viewer_id, POSTS_PER_PAGE, offset)).fetchall()

    return render_template(
        'feed.html', posts=posts, page=page, total_pages=total_pages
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

    return render_template(
        'profile.html', user=user, posts=posts,
        page=page, total_pages=total_pages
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
