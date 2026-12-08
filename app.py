"""
VibeNet — мини-соцсеть на Flask.

Маршруты:
  GET  /                      — лента всех постов
  POST /post                  — создать пост (только залогиненный)
  GET  /profile/<username>    — страница пользователя и его стена

  GET  /register              — форма регистрации
  POST /register              — создать нового пользователя
  GET  /login                 — форма входа
  POST /login                 — залогиниться
  POST /logout                — выйти
"""

from datetime import datetime

from flask import Flask, abort, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from db import get_db
from migrate import run as run_migrations

app = Flask(__name__)
# SECRET_KEY нужен для подписи сессионных cookies. В пет-проекте можно
# оставить строку ниже, но в реальном проде — сгенерируй случайную
# (например: python -c "import secrets; print(secrets.token_hex(32))")
app.secret_key = 'vibenet-dev-secret-change-this-in-production'


# ---------------------------------------------------------------------------
# Вспомогательные функции
# ---------------------------------------------------------------------------

def current_user():
    """Возвращает текущего пользователя (dict-like Row) или None.

    Достаёт user_id из сессионной cookie, лезет в базу за пользователем.
    Если пользователь не залогинен — вернёт None."""
    user_id = session.get('user_id')
    if not user_id:
        return None
    conn = get_db()
    user = conn.execute(
        'SELECT * FROM users WHERE id = ?', (user_id,)
    ).fetchone()
    conn.close()
    return user


@app.context_processor
def inject_current_user():
    """Делает current_user() доступным во ВСЕХ шаблонах автоматически.
    Теперь в Jinja можно писать {% if current_user %} без явной передачи
    из каждого маршрута."""
    return {'current_user': current_user()}


# ---------------------------------------------------------------------------
# Лента и посты
# ---------------------------------------------------------------------------

@app.route('/')
def feed():
    """Лента всех постов от новых к старым."""
    conn = get_db()
    posts = conn.execute('''
        SELECT posts.*, users.username, users.full_name
        FROM posts
        JOIN users ON posts.user_id = users.id
        ORDER BY posts.created_at DESC
    ''').fetchall()
    conn.close()
    return render_template('feed.html', posts=posts)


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
        conn.close()
    return redirect(url_for('feed'))


@app.route('/profile/<username>')
def profile(username):
    """Страница пользователя и его посты."""
    conn = get_db()
    user = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not user:
        conn.close()
        abort(404)

    posts = conn.execute(
        'SELECT * FROM posts WHERE user_id = ? ORDER BY created_at DESC',
        (user['id'],)
    ).fetchall()
    conn.close()
    return render_template('profile.html', user=user, posts=posts)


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
            conn.close()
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
        conn.close()

        session['user_id'] = user['id']
        return redirect(url_for('feed'))

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    """Вход по username + паролю."""
    if request.method == 'POST':
        username = request.form.get('username', '').strip().lower()
        password = request.form.get('password', '')

        conn = get_db()
        user = conn.execute(
            'SELECT * FROM users WHERE username = ?', (username,)
        ).fetchone()
        conn.close()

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
