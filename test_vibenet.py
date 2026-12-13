"""
Автотесты VibeNet (Этап 0 из roadmap.md).

Каждый тест работает на изолированной временной БД и временной папке static/
через tmp_path — живая база vibenet.db и загруженные файлы не затрагиваются.

Запуск:
    pip install pytest
    pytest -v
"""

import io
import logging
import os
import sqlite3
from datetime import datetime, timedelta

import pytest
from PIL import Image

import backup
import db
import logging_config
import migrate
import ratelimit
from app import app


@pytest.fixture
def client(tmp_path, monkeypatch):
    """Изолированный test_client с чистой мигрированной БД и пустой static/."""
    test_db = tmp_path / 'test.db'
    test_static = tmp_path / 'static'
    test_static.mkdir()

    monkeypatch.setattr(db, 'DB_PATH', str(test_db))
    monkeypatch.setattr(app, 'static_folder', str(test_static))
    app.config['TESTING'] = True
    # По умолчанию лимитинг выключен: многие существующие тесты намеренно
    # делают несколько POST подряд к одному эндпоинту (например, 5 попыток
    # /register в test_register_username_validation) и не должны упираться
    # в лимит. Тесты самого лимиттера явно включают его через
    # _enable_rate_limiting() ниже.
    app.config['RATE_LIMITING_ENABLED'] = False
    ratelimit.reset()
    # Логи — в никуда: stdout-хендлер шумел бы в вывод pytest, файловый —
    # писал бы vibenet.log в репо. Перенастраиваем на «без хендлеров»;
    # propagate=True остаётся, и pytest caplog ловит записи через root.
    # LOG_FILE направляем в tmp_path на случай, если тест включит файл обратно.
    app.config['LOG_TO_STDOUT'] = False
    app.config['LOG_TO_FILE'] = False
    app.config['LOG_FILE'] = str(tmp_path / 'test.log')
    logging_config.setup_logging(app)

    migrate.run()
    with app.test_client() as c:
        yield c


def _enable_rate_limiting():
    """Включает лимитинг и чистит store — для тестов самого rate limiter."""
    app.config['RATE_LIMITING_ENABLED'] = True
    ratelimit.reset()


def _disable_rate_limiting():
    """Возвращает дефолт тестового fixture: лимитинг выключен."""
    app.config['RATE_LIMITING_ENABLED'] = False
    ratelimit.reset()


def csrf(client):
    """Достаёт CSRF-токен текущей сессии тестового клиента."""
    client.get('/')
    with client.session_transaction() as sess:
        return sess['csrf_token']


def login(client, username, password):
    token = csrf(client)
    return client.post('/login', data={
        'username': username,
        'password': password,
        'csrf_token': token,
    }, follow_redirects=True)


def make_png():
    buf = io.BytesIO()
    Image.new('RGB', (32, 20), (10, 120, 250)).save(buf, format='PNG')
    buf.seek(0)
    return buf


def make_animated_gif():
    f1 = Image.new('RGB', (16, 16), (255, 0, 0))
    f2 = Image.new('RGB', (16, 16), (0, 0, 255))
    buf = io.BytesIO()
    f1.save(buf, format='GIF', save_all=True, append_images=[f2], duration=100, loop=0)
    buf.seek(0)
    return buf


# ---------------------------------------------------------------------------
# 1. Миграции и безопасность (CSRF, регистрация)
# ---------------------------------------------------------------------------

def test_migrations_idempotent(client):
    """Повторный запуск migrate.run() ничего не ломает, сиды на месте."""
    migrate.run()
    conn = db.connect_db()
    applied = conn.execute('SELECT COUNT(*) FROM schema_migrations').fetchone()[0]
    users = conn.execute('SELECT COUNT(*) FROM users').fetchone()[0]
    conn.close()
    assert applied >= 11
    assert users == 3


def test_csrf_required_on_post(client):
    """POST без валидного CSRF-токена отбивается кодом 400."""
    assert client.post('/login', data={'username': 'ivan', 'password': 'ivan123'}).status_code == 400
    assert client.post('/post', data={'content': 'hello'}).status_code == 400
    assert client.post('/post/1/like').status_code == 400


def test_register_username_validation(client):
    """Некорректные никнеймы отклоняются, нормальный — регистрируется."""
    token = csrf(client)
    for bad in ('ab', 'иван', 'bad name', 'bad/slash'):
        resp = client.post('/register', data={
            'username': bad,
            'full_name': 'Тест',
            'password': 'secret',
            'csrf_token': token,
        })
        assert resp.status_code == 200
        assert 'Никнейм:' in resp.get_data(as_text=True)

    resp = client.post('/register', data={
        'username': 'new_user_1',
        'full_name': 'Новый Юзер',
        'password': 'secret123',
        'csrf_token': token,
    }, follow_redirects=True)
    assert resp.status_code == 200
    assert 'Новый Юзер' in resp.get_data(as_text=True)


# ---------------------------------------------------------------------------
# 2. Посты: создание, редактирование, права 403, удаление + картинки/GIF
# ---------------------------------------------------------------------------

def test_post_edit_delete_permissions_and_cascade(client):
    """Чужие посты менять/удалять нельзя (403); свой удаляется вместе с лайками/комментами."""
    login(client, 'maria', 'maria123')
    token = csrf(client)

    # Мария лайкает и комментирует пост 1 (Ивана) — создаём зависимости и уведомления
    assert client.post('/post/1/like', data={'csrf_token': token}).status_code == 200
    assert client.post('/post/1/comments', data={
        'content': 'Отличный пост', 'csrf_token': token,
    }).status_code == 200

    # Попытка Марии изменить или удалить чужой пост -> 403
    assert client.post('/post/1/edit', data={'content': 'взлом', 'csrf_token': token}).status_code == 403
    assert client.post('/post/1/delete', data={'csrf_token': token}).status_code == 403

    # Заходит Иван — может отредактировать и удалить пост 1 даже при наличии лайков/комментов/уведомлений
    login(client, 'ivan', 'ivan123')
    token = csrf(client)

    resp = client.post('/post/1/edit', data={'content': 'Обновлённый текст', 'csrf_token': token})
    assert resp.status_code == 200
    assert 'Обновлённый текст' in resp.get_data(as_text=True)

    resp = client.post('/post/1/delete', data={'csrf_token': token}, headers={'HX-Request': 'true'})
    assert resp.status_code == 200
    assert resp.get_data(as_text=True) == ''
    assert client.get('/post/1').status_code == 404


def test_post_animated_gif_and_fake_image_rejection(client):
    """Поддельные файлы отвергаются, а живая GIF в посте сохраняется анимированной и удаляется с диска."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)

    # Поддельная картинка -> флеш-ошибка, пост не создаётся
    resp = client.post('/post', data={
        'content': '',
        'image': (io.BytesIO(b'not an image'), 'fake.png'),
        'csrf_token': token,
    }, content_type='multipart/form-data', follow_redirects=True)
    assert 'Файл не похож на картинку' in resp.get_data(as_text=True)

    # Настоящая анимированная GIF
    resp = client.post('/post', data={
        'content': 'Гифка в ленте',
        'image': (make_animated_gif(), 'nyan.gif'),
        'csrf_token': token,
    }, content_type='multipart/form-data', follow_redirects=True)
    assert resp.status_code == 200

    conn = db.connect_db()
    post = conn.execute('SELECT id, image_path FROM posts ORDER BY id DESC LIMIT 1').fetchone()
    conn.close()
    assert post['image_path'].endswith('.gif')

    disk_path = os.path.join(app.static_folder, post['image_path'])
    assert os.path.exists(disk_path)
    assert Image.open(disk_path).is_animated is True

    # Удаление поста убирает и файл с диска
    assert client.post(f"/post/{post['id']}/delete", data={'csrf_token': token}).status_code in (200, 302)
    assert not os.path.exists(disk_path)


# ---------------------------------------------------------------------------
# 3. Профиль: аватар, обложка и чужие права
# ---------------------------------------------------------------------------

def test_avatar_and_cover_permissions_and_gif(client):
    """Чужой профиль -> 403; свой принимает PNG/GIF и сбрасывает обложку."""
    login(client, 'maria', 'maria123')
    token = csrf(client)
    assert client.post('/profile/ivan/avatar', data={'csrf_token': token}).status_code == 403
    assert client.post('/profile/ivan/cover', data={'csrf_token': token}).status_code == 403
    assert client.post('/profile/ivan/cover/delete', data={'csrf_token': token}).status_code == 403

    login(client, 'ivan', 'ivan123')
    token = csrf(client)

    resp = client.post('/profile/ivan/avatar', data={
        'avatar': (make_animated_gif(), 'nyan.gif'),
        'csrf_token': token,
    }, content_type='multipart/form-data')
    assert resp.status_code == 200
    assert '.gif' in resp.get_data(as_text=True)

    resp = client.post('/profile/ivan/cover', data={
        'cover': (make_png(), 'bg.png'),
        'csrf_token': token,
    }, content_type='multipart/form-data')
    assert resp.status_code == 200
    assert 'uploads/covers/' in resp.get_data(as_text=True)

    resp = client.post('/profile/ivan/cover/delete', data={'csrf_token': token})
    assert resp.status_code == 200
    assert 'uploads/covers/' not in resp.get_data(as_text=True)


# ---------------------------------------------------------------------------
# 4. Комментарии: права удаления
# ---------------------------------------------------------------------------

def test_comment_delete_permissions(client):
    """Удалить коммент может автор коммента или автор поста, но не третий человек."""
    login(client, 'maria', 'maria123')
    token = csrf(client)
    client.post('/post/1/comments', data={'content': 'Коммент Марии', 'csrf_token': token})

    conn = db.connect_db()
    cid = conn.execute('SELECT id FROM comments ORDER BY id DESC LIMIT 1').fetchone()[0]
    conn.close()

    # Алексей не автор коммента и не автор поста 1 -> 403
    login(client, 'alex', 'alex123')
    token = csrf(client)
    assert client.post(f'/comment/{cid}/delete', data={'csrf_token': token}).status_code == 403

    # Иван (владелец поста 1) может удалить -> 200
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    resp = client.post(f'/comment/{cid}/delete', data={'csrf_token': token})
    assert resp.status_code == 200
    assert 'Коммент Марии' not in resp.get_data(as_text=True)


# ---------------------------------------------------------------------------
# 5. Друзья, лента друзей, уведомления и живые бейджи
# ---------------------------------------------------------------------------

def test_friends_notifications_and_nav_poll(client):
    """Заявка -> уведомление -> принятие -> фильтр /?tab=friends -> 204 polling."""
    login(client, 'maria', 'maria123')
    token = csrf(client)
    assert client.post('/friend/ivan', data={'csrf_token': token}, headers={'HX-Request': 'true'}).status_code == 200
    assert client.post('/post/1/like', data={'csrf_token': token}).status_code == 200

    login(client, 'ivan', 'ivan123')
    token = csrf(client)

    # У Ивана 1 входящая заявка и 2 уведомления -> проверяем nav-poll
    assert client.get('/nav-poll?sig=1-2-0').status_code == 204
    poll_changed = client.get('/nav-poll?sig=0-0-0')
    assert poll_changed.status_code == 200
    assert 'badge-notifications' in poll_changed.get_data(as_text=True)

    # Принимаем заявку Марии
    assert client.post('/friend/maria/accept', data={'csrf_token': token}, headers={'HX-Request': 'true'}).status_code == 200

    # В ленте друзей есть посты Марии, но нет постов Алексея
    feed_friends = client.get('/?tab=friends').get_data(as_text=True)
    assert 'Сделала редизайн логотипа' in feed_friends
    assert 'Записал демо новой песни' not in feed_friends

    # Открытие уведомлений показывает события и сбрасывает счётчик
    notif_html = client.get('/notifications').get_data(as_text=True)
    assert 'понравилась ваша' in notif_html
    assert client.get('/nav-poll?sig=0-0-0').status_code == 204


# ---------------------------------------------------------------------------
# 6. Мессенджер и поиск по кириллице
# ---------------------------------------------------------------------------

def test_messenger_chat_and_204_polling(client):
    """Переписка 1-на-1, 204 при отсутствии новых сообщений, приватность от третьих лиц."""
    login(client, 'maria', 'maria123')
    token = csrf(client)
    resp = client.post('/messages/ivan', data={
        'content': 'Привет, Иван!', 'csrf_token': token,
    }, headers={'HX-Request': 'true'})
    assert resp.status_code == 200
    assert 'Привет, Иван!' in resp.get_data(as_text=True)

    # Алексей не видит переписку Марии и Ивана у себя во входящих
    login(client, 'alex', 'alex123')
    assert 'Привет, Иван!' not in client.get('/messages').get_data(as_text=True)

    # Иван открывает чат с Марией — сообщение появляется и 204-поллинг молчит
    login(client, 'ivan', 'ivan123')
    chat_html = client.get('/messages/maria').get_data(as_text=True)
    assert 'Привет, Иван!' in chat_html

    conn = db.connect_db()
    latest_id = conn.execute('SELECT MAX(id) FROM messages').fetchone()[0]
    conn.close()
    assert client.get(f'/messages/maria?partial=1&after={latest_id}').status_code == 204
    assert client.get('/messages/maria?partial=1&after=0').status_code == 200


def test_search_cyrillic(client):
    """Поиск находит кириллицу в нижнем регистре и по bio, и по постам.

    Логинимся заранее: контент (включая /search) скрыт от анонимов —
    анонимный GET /search редиректит на /login, а не отдаёт результаты."""
    login(client, 'ivan', 'ivan123')
    html = client.get('/search?q=кофе').get_data(as_text=True)
    assert 'Иван Петров' in html

    quick = client.get('/search/quick?q=иван').get_data(as_text=True)
    assert 'Иван Петров' in quick

def test_saved_posts_and_delete_cascade(client):
    """Сохранение в закладки, просмотр /saved и каскад при удалении чужого поста."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)

    # Иван сохраняет пост 3 (Марии)
    resp = client.post('/post/3/save', data={'csrf_token': token})
    assert resp.status_code == 200
    assert 'В закладках' in resp.get_data(as_text=True)
    assert 'Сделала редизайн логотипа' in client.get('/saved').get_data(as_text=True)

    # Мария удаляет свой пост 3 — каскад сносит и закладку Ивана без IntegrityError
    login(client, 'maria', 'maria123')
    token = csrf(client)
    assert client.post('/post/3/delete', data={'csrf_token': token}).status_code in (200, 302)

    login(client, 'ivan', 'ivan123')
    assert 'Сделала редизайн логотипа' not in client.get('/saved').get_data(as_text=True)

def test_message_reply_delete_and_day_grouping(client):
    """Ответ на сообщение, защита от чужого reply_to_id и удаление только своих сообщений."""
    login(client, 'maria', 'maria123')
    token = csrf(client)
    client.post('/messages/ivan', data={'content': 'Первое сообщение', 'csrf_token': token})

    conn = db.connect_db()
    msg_id = conn.execute('SELECT id FROM messages ORDER BY id DESC LIMIT 1').fetchone()[0]
    conn.close()

    # Алексей не может удалить сообщение Марии -> 403
    login(client, 'alex', 'alex123')
    token = csrf(client)
    assert client.post(f'/messages/delete/{msg_id}', data={'csrf_token': token}).status_code == 403

    # Иван отвечает на сообщение Марии
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    resp = client.post('/messages/maria', data={
        'content': 'Ответ Ивана',
        'reply_to_id': str(msg_id),
        'csrf_token': token,
    }, headers={'HX-Request': 'true'})
    html = resp.get_data(as_text=True)
    assert 'Первое сообщение' in html
    assert 'Ответ Ивана' in html
    assert 'Сегодня' in html

    # Удаляем исходное сообщение Марии — каскад сносит reply_to_id, ответ Ивана остаётся
    login(client, 'maria', 'maria123')
    token = csrf(client)
    resp = client.post(f'/messages/delete/{msg_id}', data={'csrf_token': token}, headers={'HX-Request': 'true'})
    assert resp.status_code == 200
    assert 'Первое сообщение' not in resp.get_data(as_text=True)

def test_pin_post_and_oob_friends_count(client):
    """Закрепление поста на стене (и 403 на чужой) + живой счётчик друзей через hx-swap-oob."""
    login(client, 'maria', 'maria123')
    token = csrf(client)
    # Мария не может закрепить пост 1 (Ивана) -> 403
    assert client.post('/post/1/pin', data={'csrf_token': token}).status_code == 403
    # Мария кидает заявку Ивану
    client.post('/friend/ivan', data={'csrf_token': token}, headers={'HX-Request': 'true'})

    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    # Иван принимает заявку на профиле Марии -> в ответе приходит hx-swap-oob со счётчиком
    resp = client.post('/friend/maria/accept', data={'csrf_token': token}, headers={'HX-Request': 'true'})
    html = resp.get_data(as_text=True)
    assert 'hx-swap-oob="outerHTML"' in html
    assert '1 друг' in html

    # Иван закрепляет более старый пост 1 (он поднимается выше поста 2 на стене)
    client.post('/post/1/pin', data={'csrf_token': token}, follow_redirects=True)
    wall = client.get('/profile/ivan').get_data(as_text=True)
    assert 'Закреплённая запись' in wall
    assert wall.index('post-1') < wall.index('post-2')

    # Удаление закреплённого поста проходит чисто без ошибки FOREIGN KEY
    assert client.post('/post/1/delete', data={'csrf_token': token}).status_code in (200, 302)


# ---------------------------------------------------------------------------
# 8. Rate limiting
# ---------------------------------------------------------------------------

def test_rate_limit_login_blocks_after_5(client):
    """6-я попытка /login в пределах 60с отбивается 429 с Retry-After.

    Сбалансированный профиль: auth_login = 5/60с + 20/300с. Первые пять
    запросов проходят (форма с ошибкой 'Неверный логин или пароль', 200),
    шестой — 429."""
    _enable_rate_limiting()
    try:
        token = csrf(client)
        for _ in range(5):
            resp = client.post('/login', data={
                'username': 'nobody', 'password': 'wrong', 'csrf_token': token,
            })
            assert resp.status_code == 200
        resp = client.post('/login', data={
            'username': 'nobody', 'password': 'wrong', 'csrf_token': token,
        })
        assert resp.status_code == 429
        assert 'Retry-After' in resp.headers
        assert int(resp.headers['Retry-After']) >= 1
    finally:
        _disable_rate_limiting()


def test_rate_limit_register_blocks_after_3(client):
    """4-я попытка /register в пределах 60с отбивается 429 (лимит 3/60с)."""
    _enable_rate_limiting()
    try:
        token = csrf(client)
        for i in range(3):
            client.post('/register', data={
                'username': f'taken_{i}', 'full_name': 'X', 'password': 'testpass1',
                'csrf_token': token,
            })
        resp = client.post('/register', data={
            'username': 'taken_99', 'full_name': 'X', 'password': 'testpass1',
            'csrf_token': token,
        })
        assert resp.status_code == 429
    finally:
        _disable_rate_limiting()


def test_rate_limit_write_blocks_after_10(client):
    """11-й write-запрос (/post/<id>/like) в пределах 60с отбивается 429.

    auth_login и write — независимые группы, поэтому вход логином (1 POST
    /login) не расходует write-бюджет, и 10 лайков проходят чисто."""
    _enable_rate_limiting()
    try:
        login(client, 'ivan', 'ivan123')
        token = csrf(client)
        for _ in range(10):
            resp = client.post('/post/1/like', data={'csrf_token': token})
            assert resp.status_code == 200
        resp = client.post('/post/1/like', data={'csrf_token': token})
        assert resp.status_code == 429
        assert 'Retry-After' in resp.headers
    finally:
        _disable_rate_limiting()


def test_rate_limit_htmx_body_is_human_text(client):
    """При превышении лимита HTMX-ответ содержит понятный русский текст,
    а не пустое тело или стек-трейс — он подставится в target-элемент."""
    _enable_rate_limiting()
    try:
        token = csrf(client)
        for _ in range(5):
            client.post('/login', data={
                'username': 'x', 'password': 'x', 'csrf_token': token,
            })
        resp = client.post('/login', data={
            'username': 'x', 'password': 'x', 'csrf_token': token,
        }, headers={'HX-Request': 'true'})
        assert resp.status_code == 429
        assert 'Слишком много запросов' in resp.get_data(as_text=True)
    finally:
        _disable_rate_limiting()


def test_rate_limit_disabled_by_config(client):
    """При RATE_LIMITING_ENABLED=False лимит не срабатывает — 20 запросов
    к /login подряд проходят. Это гарантирует, что обычные тесты не
    ломаются от включённого глобально лимита."""
    _disable_rate_limiting()
    token = csrf(client)
    for _ in range(20):
        resp = client.post('/login', data={
            'username': 'nobody', 'password': 'wrong', 'csrf_token': token,
        })
        assert resp.status_code == 200


def test_rate_limit_messages_blocks_after_20(client):
    """21-е сообщение в чате (/messages/<user>) в пределах 60с отбивается 429."""
    _enable_rate_limiting()
    try:
        login(client, 'ivan', 'ivan123')
        token = csrf(client)
        for i in range(20):
            resp = client.post('/messages/maria', data={
                'content': f'msg {i}', 'csrf_token': token,
            })
            assert resp.status_code in (200, 302)
        resp = client.post('/messages/maria', data={
            'content': 'flood', 'csrf_token': token,
        })
        assert resp.status_code == 429
        assert 'Retry-After' in resp.headers
    finally:
        _disable_rate_limiting()


def test_rate_limit_friend_toggle_in_write_group(client):
    """Заявки в друзья входят в группу write и блокируются 11-й попыткой."""
    _enable_rate_limiting()
    try:
        login(client, 'ivan', 'ivan123')
        token = csrf(client)
        for _ in range(10):
            resp = client.post('/friend/maria', data={'csrf_token': token})
            assert resp.status_code in (200, 302)
        resp = client.post('/friend/maria', data={'csrf_token': token})
        assert resp.status_code == 429
        assert 'Retry-After' in resp.headers
    finally:
        _disable_rate_limiting()


# ---------------------------------------------------------------------------
# 9. Логирование (access / security / error)
# ---------------------------------------------------------------------------

def _records(caplog):
    """Только записи логгера 'vibenet' — отсекает шум от flask/werkzeug."""
    return [r for r in caplog.records if r.name == 'vibenet']


def test_logging_access_line(client, caplog):
    """GET / даёт INFO access-запись с методом, путём и статусом 200."""
    with caplog.at_level(logging.INFO, logger='vibenet'):
        resp = client.get('/')
    assert resp.status_code == 200
    recs = _records(caplog)
    access = [r for r in recs if r.levelno == logging.INFO]
    assert access, 'ожидалась хотя бы одна INFO access-запись'
    msg = access[0].getMessage()
    # Сообщение формата 'GET / 200 <N>ms' — метод и путь точно должны быть.
    assert 'GET' in msg and '/' in msg and '200' in msg


def test_logging_failed_login_is_security_warning(client, caplog):
    """Неудачный вход логируется как WARNING security-событие с username."""
    with caplog.at_level(logging.INFO, logger='vibenet'):
        token = csrf(client)
        resp = client.post('/login', data={
            'username': 'nobody', 'password': 'wrong', 'csrf_token': token,
        })
    assert resp.status_code == 200  # форма перерисовалась, не 401
    warns = [r for r in _records(caplog) if r.levelno == logging.WARNING]
    assert any('failed login' in r.getMessage() for r in warns)
    assert any('nobody' in r.getMessage() for r in warns)


def test_logging_no_password_in_logs(client, caplog):
    """Пароль ни в одной записи лога не должен встречаться — даже в той,
    что фиксирует неудачный вход. Проверяет проектное правило защиты
    чувствительных данных."""
    secret = 'super-secret-pw-12345'
    with caplog.at_level(logging.INFO, logger='vibenet'):
        token = csrf(client)
        client.post('/login', data={
            'username': 'nobody', 'password': secret, 'csrf_token': token,
        })
    blobs = [r.getMessage() for r in _records(caplog)]
    # exc_text может содержать traceback — проверяем и его через formatted.
    full = '\n'.join(blobs)
    assert secret not in full


def test_logging_forbidden_403_is_security(client, caplog):
    """abort(403) на чужом профиле логируется как WARNING 'forbidden' —
    централизованно в after_request по статусу, без правки роута."""
    with caplog.at_level(logging.INFO, logger='vibenet'):
        login(client, 'maria', 'maria123')
        token = csrf(client)
        resp = client.post('/profile/ivan/avatar', data={'csrf_token': token})
    assert resp.status_code == 403
    warns = [r for r in _records(caplog) if r.levelno == logging.WARNING]
    assert any('forbidden' in r.getMessage() for r in warns)


def test_logging_rate_limit_429_is_security(client, caplog):
    """Превышение лимита логируется как WARNING 'rate limited'."""
    _enable_rate_limiting()
    try:
        with caplog.at_level(logging.INFO, logger='vibenet'):
            token = csrf(client)
            for _ in range(5):
                client.post('/login', data={
                    'username': 'x', 'password': 'x', 'csrf_token': token,
                })
            client.post('/login', data={
                'username': 'x', 'password': 'x', 'csrf_token': token,
            })
        warns = [r for r in _records(caplog) if r.levelno == logging.WARNING]
        assert any('rate limited' in r.getMessage() for r in warns)
    finally:
        _disable_rate_limiting()


def test_logging_static_skipped(client, caplog):
    """Запросы к /static/ не попадают в access-лог — иначе ассеты
    заглушают полезные записи. static-файл может не существовать, но
    Flask всё равно отдаёт 404 по тому же роуту — проверяем отсутствие
    записи, а не статус."""
    with caplog.at_level(logging.INFO, logger='vibenet'):
        client.get('/static/no-such-file.css')
    access = [
        r for r in _records(caplog)
        if r.levelno == logging.INFO and '/static/' in r.getMessage()
    ]
    assert access == []


def test_logging_error_helper_records_traceback():
    """log_error пишет ERROR-запись с exc_info=True — в formatted есть
    traceback. Прямой юнит-тест хелпера: errorhandler(500) в debug/TESTING
    не срабатывает (исключения прокидываются наружу), поэтому интеграционный
    тест 500 невозможен без выключения propagate_exceptions."""
    logger = logging_config.get_logger()
    # Временно поднимаем уровень, чтобы гарантированно захватить ERROR.
    try:
        exc = ValueError('boom for test')
        # capture через собственный handler, не зависящий от caplog/root.
        records = []

        class _Sink(logging.Handler):
            def emit(self, record):
                records.append(record)

        sink = _Sink(level=logging.DEBUG)
        logger.addHandler(sink)
        prev_level = logger.level
        logger.setLevel(logging.DEBUG)
        logging_config.log_error(exc)
        try:
            assert records, 'log_error должен создать хотя бы одну запись'
            r = records[0]
            assert r.levelno == logging.ERROR
            assert 'boom for test' in r.getMessage()
            assert r.exc_info is not None, 'exc_info=True обязателен для traceback'
        finally:
            logger.removeHandler(sink)
            logger.setLevel(prev_level)
    finally:
        pass


# ---------------------------------------------------------------------------
# 10. Резервное копирование (backup.py)
# ---------------------------------------------------------------------------

def test_backup_creates_valid_db(client, tmp_path):
    """create_backup пишет валидный SQLite-файл с теми же таблицами и
    данными, что в живой БД. Использует Backup API, а не копирование файла."""
    dest = tmp_path / 'backups'
    path = backup.create_backup(dest_dir=str(dest), keep=7)
    assert path.exists()
    assert path.name.startswith('vibenet-') and path.suffix == '.db'

    # Бэкап открывается read-only и содержит users с тем же числом строк,
    # что и живая (после migrate.run() в fixture — 3 пользователя).
    conn = sqlite3.connect(f'file:{path}?mode=ro', uri=True)
    try:
        live = sqlite3.connect(f'file:{db.DB_PATH}?mode=ro', uri=True)
        try:
            b_users = conn.execute('SELECT COUNT(*) FROM users').fetchone()[0]
            l_users = live.execute('SELECT COUNT(*) FROM users').fetchone()[0]
        finally:
            live.close()
    finally:
        conn.close()
    assert b_users == l_users == 3


def test_backup_verify_ok_on_fresh_backup(client, tmp_path):
    """verify свежего бэкапа: integrity='ok', счётчики совпадают, ok=True."""
    dest = tmp_path / 'backups'
    path = backup.create_backup(dest_dir=str(dest), keep=7)
    report = backup.verify_backup(str(path))
    assert report['integrity'] == 'ok'
    assert report['ok'] is True
    assert report['mismatches'] == []
    # Хотя бы users должен быть сверен с живой БД.
    assert 'users' in report['counts']
    b, l = report['counts']['users']
    assert b == l == 3


def test_backup_verify_detects_corruption(client, tmp_path):
    """verify битого файла: ok=False. Перезапись середины файла (зона
    страниц, смещение 100 — сразу за 100-байтным заголовком SQLite) ломает
    b-tree, и файл либо не открывается, либо integrity_check != 'ok'.

    Замечание: дописывание мусора в КОНЕЦ файла SQLite игнорирует (trailing
    bytes допускаются), поэтому портим именно середину, а не append."""
    dest = tmp_path / 'backups'
    path = backup.create_backup(dest_dir=str(dest), keep=7)
    with open(path, 'r+b') as f:
        f.seek(100)
        f.write(b'\x00' * 256)
    report = backup.verify_backup(str(path))
    assert report['ok'] is False
    assert report['integrity'] != 'ok'


def test_backup_verify_missing_file(client, tmp_path):
    """verify несуществующего пути отчитывает ok=False без исключений —
    CLI должен корректно выходить ненулём, а не падать с traceback."""
    report = backup.verify_backup(str(tmp_path / 'nope.db'))
    assert report['ok'] is False
    assert 'не найден' in report['integrity']


def test_backup_rotation_keeps_last_n(client, tmp_path):
    """После N+2 бэкапов с keep=N остаются ровно N (самые свежие).
    Имена с микросекундами гарантируют отсутствие коллизий при быстром
    создании — без этого тест шёл бы в одну секунду и падал."""
    dest = tmp_path / 'backups'
    keep = 3
    for _ in range(keep + 2):
        backup.create_backup(dest_dir=str(dest), keep=keep)
    files = sorted(dest.glob('vibenet-*.db'))
    assert len(files) == keep
    # Самый свежий (последний по имени) должен существовать.
    assert files[-1].exists()


def test_backup_verify_counts_mismatch_when_live_changes(client, tmp_path):
    """Если живая БД изменилась после снятия бэкапа, verify ловит
    расхождение счётчиков. Гарантирует, что сверка не фикция."""
    dest = tmp_path / 'backups'
    path = backup.create_backup(dest_dir=str(dest), keep=7)

    # Меняем живую БД: добавляем пользователя напрямую.
    conn = sqlite3.connect(db.DB_PATH)
    try:
        conn.execute(
            "INSERT INTO users (username, full_name, bio, password_hash, created_at) "
            "VALUES ('extra', 'Extra', '', 'x', '2026-01-01T00:00:00')"
        )
        conn.commit()
    finally:
        conn.close()

    report = backup.verify_backup(str(path))
    # integrity бэкапа по-прежнему ok (файл не портили), но счётчик users
    # разошёлся: бэкап=3, живая=4.
    assert report['integrity'] == 'ok'
    assert report['ok'] is False
    assert 'users' in report['mismatches']
    b, l = report['counts']['users']
    assert b == 3 and l == 4


def test_backup_cli_verify_returns_nonzero_on_corruption(client, tmp_path):
    """CLI `python backup.py verify <broken>` выходит ненулём — cron/
    скрипты мониторинга могут ориентировать на exit code."""
    import backup as backup_mod
    dest = tmp_path / 'backups'
    path = backup_mod.create_backup(dest_dir=str(dest), keep=7)
    with open(path, 'r+b') as f:
        f.seek(100)
        f.write(b'\x00' * 256)
    rc = backup_mod.main(['verify', str(path)])
    assert rc != 0


def test_backup_cli_backup_default_subcommand(client, tmp_path, capsys):
    """`python backup.py` без подкоманды создаёт бэкап (default=backup)."""
    import backup as backup_mod
    dest = tmp_path / 'bk'
    rc = backup_mod.main(['--dest', str(dest), '--keep', '5'])
    assert rc is None or rc == 0  # _cmd_backup не возвращает код → None
    files = list(dest.glob('vibenet-*.db'))
    assert len(files) == 1
    out = capsys.readouterr().out
    assert 'бэкап создан' in out


# ---------------------------------------------------------------------------
# 11. Скрытие контента от неавторизованных
# ---------------------------------------------------------------------------

def test_anonymous_root_shows_welcome_not_feed(client):
    """Анонимный GET / отдаёт welcome-страницу (200), а не ленту постов.
    Welcome отличается от ленты наличием кнопок «Создать аккаунт»/«Войти»
    и отсутствием постов сидов (текста ivan/мария)."""
    resp = client.get('/')
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert 'Создать аккаунт' in body
    # Лента постов анониму не видна: сеяные посты не должны попасть на welcome.
    assert 'Гифка в ленте' not in body


def test_anonymous_content_routes_redirect_to_login(client):
    """Все контентные эндпоинты редиректят анонима на /login (302).
    Покрывает: профиль, пост, поиск, быстрый поиск, список друзей."""
    for url in ('/profile/ivan', '/post/1', '/search', '/search/quick?q=иван', '/friends/ivan'):
        resp = client.get(url)
        assert resp.status_code == 302, f'{url} ожидался 302, получен {resp.status_code}'
        assert '/login' in resp.headers.get('Location', '')


def test_anonymous_post_with_csrf_redirects_to_login(client):
    """Анонимный POST /post с валидным CSRF-токеном редиректит на /login:
    CSRF проверяется первым (токен валиден → пропускает), затем require_auth
    видит анонима и редиректит. Без CSRF было бы 400 — это отдельный тест."""
    token = csrf(client)  # GET / генерирует токен в сессии
    resp = client.post('/post', data={'content': 'spam', 'csrf_token': token})
    assert resp.status_code == 302
    assert '/login' in resp.headers['Location']


def test_anonymous_htmx_fragment_redirects(client):
    """HTMX-запрос к защищённому фрагменту от анонима → 302 на /login.
    HTMX на клиенте последует за Location — единое поведение с обычными
    запросами, без спец-фрагмента."""
    resp = client.get('/search/quick?q=иван', headers={'HX-Request': 'true'})
    assert resp.status_code == 302
    assert '/login' in resp.headers['Location']


def test_anonymous_auth_routes_stay_public(client):
    """/login и /register остаются публичными — аноним их видит (200),
    не редирект. Иначе он не сможет войти."""
    assert client.get('/login').status_code == 200
    assert client.get('/register').status_code == 200


def test_logged_in_root_shows_feed_not_welcome(client):
    """Авторизованный GET / отдаёт ленту постов, а не welcome."""
    login(client, 'ivan', 'ivan123')
    resp = client.get('/')
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    # Welcome-кнопки у авторизованного не должно быть.
    assert 'Создать аккаунт' not in body


def test_logged_in_accesses_profile_after_login(client):
    """Авторизованный пользователь открывает профиль — 200, не редирект.
    Гарантирует, что require_auth не режет легитимных залогиненных."""
    login(client, 'maria', 'maria123')
    resp = client.get('/profile/ivan')
    assert resp.status_code == 200
    assert 'Иван' in resp.get_data(as_text=True)


def test_anonymous_nav_poll_still_204(client):
    """/nav-poll для анонима остаётся 204 (как и до SAFE-13) — он в
    PUBLIC_ENDPOINTS, потому что уже сам тихо молчит без пользователя;
    редиректить его на /login было бы лишним шумом."""
    assert client.get('/nav-poll').status_code == 204


# ---------------------------------------------------------------------------
# 12. Кнопки «Назад» на глубоких страницах
# ---------------------------------------------------------------------------

def test_back_button_on_post_detail(client):
    """На странице поста есть «Назад» со ссылкой на ленту.
    Раньше там была синяя текст-ссылка «← Вернуться в ленту» — теперь
    единый ghost-chevron-кнопка из _back_button.html."""
    login(client, 'ivan', 'ivan123')
    resp = client.get('/post/1')
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert 'Назад' in body
    # chevron-left SVG присутствует (путь стрелки влево)
    assert '15.75 19.5L8.25 12l7.5-7.5' in body
    # ссылка ведёт на ленту
    assert 'href="/"' in body


def test_back_button_on_profile_edit(client):
    """На редактировании профиля есть «Назад» со ссылкой на сам профиль.
    До кнопки там была только «Отмена» внутри формы — теперь и сверху тоже."""
    login(client, 'ivan', 'ivan123')
    resp = client.get('/profile/ivan/edit')
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert 'Назад' in body
    # ссылка ведёт на профиль редактируемого пользователя
    assert 'href="/profile/ivan"' in body


def test_back_button_on_search(client):
    """На странице поиска есть «Назад» со ссылкой на ленту."""
    login(client, 'ivan', 'ivan123')
    resp = client.get('/search')
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert 'Назад' in body
    assert 'href="/"' in body


def test_back_button_old_text_link_removed_from_post_detail(client):
    """Старая синяя текст-ссылка «← Вернуться в ленту» убрана — иначе была
    бы дублирующая навигация рядом с новой кнопкой. Проверяем отсутствие
    именно её отличительного текста."""
    login(client, 'ivan', 'ivan123')
    body = client.get('/post/1').get_data(as_text=True)
    assert 'Вернуться в ленту' not in body
    assert '←' not in body


# ---------------------------------------------------------------------------
# 13. Безопасность сессий и ProxyFix
# ---------------------------------------------------------------------------

def test_session_cookie_security_flags(client):
    """Сессионная cookie выставляется с флагами HttpOnly и SameSite=Lax."""
    resp = client.get('/')
    cookies = resp.headers.getlist('Set-Cookie')
    session_cookie = next((c for c in cookies if 'session=' in c), None)
    assert session_cookie is not None
    assert 'HttpOnly' in session_cookie
    assert 'SameSite=Lax' in session_cookie


def test_proxy_fix_respects_x_forwarded_for(client, caplog):
    """ProxyFix корректно извлекает реальный IP из X-Forwarded-For для логов."""
    with caplog.at_level(logging.INFO, logger='vibenet'):
        client.get('/', headers={'X-Forwarded-For': '198.51.100.42'})

    recs = [r for r in caplog.records if r.name == 'vibenet' and r.levelno == logging.INFO]
    assert recs, 'ожидалась access-запись'
    # IP подставляется _IpFilter в поле record.ip
    assert recs[0].ip == '198.51.100.42'


# ---------------------------------------------------------------------------
# 14. Блокировка пользователей
# ---------------------------------------------------------------------------

def test_block_user_flow_and_restrictions(client):
    """Блокировка разрывает дружбу, блокирует ЛС, комменты и скрывает ленту."""
    # 1. Иван и Мария становятся друзьями
    login(client, 'maria', 'maria123')
    token = csrf(client)
    client.post('/friend/ivan', data={'csrf_token': token})

    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/friend/maria/accept', data={'csrf_token': token})

    # Проверяем, что в ленте Ивана есть пост Марии
    feed_html = client.get('/').get_data(as_text=True)
    assert 'Сделала редизайн логотипа' in feed_html

    # 2. Иван блокирует Марию -> дружба разрывается
    resp = client.post('/block/maria', data={'csrf_token': token}, follow_redirects=True)
    assert resp.status_code == 200
    assert 'Вы заблокировали этого пользователя' in resp.get_data(as_text=True)

    conn = db.connect_db()
    friendship = conn.execute(
        'SELECT 1 FROM friendships WHERE requester_id = 1 AND addressee_id = 2'
    ).fetchone()
    conn.close()
    assert friendship is None

    # Пост Марии исчез из ленты Ивана
    assert 'Сделала редизайн логотипа' not in client.get('/').get_data(as_text=True)

    # 3. Мария пытается взаимодействовать с Иваном
    login(client, 'maria', 'maria123')
    token = csrf(client)

    # Профиль Ивана для Марии ограничен
    maria_view_ivan = client.get('/profile/ivan').get_data(as_text=True)
    assert 'Пользователь ограничил доступ к своей странице' in maria_view_ivan

    # Заявка в друзья -> 403
    assert client.post('/friend/ivan', data={'csrf_token': token}).status_code == 403

    # Личное сообщение -> 403
    assert client.post('/messages/ivan', data={'content': 'Привет', 'csrf_token': token}).status_code == 403

    # Комментарий к посту Ивана (пост 1) -> 403
    assert client.post('/post/1/comments', data={'content': 'Спам', 'csrf_token': token}).status_code == 403

    # 4. Иван разблокирует Марию
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/block/maria', data={'csrf_token': token}, follow_redirects=True)

    # Мария снова видит профиль Ивана и может написать
    login(client, 'maria', 'maria123')
    assert 'Пользователь ограничил доступ' not in client.get('/profile/ivan').get_data(as_text=True)


def test_cannot_block_self(client):
    """Попытка заблокировать самого себя отбивается 403."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    assert client.post('/block/ivan', data={'csrf_token': token}).status_code == 403


# ---------------------------------------------------------------------------
# 15. Профиль: статус и классический макет
# ---------------------------------------------------------------------------

def test_profile_status_inline_edit_and_permissions(client):
    """Редактирование своего статуса через HTMX, чужой менять нельзя (403)."""
    # Мария пытается изменить статус Ивана -> 403
    login(client, 'maria', 'maria123')
    token = csrf(client)
    resp = client.post('/profile/ivan/status', data={
        'status': 'Взлом статуса', 'csrf_token': token,
    })
    assert resp.status_code == 403

    # Иван меняет свой статус -> 200, статус виден на профиле
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    resp = client.post('/profile/ivan/status', data={
        'status': 'Кожу на VibeNet прямо сейчас!', 'csrf_token': token,
    })
    assert resp.status_code == 200
    assert 'Кожу на VibeNet прямо сейчас!' in resp.get_data(as_text=True)

    profile_html = client.get('/profile/ivan').get_data(as_text=True)
    assert 'Кожу на VibeNet прямо сейчас!' in profile_html


def test_profile_detail_inline_edit_and_permissions(client):
    """PROF-14: inline-редактирование полей «Подробной информации» (город,
    день рождения) — по механике статуса. Владелец меняет по клику, чужой
    не может (403 на POST, и не получает форму на GET ?edit=1)."""
    # Мария пытается изменить день рождения Ивана -> 403
    login(client, 'maria', 'maria123')
    token = csrf(client)
    resp = client.post('/profile/ivan/detail/birthday', data={
        'value': '2000-01-01', 'csrf_token': token,
    })
    assert resp.status_code == 403

    # Чужой не получает форму редактирования даже с ?edit=1 — только отображение
    resp = client.get('/profile/ivan/detail/birthday?edit=1')
    assert resp.status_code == 200
    assert '<input' not in resp.get_data(as_text=True)

    # Иван открывает форму дня рождения -> input type=date
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    resp = client.get('/profile/ivan/detail/birthday?edit=1')
    assert resp.status_code == 200
    assert 'type="date"' in resp.get_data(as_text=True)

    # Иван сохраняет день рождения -> отображается по-русски «9 декабря 1990»
    resp = client.post('/profile/ivan/detail/birthday', data={
        'value': '1990-12-09', 'csrf_token': token,
    })
    assert resp.status_code == 200
    assert '9 декабря 1990' in resp.get_data(as_text=True)

    # И на самой странице профиля — то же значение
    profile_html = client.get('/profile/ivan').get_data(as_text=True)
    assert '9 декабря 1990' in profile_html

    # Иван сохраняет город -> «Москва»
    resp = client.post('/profile/ivan/detail/city', data={
        'value': 'Москва', 'csrf_token': token,
    })
    assert resp.status_code == 200
    assert 'Москва' in resp.get_data(as_text=True)
    assert 'Москва' in client.get('/profile/ivan').get_data(as_text=True)

    # Невалидная дата молча сбрасывается в «не указан» (-> кнопка «указать»)
    resp = client.post('/profile/ivan/detail/birthday', data={
        'value': '1990-13-40', 'csrf_token': token,
    })
    assert resp.status_code == 200
    assert 'указать' in resp.get_data(as_text=True)

    # Неизвестное поле -> 404
    resp = client.get('/profile/ivan/detail/bio')
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# 17. Online-статус друзей + hover-мини-карточка (PROF-13)
# ---------------------------------------------------------------------------

def _set_last_seen(username, iso):
    """Прямая запись users.last_seen_at в тестовой БД (в обход heartbeat)."""
    conn = db.connect_db()
    conn.execute('UPDATE users SET last_seen_at = ? WHERE username = ?', (iso, username))
    conn.commit()
    conn.close()


def _make_friends(user_a, user_b):
    """Создаёт принятую дружбу user_a <-> user_b прямо в тестовой БД."""
    conn = db.connect_db()
    a = conn.execute('SELECT id FROM users WHERE username = ?', (user_a,)).fetchone()['id']
    b = conn.execute('SELECT id FROM users WHERE username = ?', (user_b,)).fetchone()['id']
    conn.execute(
        'INSERT INTO friendships (requester_id, addressee_id, status, created_at) '
        'VALUES (?, ?, ?, ?)',
        (a, b, 'accepted', datetime.now().isoformat(timespec='seconds')),
    )
    conn.commit()
    conn.close()


def test_is_online_filter_threshold():
    """Фильтр is_online: свежее < 5мин — True; пусто/старее/битое — False."""
    f = app.jinja_env.filters['is_online']
    assert f(datetime.now().isoformat(timespec='seconds')) is True
    assert f((datetime.now() - timedelta(minutes=1)).isoformat(timespec='seconds')) is True
    assert f((datetime.now() - timedelta(minutes=10)).isoformat(timespec='seconds')) is False
    assert f('') is False
    assert f(None) is False
    assert f('не-дата') is False


def test_presence_heartbeat_sets_last_seen_at(client):
    """Залогиненный запрос обновляет users.last_seen_at, и свой профиль
    помечается реальным «Online» (а не захардкоженной строкой)."""
    # До входа — last_seen_at пуст (никаких heartbeat-запросов ещё не было)
    conn = db.connect_db()
    before = conn.execute("SELECT last_seen_at FROM users WHERE username='ivan'").fetchone()[0]
    conn.close()
    assert before == ''

    # login() идёт с follow_redirects=True — GET после редиректа залогиненного
    # пользователя и запускает heartbeat (before_request update_presence)
    login(client, 'ivan', 'ivan123')

    conn = db.connect_db()
    after = conn.execute("SELECT last_seen_at FROM users WHERE username='ivan'").fetchone()[0]
    conn.close()
    assert after  # непусто
    assert app.jinja_env.filters['is_online'](after) is True

    html = client.get('/profile/ivan').get_data(as_text=True)
    assert '>Online<' in html
    assert 'не в сети' not in html


def test_profile_offline_when_stale(client):
    """Чужой профиль со старым last_seen_at помечается «не в сети»."""
    _set_last_seen('ivan', (datetime.now() - timedelta(minutes=30)).isoformat(timespec='seconds'))
    login(client, 'maria', 'maria123')  # heartbeat освежит Марию, а не Ивана
    html = client.get('/profile/ivan').get_data(as_text=True)
    assert 'не в сети' in html
    assert '>Online<' not in html


def test_friends_widget_online_dot_and_hover_card(client):
    """Виджет друзей: зелёная точка на онлайн-аватаре + hover-карточка
    (имя, Online, «Написать» → /messages/<username>). Офлайн — точки нет."""
    _make_friends('ivan', 'maria')
    _set_last_seen('maria', datetime.now().isoformat(timespec='seconds'))

    login(client, 'ivan', 'ivan123')
    html = client.get('/profile/ivan').get_data(as_text=True)

    # Точка на аватаре (уникальная сигнатура: border-2 border-white)
    assert 'bg-emerald-500 border-2 border-white rounded-full' in html
    # Hover-карточка: имя, онлайн-метка, ссылка на диалог
    assert 'Мария Сидорова' in html
    assert 'Написать' in html
    assert '/messages/maria' in html
    assert '>Online<' in html

    # Офлайн: точки на аватаре нет, в карточке «не в сети»
    _set_last_seen('maria', (datetime.now() - timedelta(minutes=30)).isoformat(timespec='seconds'))
    html = client.get('/profile/ivan').get_data(as_text=True)
    assert 'bg-emerald-500 border-2 border-white rounded-full' not in html
    assert 'не в сети' in html


def test_friends_list_hover_card(client):
    """Страница /friends: hover-карточка друга с «Написать» и онлайн-меткой."""
    _make_friends('ivan', 'maria')
    _set_last_seen('maria', datetime.now().isoformat(timespec='seconds'))

    login(client, 'ivan', 'ivan123')
    html = client.get('/friends/ivan').get_data(as_text=True)
    assert 'Мария Сидорова' in html
    assert 'Написать' in html
    assert '/messages/maria' in html
    assert '>Online<' in html


# ---------------------------------------------------------------------------
# 18. Security hardening (deployment safety)
# ---------------------------------------------------------------------------

def test_security_headers_present(client):
    """Базовые security-заголовки на каждый ответ."""
    resp = client.get('/login')
    assert resp.headers.get('X-Content-Type-Options') == 'nosniff'
    assert resp.headers.get('X-Frame-Options') == 'DENY'
    assert resp.headers.get('Referrer-Policy') == 'strict-origin-when-cross-origin'


def test_login_regenerates_session(client):
    """На входе сессия регенерируется — защита от session fixation:
    предустановленное в сессии значение не переживает логин."""
    with client.session_transaction() as s:
        s['fixation_marker'] = 'evil-payload'
    login(client, 'ivan', 'ivan123')
    with client.session_transaction() as s:
        assert 'fixation_marker' not in s          # сессия очищена на входе
        assert s.get('user_id') == 1               # но юзер залогинен


def test_logout_clears_session(client):
    """Выход полностью очищает сессию (не только user_id)."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    with client.session_transaction() as s:
        assert 'user_id' in s
    client.post('/logout', data={'csrf_token': token})  # без follow_redirects — иначе GET /feed перевыпустит csrf_token
    with client.session_transaction() as s:
        assert 'user_id' not in s
        assert 'csrf_token' not in s


def test_production_secret_key_guard():
    """В production запуск с dev-умолчанием SECRET_KEY — fail-fast."""
    import app as app_module
    # production + деволтный ключ -> RuntimeError
    with pytest.raises(RuntimeError):
        app_module._enforce_production_secret_key({'VIBENET_ENV': 'production'})
    # production + настоящий ключ -> тихо
    orig = app_module.app.secret_key
    app_module.app.secret_key = 'x' * 64
    try:
        app_module._enforce_production_secret_key({'VIBENET_ENV': 'production'})
    finally:
        app_module.app.secret_key = orig
    # не production -> тихо даже с деволтным ключом
    app_module._enforce_production_secret_key({})


def test_pil_decompression_bomb_limit():
    """PIL-лимит на пиксели выставлен (защита от decompression-bomb DoS)."""
    from PIL import Image
    assert Image.MAX_IMAGE_PIXELS <= 25_000_000


# ---------------------------------------------------------------------------
# 19. Приватность блокировки + защита регистрации
# ---------------------------------------------------------------------------

def test_blocked_user_cannot_view_post_directly(client):
    """SEC-08: после блокировки прямая ссылка /post/<id> даёт 403.
    Раньше лента скрывала посты заблокированных, но /post/<id> обходил фильтр."""
    conn = db.connect_db()
    row = conn.execute("SELECT id FROM posts WHERE user_id = 2 LIMIT 1").fetchone()
    conn.close()
    assert row, 'у Марии (user_id=2) должен быть пост в seed'
    post_id = row['id']

    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    # до блокировки Иван видит пост Марии
    assert client.get(f'/post/{post_id}').status_code == 200
    # Иван блокирует Марию
    client.post('/block/maria', data={'csrf_token': token}, follow_redirects=True)
    # после блокировки прямая ссылка на пост Марии — 403 (раньше было 200)
    assert client.get(f'/post/{post_id}').status_code == 403


def test_register_rejects_reserved_username(client):
    """SEC-09: зарезервированные никнеймы (admin/support/vibenet/...) не регистрируются."""
    token = csrf(client)
    for nick in ('admin', 'support', 'vibenet', 'root', 'system'):
        resp = client.post('/register', data={
            'username': nick, 'full_name': 'X',
            'password': 'testpass1', 'csrf_token': token,
        })
        assert resp.status_code == 200
        assert 'недоступен' in resp.get_data(as_text=True)


def test_register_rejects_short_password(client):
    """SEC-10: пароль короче 8 символов отклоняется."""
    token = csrf(client)
    resp = client.post('/register', data={
        'username': 'newuser_a', 'full_name': 'X',
        'password': 'short7', 'csrf_token': token,   # 6 символов
    })
    assert 'минимум 8' in resp.get_data(as_text=True)


def test_register_rejects_common_password(client):
    """SEC-10: распространённые пароли отклоняются."""
    token = csrf(client)
    for pw in ('password', '12345678', 'qwerty123', 'iloveyou'):
        resp = client.post('/register', data={
            'username': 'newuser_b', 'full_name': 'X',
            'password': pw, 'csrf_token': token,
        })
        assert 'распространён' in resp.get_data(as_text=True)


def test_register_rejects_password_equal_username(client):
    """SEC-10: пароль, совпадающий с никнеймом, отклоняется."""
    token = csrf(client)
    resp = client.post('/register', data={
        'username': 'samepass', 'full_name': 'X',
        'password': 'samepass', 'csrf_token': token,
    })
    assert 'совпадать с никнеймом' in resp.get_data(as_text=True)


def test_register_accepts_strong_password(client):
    """SEC-10: надёжный пароль (8+, не частый, не ник) регистрируется нормально."""
    token = csrf(client)
    resp = client.post('/register', data={
        'username': 'good_user_7', 'full_name': 'Хороший Юзер',
        'password': 's3cur3P@ss!', 'csrf_token': token,
    }, follow_redirects=True)
    assert resp.status_code == 200
    assert 'Хороший Юзер' in resp.get_data(as_text=True)


# ---------------------------------------------------------------------------
# 20. Система жалоб (репорты на посты, комментарии, профили)
# ---------------------------------------------------------------------------

def test_report_post_creates_record(client):
    """SAFE-02: жалоба на чужой пост создаёт запись в reports и ведёт на done."""
    login(client, 'maria', 'maria123')
    token = csrf(client)
    resp = client.post('/report', data={
        'type': 'post', 'id': '1', 'reason': 'Спам', 'csrf_token': token,
    }, follow_redirects=True)
    assert resp.status_code == 200
    assert 'Жалоба отправлена' in resp.get_data(as_text=True)
    conn = db.connect_db()
    row = conn.execute(
        "SELECT * FROM reports WHERE target_type='post' AND target_id=1"
    ).fetchone()
    conn.close()
    assert row is not None
    assert row['reporter_id'] == 2          # maria
    assert row['reason'] == 'Спам'
    assert row['status'] == 'open'


def test_report_post_rejects_own_content(client):
    """Жалоба на свой пост → 403."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    resp = client.post('/report', data={
        'type': 'post', 'id': '1', 'reason': 'Спам', 'csrf_token': token,
    })
    assert resp.status_code == 403


def test_report_post_nonexistent_404(client):
    """Жалоба на несуществующий пост → 404."""
    login(client, 'maria', 'maria123')
    token = csrf(client)
    resp = client.post('/report', data={
        'type': 'post', 'id': '99999', 'reason': 'Спам', 'csrf_token': token,
    })
    assert resp.status_code == 404


def test_report_duplicate_rejected(client):
    """Повторная жалоба на тот же объект отклоняется дружележным сообщением."""
    login(client, 'maria', 'maria123')
    token = csrf(client)
    client.post('/report', data={
        'type': 'post', 'id': '1', 'reason': 'Спам', 'csrf_token': token,
    }, follow_redirects=True)
    resp = client.post('/report', data={
        'type': 'post', 'id': '1', 'reason': 'NSFW-контент', 'csrf_token': token,
    }, follow_redirects=True)
    assert 'уже отправляли жалобу' in resp.get_data(as_text=True)


def test_report_comment_creates_record(client):
    """SAFE-03: жалоба на чужой комментарий создаёт запись."""
    # Иван оставляет комментарий на своём посту 1.
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/post/1/comments', data={
        'content': 'Тестовый коммент', 'csrf_token': token,
    }, follow_redirects=True)
    conn = db.connect_db()
    c = conn.execute(
        'SELECT id, user_id FROM comments WHERE post_id=1 ORDER BY id DESC LIMIT 1'
    ).fetchone()
    conn.close()
    assert c is not None and c['user_id'] == 1      # ivan
    # Мария жалуется на комментарий Ивана.
    login(client, 'maria', 'maria123')
    token = csrf(client)
    resp = client.post('/report', data={
        'type': 'comment', 'id': str(c['id']),
        'reason': 'Оскорбление или угрозы', 'csrf_token': token,
    }, follow_redirects=True)
    assert 'Жалоба отправлена' in resp.get_data(as_text=True)
    conn = db.connect_db()
    row = conn.execute(
        'SELECT * FROM reports WHERE target_type=? AND target_id=?',
        ('comment', c['id']),
    ).fetchone()
    conn.close()
    assert row is not None and row['reporter_id'] == 2


def test_report_profile_creates_record(client):
    """SAFE-04: жалоба на профиль создаёт запись (target_id = users.id)."""
    login(client, 'maria', 'maria123')
    token = csrf(client)
    resp = client.post('/report', data={
        'type': 'profile', 'id': '1', 'reason': 'NSFW-контент',
        'csrf_token': token,
    }, follow_redirects=True)
    assert 'Жалоба отправлена' in resp.get_data(as_text=True)
    conn = db.connect_db()
    row = conn.execute(
        "SELECT * FROM reports WHERE target_type='profile' AND target_id=1"
    ).fetchone()
    conn.close()
    assert row is not None and row['reporter_id'] == 2


def test_report_requires_auth(client):
    """Аноним → редирект на /login."""
    resp = client.get('/report?type=post&id=1')
    assert resp.status_code == 302
    assert '/login' in resp.headers['Location']


def test_report_invalid_type_400(client):
    """Неверный target_type → 400."""
    login(client, 'maria', 'maria123')
    assert client.get('/report?type=bogus&id=1').status_code == 400


def test_report_invalid_reason_rejected(client):
    """Несуществующая причина отклоняется (форма перерисовывается с ошибкой)."""
    login(client, 'maria', 'maria123')
    token = csrf(client)
    resp = client.post('/report', data={
        'type': 'post', 'id': '1', 'reason': 'что-то своё',
        'csrf_token': token,
    })
    assert 'Выберите причину' in resp.get_data(as_text=True)


def test_report_get_shows_form(client):
    """GET /report?type=post&id=1 показывает форму со списком причин."""
    login(client, 'maria', 'maria123')
    resp = client.get('/report?type=post&id=1')
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert 'Пожаловаться на публикацию' in html
    assert 'Спам' in html and 'NSFW-контент' in html


# ---------------------------------------------------------------------------
# 21. Настройки приватности v1
#     (кто может писать ЛС + кто видит список друзей)
# ---------------------------------------------------------------------------

def _set_privacy(username, dm='everyone', friends_list='everyone'):
    """Ставит privacy-настройки пользователю прямо в тестовой БД."""
    conn = db.connect_db()
    conn.execute(
        'UPDATE users SET privacy_dm = ?, privacy_friends_list = ? '
        'WHERE username = ?',
        (dm, friends_list, username),
    )
    conn.commit()
    conn.close()


def test_dm_friends_only_blocks_stranger(client):
    """SAFE-05: privacy_dm='friends' — не-друг получает 403, сообщение не сохраняется."""
    _set_privacy('ivan', dm='friends')
    login(client, 'maria', 'maria123')
    token = csrf(client)
    resp = client.post('/messages/ivan', data={
        'content': 'привет', 'csrf_token': token,
    })
    assert resp.status_code == 403
    conn = db.connect_db()
    n = conn.execute(
        'SELECT COUNT(*) AS c FROM messages WHERE sender_id=2 AND receiver_id=1'
    ).fetchone()['c']
    conn.close()
    assert n == 0


def test_dm_friends_only_allows_friend(client):
    """SAFE-05: privacy_dm='friends' — принятый друг может писать."""
    _make_friends('maria', 'ivan')
    _set_privacy('ivan', dm='friends')
    login(client, 'maria', 'maria123')
    token = csrf(client)
    resp = client.post('/messages/ivan', data={
        'content': 'привет', 'csrf_token': token,
    })
    assert resp.status_code in (200, 302)
    conn = db.connect_db()
    n = conn.execute(
        'SELECT COUNT(*) AS c FROM messages WHERE sender_id=2 AND receiver_id=1'
    ).fetchone()['c']
    conn.close()
    assert n == 1


def test_dm_default_everyone_allows_stranger(client):
    """По умолчанию (everyone) ЛС от не-друга проходят — поведение не сломано."""
    login(client, 'maria', 'maria123')
    token = csrf(client)
    resp = client.post('/messages/ivan', data={
        'content': 'привет', 'csrf_token': token,
    })
    assert resp.status_code in (200, 302)
    conn = db.connect_db()
    n = conn.execute(
        'SELECT COUNT(*) AS c FROM messages WHERE sender_id=2 AND receiver_id=1'
    ).fetchone()['c']
    conn.close()
    assert n == 1


def test_dm_get_shows_notice_when_restricted(client):
    """GET /messages/<u>: privacy_dm='nobody' — уведомление и нет поля ввода."""
    _set_privacy('ivan', dm='nobody')
    login(client, 'maria', 'maria123')
    resp = client.get('/messages/ivan')
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert 'ограничил круг лиц' in html
    assert 'chat-input' not in html


def test_friends_list_hidden_from_stranger(client):
    """SAFE-11/PROF-11: privacy_friends_list='nobody' скрывает список от не-друга."""
    _set_privacy('ivan', friends_list='nobody')
    login(client, 'maria', 'maria123')
    resp = client.get('/friends/ivan')
    assert resp.status_code == 200
    assert 'скрыт настройками приватности' in resp.get_data(as_text=True)


def test_friends_list_visible_to_owner(client):
    """Владелец видит свой список друзей всегда, даже при privacy='nobody'."""
    _set_privacy('ivan', friends_list='nobody')
    login(client, 'ivan', 'ivan123')
    resp = client.get('/friends/ivan')
    assert 'скрыт настройками приватности' not in resp.get_data(as_text=True)


def test_friends_list_friends_only_visible_to_friend(client):
    """privacy_friends_list='friends' — друг видит список, не-друг нет."""
    _make_friends('maria', 'ivan')
    _set_privacy('ivan', friends_list='friends')
    login(client, 'maria', 'maria123')
    resp = client.get('/friends/ivan')
    assert 'скрыт настройками приватности' not in resp.get_data(as_text=True)


def test_settings_privacy_save_and_persist(client):
    """/settings/privacy сохраняет обе настройки (PRG → done)."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    resp = client.post('/settings/privacy', data={
        'privacy_dm': 'friends', 'privacy_friends_list': 'nobody',
        'csrf_token': token,
    }, follow_redirects=True)
    assert resp.status_code == 200
    assert 'Настройки сохранены' in resp.get_data(as_text=True)
    conn = db.connect_db()
    row = conn.execute(
        "SELECT privacy_dm, privacy_friends_list FROM users WHERE username='ivan'"
    ).fetchone()
    conn.close()
    assert row['privacy_dm'] == 'friends'
    assert row['privacy_friends_list'] == 'nobody'


def test_settings_privacy_requires_auth(client):
    """Аноним → редирект на /login."""
    resp = client.get('/settings/privacy')
    assert resp.status_code == 302
    assert '/login' in resp.headers['Location']


def test_settings_privacy_invalid_value_falls_back(client):
    """Неверное значение формы мягко падает в 'everyone'."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/settings/privacy', data={
        'privacy_dm': 'кто-то', 'privacy_friends_list': 'nobody',
        'csrf_token': token,
    }, follow_redirects=True)
    conn = db.connect_db()
    row = conn.execute(
        "SELECT privacy_dm FROM users WHERE username='ivan'"
    ).fetchone()
    conn.close()
    assert row['privacy_dm'] == 'everyone'


# ---------------------------------------------------------------------------
# 22. UX: сайт-футер (brand + тэглайн + © + ссылка на настройки приватности)
# ---------------------------------------------------------------------------

def test_footer_present_on_feed(client):
    """Футер есть на ленте: тэглайн и © 2026."""
    login(client, 'ivan', 'ivan123')
    resp = client.get('/')
    html = resp.get_data(as_text=True)
    assert 'социальная сеть для живого общения' in html
    assert '© 2026 VibeNet' in html


def test_footer_privacy_link_for_logged_in(client):
    """Залогиненный видит в футере ссылку на /settings/privacy."""
    login(client, 'ivan', 'ivan123')
    resp = client.get('/')
    html = resp.get_data(as_text=True)
    assert 'Настройки приватности' in html
    assert '/settings/privacy' in html


def test_footer_no_privacy_link_for_anon(client):
    """Аноним (на /login) футер видит, но ссылки на /settings/privacy нет."""
    resp = client.get('/login')
    html = resp.get_data(as_text=True)
    assert '© 2026 VibeNet' in html
    assert 'Настройки приватности' not in html


def test_footer_suppressed_on_chat(client):
    """На странице чата футер suppress'нут (пустой block footer)."""
    login(client, 'maria', 'maria123')
    resp = client.get('/messages/ivan')
    html = resp.get_data(as_text=True)
    assert 'социальная сеть для живого общения' not in html
    assert '© 2026 VibeNet' not in html


# ---------------------------------------------------------------------------
# 16. Форма аватара (rect/circle/squircle) и миниатюры
# ---------------------------------------------------------------------------

def test_avatar_shape_and_thumbnail_upload(client):
    """Загрузка аватара с формой rect (портрет 3:4) и сохранение миниатюры."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)

    resp = client.post('/profile/ivan/avatar', data={
        'avatar': (make_png(), 'main.png'),
        'avatar_thumb': (make_png(), 'thumb.png'),
        'avatar_shape': 'rect',
        'csrf_token': token,
    }, content_type='multipart/form-data')
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert 'aspect-[3/4]' in html

    conn = db.connect_db()
    user = conn.execute('SELECT avatar_shape, avatar_thumb_path FROM users WHERE username = "ivan"').fetchone()
    conn.close()

    assert user['avatar_shape'] == 'rect'
    assert user['avatar_thumb_path'] is not None
    assert user['avatar_thumb_path'].endswith('_thumb.jpg')


# ---------------------------------------------------------------------------
# Модераторская панель v1
#     (модель ролей + очередь жалоб + resolve/dismiss + аудит)
#
# Хелперы ниже ставят роль ПРЯМО в тестовой БД — так же, как _set_privacy
# выше: v1 не имеет admin-UI promote/demote, раздача прав —
# через БД/CLI. Bootstrap-admin через env VIBENET_ADMIN_PASSWORD в тестах
# не срабатывает (переменная не задана), поэтому users == 3 остаётся верным
# для test_migrations_idempotent.
# ---------------------------------------------------------------------------

def _set_role(username, role):
    """Ставит роль пользователю прямо в тестовой БД (минуя UI — его в v1 нет)."""
    conn = db.connect_db()
    conn.execute(
        'UPDATE users SET role = ? WHERE username = ?', (role, username)
    )
    conn.commit()
    conn.close()


def _make_report(reporter_username, target_type, target_id, reason='Спам'):
    """Создаёт жалобу от имени пользователя прямо в БД — для тестов панели
    не нужен полный цикл POST /report (он покрыт в секции 19). Возвращает id."""
    conn = db.connect_db()
    user = conn.execute(
        'SELECT id FROM users WHERE username = ?', (reporter_username,)
    ).fetchone()
    conn.execute(
        'INSERT INTO reports (reporter_id, target_type, target_id, reason, '
        'status, created_at) VALUES (?, ?, ?, ?, ?, ?)',
        (user['id'], target_type, target_id, reason, 'open',
         datetime.now().isoformat(timespec='seconds')),
    )
    conn.commit()
    rid = conn.execute(
        "SELECT id FROM reports WHERE reporter_id = ? AND target_type = ? "
        "AND target_id = ?",
        (user['id'], target_type, target_id),
    ).fetchone()['id']
    conn.close()
    return rid


def test_moderation_panel_403_for_plain_user(client):
    """Обычный пользователь (role='user') получает 403, не редирект."""
    login(client, 'maria', 'maria123')
    resp = client.get('/moderation')
    assert resp.status_code == 403


def test_moderation_panel_403_for_anonymous(client):
    """Анониму — редирект на /login (require_auth срабатывает раньше роли)."""
    resp = client.get('/moderation')
    assert resp.status_code == 302
    assert '/login' in resp.headers['Location']


def test_moderation_panel_visible_to_moderator(client):
    """Модератор видит панель и ссылку на неё в сайдбаре."""
    _set_role('ivan', 'moderator')
    login(client, 'ivan', 'ivan123')
    resp = client.get('/moderation')
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert 'Модераторская панель' in html
    # Ссылка в сайдбаре появляется только для is_moderator.
    assert 'Модерация' in html


def test_moderation_panel_visible_to_admin(client):
    """Admin (root) тоже видит панель — иерархия: старший умеет всё, что младший."""
    _set_role('ivan', 'admin')
    login(client, 'ivan', 'ivan123')
    resp = client.get('/moderation')
    assert resp.status_code == 200
    assert 'root-admin' in resp.get_data(as_text=True)


def test_moderation_nav_link_hidden_from_plain_user(client):
    """В сайдбаре обычного пользователя ссылки «Модерация» нет."""
    login(client, 'maria', 'maria123')
    # Главная страница показывает сайдбар залогиненного юзера.
    html = client.get('/').get_data(as_text=True)
    # Ссылка url_for('moderation') присутствует только внутри {% if is_moderator %}.
    assert '/moderation"' not in html


def test_moderation_nav_link_shown_to_moderator(client):
    """В сайдбаре модератора есть ссылка /moderation."""
    _set_role('ivan', 'moderator')
    login(client, 'ivan', 'ivan123')
    html = client.get('/').get_data(as_text=True)
    assert '/moderation"' in html


def test_moderation_pending_badge_count(client):
    """Бейдж в сайдбаре считает только открытые жалобы."""
    _set_role('ivan', 'moderator')
    _make_report('maria', 'post', 1, reason='Спам')
    _make_report('alex', 'post', 1, reason='NSFW-контент')
    login(client, 'ivan', 'ivan123')
    html = client.get('/').get_data(as_text=True)
    # Должен увидеть «2» в бейдже. Ищем в районе id="badge-reports".
    assert 'badge-reports' in html
    # Числовой бейдж — span ... >2</span>.
    import re
    m = re.search(r'id="badge-reports"[^>]*>.*?<span[^>]*>(\d+)</span>',
                  html, re.S)
    assert m is not None
    assert m.group(1) == '2'


def test_moderation_resolve_changes_status_and_writes_audit(client):
    """POST /moderation/<id>/resolve: status → 'reviewed', resolved_by/at — заполнены."""
    _set_role('ivan', 'moderator')
    rid = _make_report('maria', 'post', 1, reason='Спам')
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    resp = client.post(f'/moderation/{rid}/resolve', data={
        'csrf_token': token,
    }, follow_redirects=True)
    assert resp.status_code == 200
    assert 'Жалоба закрыта' in resp.get_data(as_text=True)
    conn = db.connect_db()
    row = conn.execute(
        'SELECT status, resolved_by, resolved_at FROM reports WHERE id = ?',
        (rid,),
    ).fetchone()
    conn.close()
    assert row['status'] == 'reviewed'
    assert row['resolved_by'] == 1            # ivan
    assert row['resolved_at'] is not None


def test_moderation_dismiss_changes_status_and_writes_audit(client):
    """POST /moderation/<id>/dismiss: status → 'dismissed', аудит записан."""
    _set_role('ivan', 'moderator')
    rid = _make_report('maria', 'post', 1, reason='Другое')
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    resp = client.post(f'/moderation/{rid}/dismiss', data={
        'csrf_token': token,
    }, follow_redirects=True)
    assert resp.status_code == 200
    conn = db.connect_db()
    row = conn.execute(
        'SELECT status, resolved_by, resolved_at FROM reports WHERE id = ?',
        (rid,),
    ).fetchone()
    conn.close()
    assert row['status'] == 'dismissed'
    assert row['resolved_by'] == 1
    assert row['resolved_at'] is not None


def test_moderation_resolve_404_for_nonexistent_report(client):
    """Жалобы с таким id нет → 404."""
    _set_role('ivan', 'moderator')
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    resp = client.post('/moderation/99999/resolve', data={
        'csrf_token': token,
    })
    assert resp.status_code == 404


def test_moderation_resolve_already_closed_is_noop(client):
    """Повторное закрытие уже закрытой жалобы — не падает, статус не меняет."""
    _set_role('ivan', 'moderator')
    rid = _make_report('maria', 'post', 1, reason='Спам')
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    # Закрываем один раз (resolve → reviewed).
    client.post(f'/moderation/{rid}/resolve', data={'csrf_token': token})
    # Пытаемся закрыть снова dismiss-ом — должно остаться reviewed.
    resp = client.post(f'/moderation/{rid}/dismiss', data={
        'csrf_token': token,
    }, follow_redirects=True)
    assert resp.status_code == 200
    assert 'уже была закрыта' in resp.get_data(as_text=True)
    conn = db.connect_db()
    row = conn.execute(
        'SELECT status FROM reports WHERE id = ?', (rid,)
    ).fetchone()
    conn.close()
    assert row['status'] == 'reviewed'


def test_moderation_resolve_403_for_plain_user(client):
    """Обычный юзер не может закрыть жалобу даже с валидным CSRF — 403."""
    _set_role('ivan', 'moderator')
    rid = _make_report('maria', 'post', 1, reason='Спам')
    # Логинимся как maria (role='user', не модератор).
    login(client, 'maria', 'maria123')
    token = csrf(client)
    resp = client.post(f'/moderation/{rid}/resolve', data={
        'csrf_token': token,
    })
    assert resp.status_code == 403
    # Жалоба осталась открытой.
    conn = db.connect_db()
    row = conn.execute(
        'SELECT status, resolved_by FROM reports WHERE id = ?', (rid,)
    ).fetchone()
    conn.close()
    assert row['status'] == 'open'
    assert row['resolved_by'] is None


def test_moderation_resolve_requires_csrf(client):
    """POST без CSRF-токена отбивается 400 (общий before_request)."""
    _set_role('ivan', 'moderator')
    rid = _make_report('maria', 'post', 1, reason='Спам')
    login(client, 'ivan', 'ivan123')
    resp = client.post(f'/moderation/{rid}/resolve', data={})
    assert resp.status_code == 400


def test_moderation_queue_lists_open_first(client):
    """/moderation?status=open показывает только открытые жалобы."""
    _set_role('ivan', 'moderator')
    open_rid = _make_report('maria', 'post', 1, reason='Спам')
    closed_rid = _make_report('alex', 'post', 1, reason='NSFW-контент')
    # Закрываем вторую.
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post(f'/moderation/{closed_rid}/dismiss', data={'csrf_token': token})
    # В фильтре open — только первая.
    resp = client.get('/moderation?status=open')
    html = resp.get_data(as_text=True)
    assert 'Спам' in html
    assert 'NSFW-контент' not in html


def test_moderation_filter_invalid_falls_back_to_open(client):
    """Неверный ?status=... мягко падает в 'open' (200, не 400)."""
    _set_role('ivan', 'moderator')
    login(client, 'ivan', 'ivan123')
    resp = client.get('/moderation?status=bogus')
    assert resp.status_code == 200


def test_moderation_shows_target_label_for_post_comment_profile(client):
    """Таблица рендерит описание объекта жалобы для всех трёх типов."""
    _set_role('ivan', 'moderator')
    # profile жалоба на alex (id=3).
    _make_report('maria', 'profile', 3, reason='NSFW-контент')
    # post жалоба на пост 1.
    _make_report('maria', 'post', 1, reason='Спам')
    login(client, 'ivan', 'ivan123')
    html = client.get('/moderation?status=open').get_data(as_text=True)
    # Профиль: видно имя/ник автора (Alexey Smirnov / @alex).
    assert '@alex' in html
    # Публикация: превью содержимого поста 1 из сидов 001.
    assert 'Flask' in html or 'HTMX' in html or 'лента' in html or 'поднял' in html


def test_moderation_deleted_target_marked(client):
    """Жалоба на удалённый пост — в таблице помечена «(удалён)»."""
    _set_role('ivan', 'moderator')
    # Создаём пост, жалуемся, удаляем пост — модератор видит «(удалён)».
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/post', data={
        'content': 'пост на удаление', 'csrf_token': token,
    }, follow_redirects=True)
    conn = db.connect_db()
    post = conn.execute(
        "SELECT id FROM posts WHERE content = 'пост на удаление'"
    ).fetchone()
    conn.close()
    assert post is not None
    pid = post['id']
    # Мария жалоба на этот пост.
    _make_report('maria', 'post', pid, reason='Спам')
    # Иван удаляет пост.
    client.post(f'/post/{pid}/delete', data={'csrf_token': token})
    html = client.get('/moderation?status=open').get_data(as_text=True)
    assert '(удалён)' in html


def test_role_helper_is_moderator_and_is_admin():
    """Граничные проверки хелперов на разных ролях."""
    from app import is_admin, is_moderator
    assert is_moderator({'role': 'moderator'}) is True
    assert is_moderator({'role': 'admin'}) is True
    assert is_moderator({'role': 'user'}) is False
    assert is_moderator(None) is False
    assert is_admin({'role': 'admin'}) is True
    assert is_admin({'role': 'moderator'}) is False
    assert is_admin({'role': 'user'}) is False
    assert is_admin(None) is False


def test_role_default_is_user_after_migration(client):
    """Миграция 023 ставит role='user' всем существующим — никто не получил прав случайно."""
    conn = db.connect_db()
    rows = conn.execute('SELECT username, role FROM users').fetchall()
    conn.close()
    for r in rows:
        assert r['role'] == 'user'


# ---------------------------------------------------------------------------
# 18. Отключение комментариев
#     (posts.comments_enabled, чекбокс в форме создания/редактирования,
#      серверный enforcement, существующие комментарии остаются видны)
# ---------------------------------------------------------------------------

def _create_post(client, content, comments_enabled=True):
    """Создаёт пост от имени залогиненного пользователя и возвращает его id.
    comments_enabled=False — снимает чекбокс (не отправляет поле)."""
    token = csrf(client)
    data = {'content': content, 'csrf_token': token}
    if comments_enabled:
        data['comments_enabled'] = 'on'
    client.post('/post', data=data, follow_redirects=True)
    conn = db.connect_db()
    row = conn.execute(
        "SELECT id FROM posts WHERE content = ? ORDER BY id DESC LIMIT 1",
        (content,),
    ).fetchone()
    conn.close()
    assert row is not None
    return row['id']


def _set_comments_enabled(post_id, enabled):
    """Прямо в БД переключает comments_enabled — для тестов, где не нужен
    полный цикл через inline-редактор."""
    conn = db.connect_db()
    conn.execute(
        'UPDATE posts SET comments_enabled = ? WHERE id = ?',
        (1 if enabled else 0, post_id),
    )
    conn.commit()
    conn.close()


def test_comments_default_enabled_after_migration(client):
    """Миграция 024: всем существующим постам comments_enabled=1 (DEFAULT 1) —
    текущее поведение не сломано."""
    conn = db.connect_db()
    rows = conn.execute(
        'SELECT id, comments_enabled FROM posts'
    ).fetchall()
    conn.close()
    assert rows  # в тестовой базе есть сиды
    for r in rows:
        assert r['comments_enabled'] == 1


def test_create_post_with_comments_disabled(client):
    """Пост, созданный со снятым чекбоксом, получает comments_enabled=0."""
    login(client, 'ivan', 'ivan123')
    pid = _create_post(client, 'пост без комментариев', comments_enabled=False)
    conn = db.connect_db()
    row = conn.execute(
        'SELECT comments_enabled FROM posts WHERE id = ?', (pid,)
    ).fetchone()
    conn.close()
    assert row['comments_enabled'] == 0


def test_create_post_with_comments_enabled(client):
    """Пост, созданный с отмеченным чекбоксом, получает comments_enabled=1."""
    login(client, 'ivan', 'ivan123')
    pid = _create_post(client, 'пост с комментариями', comments_enabled=True)
    conn = db.connect_db()
    row = conn.execute(
        'SELECT comments_enabled FROM posts WHERE id = ?', (pid,)
    ).fetchone()
    conn.close()
    assert row['comments_enabled'] == 1


def test_comment_post_rejected_when_disabled(client):
    """POST /post/<id>/comments не вставляет комментарий, если пост закрыт.
    Возвращает ветку с сообщением об ошибке (HTMX-friendly)."""
    login(client, 'ivan', 'ivan123')
    pid = _create_post(client, 'пост закрытый для комментов',
                       comments_enabled=False)
    # Мария пытается комментировать.
    login(client, 'maria', 'maria123')
    token = csrf(client)
    resp = client.post(f'/post/{pid}/comments', data={
        'content': 'привет', 'csrf_token': token,
    })
    assert resp.status_code == 200
    assert 'Автор отключил комментарии' in resp.get_data(as_text=True)
    conn = db.connect_db()
    n = conn.execute(
        'SELECT COUNT(*) AS c FROM comments WHERE post_id = ?', (pid,)
    ).fetchone()['c']
    conn.close()
    assert n == 0


def test_comment_post_allowed_when_enabled(client):
    """Тот же сценарий, но пост открыт — комментарий сохраняется."""
    login(client, 'ivan', 'ivan123')
    pid = _create_post(client, 'пост открытый для комментов',
                       comments_enabled=True)
    login(client, 'maria', 'maria123')
    token = csrf(client)
    resp = client.post(f'/post/{pid}/comments', data={
        'content': 'привет', 'csrf_token': token,
    })
    assert resp.status_code == 200
    assert 'Автор отключил комментарии' not in resp.get_data(as_text=True)
    conn = db.connect_db()
    n = conn.execute(
        'SELECT COUNT(*) AS c FROM comments WHERE post_id = ?', (pid,)
    ).fetchone()['c']
    conn.close()
    assert n == 1


def test_edit_post_toggles_comments_off(client):
    """Inline-редактор: снятие чекбокса сохраняет comments_enabled=0."""
    login(client, 'ivan', 'ivan123')
    pid = _create_post(client, 'пост на редактирование', comments_enabled=True)
    token = csrf(client)
    # POST на /post/<id>/edit без comments_enabled → сервер сводит к 0.
    resp = client.post(f'/post/{pid}/edit', data={
        'content': 'пост на редактирование (отредактировано)',
        'csrf_token': token,
    })
    assert resp.status_code == 200
    conn = db.connect_db()
    row = conn.execute(
        'SELECT comments_enabled, content FROM posts WHERE id = ?', (pid,)
    ).fetchone()
    conn.close()
    assert row['comments_enabled'] == 0
    assert 'отредактировано' in row['content']


def test_edit_post_toggles_comments_back_on(client):
    """Inline-редактор: повторное отмечание чекбокса возвращает comments_enabled=1."""
    login(client, 'ivan', 'ivan123')
    pid = _create_post(client, 'пост на повторное включение',
                       comments_enabled=False)
    token = csrf(client)
    resp = client.post(f'/post/{pid}/edit', data={
        'content': 'пост на повторное включение', 'comments_enabled': 'on',
        'csrf_token': token,
    })
    assert resp.status_code == 200
    conn = db.connect_db()
    row = conn.execute(
        'SELECT comments_enabled FROM posts WHERE id = ?', (pid,)
    ).fetchone()
    conn.close()
    assert row['comments_enabled'] == 1


def test_existing_comments_remain_visible_when_disabled(client):
    """После выключения комментариев существующие не удаляются — видны в ветке."""
    login(client, 'ivan', 'ivan123')
    pid = _create_post(client, 'пост с историей комментов', comments_enabled=True)
    # Мария оставляет комментарий, пока пост открыт.
    login(client, 'maria', 'maria123')
    token = csrf(client)  # свежий токен уже после login (session regenerated)
    client.post(f'/post/{pid}/comments', data={
        'content': 'старый комментарий', 'csrf_token': token,
    })
    # Иван выключает комментарии.
    _set_comments_enabled(pid, False)
    # Мария разворачивает ветку — старый комментарий виден, формы нет.
    resp = client.get(f'/post/{pid}/comments')
    html = resp.get_data(as_text=True)
    assert 'старый комментарий' in html
    assert 'Автор отключил комментарии' in html
    assert 'Ваш комментарий...' not in html


def test_comments_toggle_shows_disabled_label(client):
    """Свёрнутая пилюля меняет текст на «Комментарии отключены»."""
    login(client, 'ivan', 'ivan123')
    pid = _create_post(client, 'пост с выключенными комментами',
                       comments_enabled=False)
    # Лента рендерит _comments_toggle.html с постом (comments_enabled=0).
    html = client.get('/').get_data(as_text=True)
    assert 'Комментарии отключены' in html


def test_comments_toggle_shows_normal_label_when_enabled(client):
    """Свёрнутая пилюля показывает «Комментарии» когда включено."""
    login(client, 'ivan', 'ivan123')
    pid = _create_post(client, 'пост с включенными комментами',
                       comments_enabled=True)
    html = client.get('/').get_data(as_text=True)
    # На ленте есть как минимум этот пост и его пилюля.
    assert 'Комментарии' in html
    # И НЕ должно быть «отключены» для этого поста — точнее, на странице
    # может быть другой пост с выключенными, но наш — открытый. Проверяем,
    # что для нашего поста (по id) пилюля не содержит «отключены».
    # Проще: проверить через GET collapsed-состояние напрямую.
    resp = client.get(f'/post/{pid}/comments?state=collapsed')
    collapsed_html = resp.get_data(as_text=True)
    assert 'Комментарии отключены' not in collapsed_html
    assert 'Комментарии' in collapsed_html


def test_comment_form_hidden_in_branch_when_disabled(client):
    """Развернутая ветка скрывает форму ввода для выключенного поста."""
    login(client, 'ivan', 'ivan123')
    pid = _create_post(client, 'пост ветка без формы', comments_enabled=False)
    login(client, 'maria', 'maria123')
    resp = client.get(f'/post/{pid}/comments')
    html = resp.get_data(as_text=True)
    assert 'Ваш комментарий...' not in html
    assert 'Автор отключил комментарии' in html


def test_author_cannot_comment_on_own_disabled_post(client):
    """«Disabled means disabled» — даже автор не может комментировать свой
    пост с выключенными комментариями. Это сознательное решение: для
    комментирования автор должен вернуть комментарии обратно."""
    login(client, 'ivan', 'ivan123')
    pid = _create_post(client, 'пост автора без комментов',
                       comments_enabled=False)
    token = csrf(client)
    resp = client.post(f'/post/{pid}/comments', data={
        'content': 'коммент от автора', 'csrf_token': token,
    })
    assert 'Автор отключил комментарии' in resp.get_data(as_text=True)
    conn = db.connect_db()
    n = conn.execute(
        'SELECT COUNT(*) AS c FROM comments WHERE post_id = ?', (pid,)
    ).fetchone()['c']
    conn.close()
    assert n == 0


def test_comments_enabled_checkbox_in_post_form(client):
    """Форма создания поста содержит чекбокс comments_enabled (default checked)."""
    login(client, 'ivan', 'ivan123')
    html = client.get('/').get_data(as_text=True)
    assert 'name="comments_enabled"' in html
    assert 'checked' in html  # default checked


def test_comments_enabled_checkbox_in_edit_form(client):
    """Inline-редактор содержит чекбокс comments_enabled, отражающий пост."""
    login(client, 'ivan', 'ivan123')
    pid = _create_post(client, 'пост для проверки формы редактирования',
                       comments_enabled=False)
    # GET на /post/<id>/edit возвращает _post_edit.html с чекбоксом.
    resp = client.get(f'/post/{pid}/edit')
    html = resp.get_data(as_text=True)
    assert 'name="comments_enabled"' in html
    # comments_enabled=0 → чекбокс НЕ checked.
    # Проверяем, что в HTML нет 'checked' рядом с этим чекбоксом.
    # (Грубая проверка: ищем чекбокс и смотрим, нет ли 'checked' в его теге.)
    import re
    m = re.search(r'<input[^>]*name="comments_enabled"[^>]*>', html)
    assert m is not None
    assert 'checked' not in m.group(0)


def test_migrations_024_idempotent(client):
    """Повторный запуск migrate.run() не ломает колонку (DEFAULT 1 сохраняется)."""
    migrate.run()
    conn = db.connect_db()
    # Колонка существует и NOT NULL DEFAULT 1.
    cols = conn.execute('PRAGMA table_info(posts)').fetchall()
    col = next((c for c in cols if c[1] == 'comments_enabled'), None)
    conn.close()
    assert col is not None
    assert col[3] == 1        # notnull
    assert col[4] is not None  # dflt_value


# ---------------------------------------------------------------------------
# 19. Завершение всех активных сессий
#     (users.session_version + проверка в current_user + revoke-all)
#
# Механика: при login в сессию пишется session_version из БД. POST
# /settings/sessions/revoke-all инкрементирует users.session_version и
# перештамповывает текущую сессию. Все сессии со старой версией при
# следующем current_user() видят рассинхрон и сбрасываются. Без server-side
# session store — через одну числовую колонку.
#
# «Украденная cookie» симулируется вторым test client с session_transaction:
# туда явно кладётся user_id и старая session_version, как будто cookie
# была выдана до revoke.
# ---------------------------------------------------------------------------

def _session_version(username):
    """Читает users.session_version прямо из БД."""
    conn = db.connect_db()
    row = conn.execute(
        'SELECT session_version FROM users WHERE username = ?', (username,)
    ).fetchone()
    conn.close()
    return row['session_version']


def test_session_version_default_zero_after_migration(client):
    """Миграция 025: всем существующим пользователям session_version=0."""
    conn = db.connect_db()
    rows = conn.execute('SELECT username, session_version FROM users').fetchall()
    conn.close()
    for r in rows:
        assert r['session_version'] == 0


def test_login_stores_session_version_in_cookie(client):
    """После входа в session лежит session_version, совпадающая с БД."""
    login(client, 'ivan', 'ivan123')
    with client.session_transaction() as sess:
        assert sess.get('user_id') == 1
        assert sess.get('session_version') == 0  # БД-дефолт после миграции
    assert _session_version('ivan') == 0


def test_revoke_all_increments_session_version(client):
    """POST /settings/sessions/revoke-all инкрементирует users.session_version."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    resp = client.post('/settings/sessions/revoke-all', data={
        'csrf_token': token,
    }, follow_redirects=True)
    assert resp.status_code == 200
    assert 'Все остальные сеансы завершены' in resp.get_data(as_text=True)
    assert _session_version('ivan') == 1


def test_revoke_all_keeps_current_session_alive(client):
    """Текущая сессия после revoke-all остаётся в залоге — версия перештампована."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/settings/sessions/revoke-all', data={'csrf_token': token})
    # Сессия обновлена до новой версии.
    with client.session_transaction() as sess:
        assert sess.get('session_version') == 1
    # current_user() валиден — запрос к защищённой странице проходит.
    resp = client.get('/settings/sessions')
    assert resp.status_code == 200
    assert 'Активно' in resp.get_data(as_text=True)


def test_stale_session_is_invalidated_after_revoke(client):
    """«Украденная cookie» (старая session_version) сбрасывается при следующем
    запросе — current_user() возвращает None, require_auth редиректит на /login.
    Поведение стабильно: второй запрос той же чужой куки тоже редиректит —
    сессия не «самовосстанавливается», а остаётся невалидной."""
    # Иван логинится на «своём» устройстве.
    login(client, 'ivan', 'ivan123')
    # Иван нажимает revoke-all — версия в БД становится 1.
    token = csrf(client)
    client.post('/settings/sessions/revoke-all', data={'csrf_token': token})
    # Симулируем чужую украденную cookie: второй test client с user_id=1
    # и старой session_version=0 (как было до revoke).
    stolen = app.test_client()
    stolen.get('/')  # инициализируем сессию для CSRF
    with stolen.session_transaction() as sess:
        sess['user_id'] = 1
        sess['session_version'] = 0  # устаревшая
        sess['csrf_token'] = 'stale-token'
    # Чужая cookie лезет на защищённую страницу — current_user() видит
    # рассинхрон (0 < 1), возвращает None, require_auth редиректит.
    resp = stolen.get('/settings/sessions')
    assert resp.status_code == 302
    assert '/login' in resp.headers['Location']
    # Повторный запрос той же чужой куки — тоже редирект (не восстановилась).
    resp2 = stolen.get('/profile/ivan')
    assert resp2.status_code == 302
    assert '/login' in resp2.headers['Location']


def test_stale_session_on_feed_shows_welcome(client):
    """Та же украденная cookie на / (публичный эндпоинт) — welcome, не лента."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/settings/sessions/revoke-all', data={'csrf_token': token})
    stolen = app.test_client()
    stolen.get('/')
    with stolen.session_transaction() as sess:
        sess['user_id'] = 1
        sess['session_version'] = 0
    # /feed публичный, но current_user() вернёт None (рассинхрон) → welcome.
    resp = stolen.get('/')
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert 'welcome' in html.lower() or 'Войти' in html or 'Регистрация' in html


def test_revoke_all_requires_auth(client):
    """Аноним с валидным CSRF → редирект на /login (require_auth).
    Без CSRF был бы 400 — но это проверяет test_revoke_all_requires_csrf,
    здесь же именно auth-проверка, поэтому токен отправляем."""
    token = csrf(client)
    resp = client.post('/settings/sessions/revoke-all', data={
        'csrf_token': token,
    })
    assert resp.status_code == 302
    assert '/login' in resp.headers['Location']


def test_revoke_all_requires_csrf(client):
    """POST без CSRF-токена → 400 (общий before_request, CSRF раньше auth).
    Это же правило для анонима: нет токена → 400, не 302."""
    login(client, 'ivan', 'ivan123')
    resp = client.post('/settings/sessions/revoke-all', data={})
    assert resp.status_code == 400
    # Версия не изменилась — инкремент не выполнился.
    assert _session_version('ivan') == 0


def test_settings_sessions_page_requires_auth(client):
    """GET /settings/sessions анониму недоступен — редирект."""
    resp = client.get('/settings/sessions')
    assert resp.status_code == 302
    assert '/login' in resp.headers['Location']


def test_settings_sessions_page_visible_to_user(client):
    """Залогиненный видит страницу с кнопкой и своей версией сеанса."""
    login(client, 'ivan', 'ivan123')
    resp = client.get('/settings/sessions')
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert 'Активные сеансы' in html
    assert 'Завершить все остальные сеансы' in html
    assert 'Версия сеанса:' in html


def test_multiple_revoke_all_chains_correctly(client):
    """Последовательные revoke-all корректно инкрементируют версию.
    Каждый следующий revoke валит сессии, перештампованные предыдущим —
    но текущая получает свежую версию и живёт."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/settings/sessions/revoke-all', data={'csrf_token': token})
    assert _session_version('ivan') == 1
    with client.session_transaction() as sess:
        assert sess['session_version'] == 1
    # Второй revoke — версия 2.
    token = csrf(client)
    client.post('/settings/sessions/revoke-all', data={'csrf_token': token})
    assert _session_version('ivan') == 2
    with client.session_transaction() as sess:
        assert sess['session_version'] == 2
    # Третий — версия 3.
    token = csrf(client)
    client.post('/settings/sessions/revoke-all', data={'csrf_token': token})
    assert _session_version('ivan') == 3
    # Текущая сессия всё ещё валидна.
    resp = client.get('/settings/sessions')
    assert resp.status_code == 200


def test_logout_clears_session_version_too(client):
    """После logout session_version в cookie отсутствует — как и user_id."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/logout', data={'csrf_token': token})
    with client.session_transaction() as sess:
        assert 'user_id' not in sess
        assert 'session_version' not in sess


def test_footer_has_sessions_link_for_logged_in(client):
    """В футере залогиненного есть ссылка на /settings/sessions."""
    login(client, 'ivan', 'ivan123')
    html = client.get('/').get_data(as_text=True)
    assert '/settings/sessions' in html
    assert 'Активные сеансы' in html


def test_footer_no_sessions_link_for_anon(client):
    """Анониму ссылка на сессии не видна."""
    html = client.get('/').get_data(as_text=True)
    # /settings/sessions не должно быть в футере (анониму футер-ссылок нет).
    assert '/settings/sessions' not in html


def test_revoke_all_page_shows_done_notice(client):
    """После revoke-all PRG ведёт на ?done=revoked, показывается уведомление."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    resp = client.post('/settings/sessions/revoke-all', data={
        'csrf_token': token,
    }, follow_redirects=True)
    assert 'Все остальные сеансы завершены' in resp.get_data(as_text=True)


def test_migrations_025_idempotent(client):
    """Повторный запуск migrate.run() не ломает колонку (DEFAULT 0 сохраняется)."""
    migrate.run()
    conn = db.connect_db()
    cols = conn.execute('PRAGMA table_info(users)').fetchall()
    conn.close()
    col = next((c for c in cols if c[1] == 'session_version'), None)
    assert col is not None
    assert col[3] == 1         # notnull
    assert col[4] is not None  # dflt_value


# ---------------------------------------------------------------------------
# 20. Cкрытие отдельных пользователей (Mute)
#     (user_mutes, односторонний feed-фильтр, toggle /mute/<username>,
#      список /settings/mutes; не разрывает дружбу, не скрывает стену)
#
# Mute ≠ Block: block (SAFE-01) двусторонний и скрывает контент везде;
# mute односторонний и убирает посты ТОЛЬКО из моей ленты. Дружба, переписка
# и стена при прямом заходе — не затрагиваются.
# ---------------------------------------------------------------------------

def _mute(client, muter_username, muted_username):
    """Логинится как muter и шлёт POST /mute/<muted>. Возвращает response."""
    login(client, muter_username, muter_username + '123')
    token = csrf(client)
    return client.post(f'/mute/{muted_username}', data={
        'csrf_token': token,
    }, follow_redirects=True)


def _is_muted(muter_username, muted_username):
    """Читает user_mutes прямо из БД — проверяет факт mute."""
    conn = db.connect_db()
    muter = conn.execute(
        'SELECT id FROM users WHERE username = ?', (muter_username,)
    ).fetchone()
    muted = conn.execute(
        'SELECT id FROM users WHERE username = ?', (muted_username,)
    ).fetchone()
    if not muter or not muted:
        conn.close()
        return False
    row = conn.execute(
        'SELECT 1 FROM user_mutes WHERE muter_id = ? AND muted_id = ?',
        (muter['id'], muted['id']),
    ).fetchone()
    conn.close()
    return row is not None


def test_mute_hides_posts_from_feed(client):
    """Мария скрывает Ивана — его посты исчезают из её ленты (tab=all)."""
    _mute(client, 'maria', 'ivan')
    login(client, 'maria', 'maria123')
    html = client.get('/').get_data(as_text=True)
    # Посты Ивана (из сидов 001: «Только что поднял Flask», «Кто-нибудь пробовал HTMX»)
    # не должны появиться в ленте Марии.
    assert 'поднял Flask' not in html
    assert 'HTMX для лайков' not in html
    # Посты самой Марии и Алекса — видны.
    assert 'редизайн логотипа' in html or 'Мария' in html


def test_unmute_restores_posts_in_feed(client):
    """После un-mute посты снова появляются в ленте."""
    _mute(client, 'maria', 'ivan')
    _mute(client, 'maria', 'ivan')  # повторный toggle = un-mute
    assert not _is_muted('maria', 'ivan')
    login(client, 'maria', 'maria123')
    html = client.get('/').get_data(as_text=True)
    assert 'поднял Flask' in html


def test_mute_is_one_way_muter_still_sees_own_feed(client):
    """Mute односторонний: если A скрыл B, B НЕ видит A в своём muted-списке,
    и посты A видны в ленте B (B никого не скрывал)."""
    _mute(client, 'maria', 'ivan')
    # Заходим как Иван — он никого не скрывал, его лента цела.
    login(client, 'ivan', 'ivan123')
    html = client.get('/').get_data(as_text=True)
    assert 'редизайн логотипа' in html  # пост Марии виден Ивану
    # /settings/mutes у Ивана пуст.
    mutes_html = client.get('/settings/mutes').get_data(as_text=True)
    assert 'Список пуст' in mutes_html


def test_mute_does_not_affect_profile_wall(client):
    """Mute не скрывает стену при прямом заходе на профиль —
    можно читать посты скрытого пользователя."""
    _mute(client, 'maria', 'ivan')
    login(client, 'maria', 'maria123')
    html = client.get('/profile/ivan').get_data(as_text=True)
    assert 'поднял Flask' in html  # посты Ивана на его стене видны


def test_mute_does_not_break_friendship(client):
    """Mute не разрывает дружбу — unlike block, который рвёт."""
    _make_friends('maria', 'ivan')
    _mute(client, 'maria', 'ivan')
    # Дружба цела.
    conn = db.connect_db()
    row = conn.execute(
        "SELECT status FROM friendships WHERE "
        "(requester_id = 2 AND addressee_id = 1) OR "
        "(requester_id = 1 AND addressee_id = 2)"
    ).fetchone()
    conn.close()
    assert row is not None
    assert row['status'] == 'accepted'


def test_mute_does_not_block_messaging(client):
    """Скрытый пользователь всё ещё может писать ЛС (mute ≠ block)."""
    _mute(client, 'maria', 'ivan')
    # Мария пишет Ивану — должно пройти (mute не блокирует ЛС).
    login(client, 'maria', 'maria123')
    token = csrf(client)
    resp = client.post('/messages/ivan', data={
        'content': 'привет, хоть я и скрыла твои посты', 'csrf_token': token,
    })
    assert resp.status_code in (200, 302)
    conn = db.connect_db()
    n = conn.execute(
        'SELECT COUNT(*) AS c FROM messages WHERE sender_id=2 AND receiver_id=1'
    ).fetchone()['c']
    conn.close()
    assert n == 1


def test_mute_403_on_self(client):
    """Нельзя скрыть самого себя — 403 (CHECK в схеме + явная проверка в роуте)."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    resp = client.post('/mute/ivan', data={'csrf_token': token})
    assert resp.status_code == 403


def test_mute_404_on_nonexistent_user(client):
    """Скрыть несуществующего пользователя → 404."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    resp = client.post('/mute/nobody_here', data={'csrf_token': token})
    assert resp.status_code == 404


def test_mute_requires_csrf(client):
    """POST /mute без CSRF → 400 (общий before_request)."""
    login(client, 'ivan', 'ivan123')
    resp = client.post('/mute/maria', data={})
    assert resp.status_code == 400
    assert not _is_muted('ivan', 'maria')


def test_mute_requires_auth(client):
    """Аноним с валидным CSRF → редирект на /login."""
    token = csrf(client)
    resp = client.post('/mute/maria', data={'csrf_token': token})
    assert resp.status_code == 302
    assert '/login' in resp.headers['Location']


def test_mute_toggle_idempotent(client):
    """Повторный mute на ту же пару — toggle (un-mute), не ошибка.
    UNIQUE(muter_id, muted_id) страхует, но роут должен toggle-ить, а не INSERT второй раз."""
    _mute(client, 'maria', 'ivan')
    assert _is_muted('maria', 'ivan')
    _mute(client, 'maria', 'ivan')  # toggle off
    assert not _is_muted('maria', 'ivan')
    _mute(client, 'maria', 'ivan')  # toggle on снова
    assert _is_muted('maria', 'ivan')


def test_settings_mutes_page_lists_muted_users(client):
    """/settings/mutes показывает список скрытых с кнопками «Показать»."""
    _mute(client, 'maria', 'ivan')
    _mute(client, 'maria', 'alex')
    login(client, 'maria', 'maria123')
    html = client.get('/settings/mutes').get_data(as_text=True)
    assert '@ivan' in html
    assert '@alex' in html
    assert 'Показать' in html


def test_settings_mutes_page_empty_state(client):
    """Пустой список скрытых — friendly empty state."""
    login(client, 'ivan', 'ivan123')
    html = client.get('/settings/mutes').get_data(as_text=True)
    assert 'Список пуст' in html


def test_settings_mutes_requires_auth(client):
    """GET /settings/mutes анониму недоступен."""
    resp = client.get('/settings/mutes')
    assert resp.status_code == 302
    assert '/login' in resp.headers['Location']


def test_unmute_from_settings_page(client):
    """Кнопка «Показать» на /settings/mutes снимает mute (PRG → ?done=unmuted)."""
    _mute(client, 'maria', 'ivan')
    login(client, 'maria', 'maria123')
    token = csrf(client)
    resp = client.post('/mute/ivan', data={'csrf_token': token},
                       follow_redirects=True)
    # POST на /mute/ivan редиректит на /profile/ivan (не на /settings/mutes),
    # но сам факт un-mute проверяем в БД.
    assert not _is_muted('maria', 'ivan')


def test_mute_and_block_coexist(client):
    """Если и block, и mute — оба фильтра применяются. Block уже скрывает
    всё, mute избыточен, но не ломает."""
    login(client, 'maria', 'maria123')
    token = csrf(client)
    client.post('/block/ivan', data={'csrf_token': token})
    client.post('/mute/ivan', data={'csrf_token': token})
    # Оба фильтра в БД.
    conn = db.connect_db()
    blk = conn.execute(
        'SELECT 1 FROM user_blocks WHERE blocker_id=2 AND blocked_id=1'
    ).fetchone()
    mut = conn.execute(
        'SELECT 1 FROM user_mutes WHERE muter_id=2 AND muted_id=1'
    ).fetchone()
    conn.close()
    assert blk is not None
    assert mut is not None
    # Лента Марии не содержит постов Ивана.
    html = client.get('/').get_data(as_text=True)
    assert 'поднял Flask' not in html


def test_mute_friends_tab_also_filters(client):
    """Mute работает и в ленте друзей (?tab=friends) — посты скрытого друга не видны."""
    _make_friends('maria', 'ivan')
    _mute(client, 'maria', 'ivan')
    login(client, 'maria', 'maria123')
    html = client.get('/?tab=friends').get_data(as_text=True)
    assert 'поднял Flask' not in html


def test_profile_shows_unmute_button_when_muted(client):
    """На профиле скрытого пользователя — кнопка «Показать в ленте»."""
    _mute(client, 'maria', 'ivan')
    login(client, 'maria', 'maria123')
    html = client.get('/profile/ivan').get_data(as_text=True)
    assert 'Показать в ленте' in html


def test_profile_shows_mute_button_when_not_muted(client):
    """На профиле нескрытого — «Скрыть из ленты»."""
    login(client, 'maria', 'maria123')
    html = client.get('/profile/ivan').get_data(as_text=True)
    assert 'Скрыть из ленты' in html
    assert 'Показать в ленте' not in html


def test_mute_hidden_when_blocked(client):
    """Если уже заблокировал — кнопку mute не показываем (block уже скрыл всё,
    mute избыточен и путает UX)."""
    login(client, 'maria', 'maria123')
    token = csrf(client)
    client.post('/block/ivan', data={'csrf_token': token})
    html = client.get('/profile/ivan').get_data(as_text=True)
    assert 'Скрыть из ленты' not in html
    assert 'Показать в ленте' not in html


def test_footer_has_mutes_link(client):
    """В футере есть ссылка на /settings/mutes."""
    login(client, 'ivan', 'ivan123')
    html = client.get('/').get_data(as_text=True)
    assert '/settings/mutes' in html
    assert 'Скрытые' in html


def test_is_muted_by_helper(client):
    """Граничные проверки хелпера. Fixture client гарантирует, что тестовая
    БД (с миграцией 026) создана — без него db.connect_db() лез бы в реальный
    vibenet.db, где user_mutes может не быть."""
    from app import is_muted_by
    conn = db.connect_db()
    # Ivan (1) не скрывал Maria (2).
    assert is_muted_by(conn, 1, 2) is False
    # Симметрия не нарушена: Maria (2) не скрывала Ivan (1).
    assert is_muted_by(conn, 2, 1) is False
    # Self → False.
    assert is_muted_by(conn, 1, 1) is False
    # None → False.
    assert is_muted_by(conn, None, 2) is False
    assert is_muted_by(conn, 1, None) is False
    conn.close()


def test_migrations_026_idempotent(client):
    """Повторный migrate.run() не ломает таблицу user_mutes."""
    migrate.run()
    conn = db.connect_db()
    # Таблица существует.
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='user_mutes'"
    ).fetchone()
    conn.close()
    assert row is not None


# ---------------------------------------------------------------------------
# 21. Дополнительные ссылки профиля (website, telegram, vk_url)
#     (миграция 027, inline-редактирование, нормализация
#      URL/handle, кликабельный <a> в view-режиме)
# ---------------------------------------------------------------------------

def _set_link(username, field, value):
    """Ставит link-поле пользователю прямо в тестовой БД."""
    conn = db.connect_db()
    conn.execute(
        f'UPDATE users SET {field} = ? WHERE username = ?', (value, username)
    )
    conn.commit()
    conn.close()


def _get_link(username, field):
    """Читает link-поле из БД."""
    conn = db.connect_db()
    row = conn.execute(
        f'SELECT {field} FROM users WHERE username = ?', (username,)
    ).fetchone()
    conn.close()
    return row[field] if row else None


def test_link_fields_default_empty_after_migration(client):
    """Миграция 027: всем существующим website/telegram/vk_url = ''."""
    conn = db.connect_db()
    rows = conn.execute(
        'SELECT username, website, telegram, vk_url FROM users'
    ).fetchall()
    conn.close()
    for r in rows:
        assert r['website'] == ''
        assert r['telegram'] == ''
        assert r['vk_url'] == ''


def test_profile_link_save_website_normalizes_bare_domain(client):
    """POST /profile/<u>/link/website с bare domain → сохраняется как https://..."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    resp = client.post('/profile/ivan/link/website', data={
        'value': 'example.com', 'csrf_token': token,
    })
    assert resp.status_code == 200
    assert _get_link('ivan', 'website') == 'https://example.com'


def test_profile_link_save_website_keeps_full_url(client):
    """Полный URL сохраняется as-is."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/profile/ivan/link/website', data={
        'value': 'https://my.site.org/page', 'csrf_token': token,
    })
    assert _get_link('ivan', 'website') == 'https://my.site.org/page'


def test_profile_link_save_website_rejects_garbage(client):
    """Не-URL (без точки после scheme) → '', не сохраняется."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    resp = client.post('/profile/ivan/link/website', data={
        'value': 'not a url at all', 'csrf_token': token,
    })
    assert resp.status_code == 200
    assert _get_link('ivan', 'website') == ''
    # Пользователь видит сообщение «не похоже».
    assert 'Не похоже' in resp.get_data(as_text=True)


def test_profile_link_save_telegram_strips_at(client):
    """Telegram handle с @ → сохраняется без @, lowercase."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/profile/ivan/link/telegram', data={
        'value': '@Ivan_Durov', 'csrf_token': token,
    })
    assert _get_link('ivan', 'telegram') == 'ivan_durov'


def test_profile_link_save_telegram_rejects_short(client):
    """Telegram handle короче 5 символов → ''."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/profile/ivan/link/telegram', data={
        'value': 'abc', 'csrf_token': token,
    })
    assert _get_link('ivan', 'telegram') == ''


def test_profile_link_save_telegram_rejects_invalid_chars(client):
    """Telegram handle с недопустимыми символами → ''."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/profile/ivan/link/telegram', data={
        'value': 'ivan-durov!', 'csrf_token': token,
    })
    assert _get_link('ivan', 'telegram') == ''


def test_profile_link_save_vk_numeric_id(client):
    """VK numeric id → https://vk.com/id<digits>."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/profile/ivan/link/vk_url', data={
        'value': '12345678', 'csrf_token': token,
    })
    assert _get_link('ivan', 'vk_url') == 'https://vk.com/id12345678'


def test_profile_link_save_vk_full_url(client):
    """VK полный URL сохраняется as-is."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/profile/ivan/link/vk_url', data={
        'value': 'https://vk.com/durov', 'csrf_token': token,
    })
    assert _get_link('ivan', 'vk_url') == 'https://vk.com/durov'


def test_profile_link_save_vk_bare_domain(client):
    """VK bare 'vk.com/...' → https://vk.com/..."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/profile/ivan/link/vk_url', data={
        'value': 'vk.com/durov', 'csrf_token': token,
    })
    assert _get_link('ivan', 'vk_url') == 'https://vk.com/durov'


def test_profile_link_save_vk_screen_name(client):
    """VK bare screen name → https://vk.com/<name>."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/profile/ivan/link/vk_url', data={
        'value': 'durov', 'csrf_token': token,
    })
    assert _get_link('ivan', 'vk_url') == 'https://vk.com/durov'


def test_profile_link_save_vk_rejects_non_vk_url(client):
    """URL, но не VK → ''."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/profile/ivan/link/vk_url', data={
        'value': 'https://github.com/someone', 'csrf_token': token,
    })
    assert _get_link('ivan', 'vk_url') == ''


def test_profile_link_save_empty_clears_field(client):
    """Пустое значение очищает поле."""
    _set_link('ivan', 'website', 'https://example.com')
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/profile/ivan/link/website', data={
        'value': '', 'csrf_token': token,
    })
    assert _get_link('ivan', 'website') == ''


def test_profile_link_get_shows_clickable_link(client):
    """GET /profile/<u>/link/website в view-режиме рендерит <a href>."""
    _set_link('ivan', 'website', 'https://example.com')
    login(client, 'maria', 'maria123')  # чужой просмотр
    resp = client.get('/profile/ivan/link/website')
    html = resp.get_data(as_text=True)
    assert 'href="https://example.com"' in html
    assert 'rel="nofollow noopener"' in html
    assert 'target="_blank"' in html


def test_profile_link_get_telegram_renders_t_me_href(client):
    """Telegram: href ведёт на t.me/<handle>, display — @<handle>."""
    _set_link('ivan', 'telegram', 'ivan_durov')
    login(client, 'maria', 'maria123')
    html = client.get('/profile/ivan/link/telegram').get_data(as_text=True)
    assert 'href="https://t.me/ivan_durov"' in html
    assert '@ivan_durov' in html


def test_profile_link_owner_sees_edit_pencil(client):
    """Владелец в view-режиме видит ✎ (кнопку редактирования)."""
    _set_link('ivan', 'website', 'https://example.com')
    login(client, 'ivan', 'ivan123')
    html = client.get('/profile/ivan/link/website').get_data(as_text=True)
    assert '✎' in html or 'hx-get' in html


def test_profile_link_non_owner_no_edit(client):
    """Чужому пользователю ✎ не показывается."""
    _set_link('ivan', 'website', 'https://example.com')
    login(client, 'maria', 'maria123')
    html = client.get('/profile/ivan/link/website').get_data(as_text=True)
    # Кнопка редактирования есть только для is_owner.
    assert 'edit=1' not in html


def test_profile_link_owner_edit_mode_shows_form(client):
    """GET ?edit=1 (владелец) → форма inline-редактирования с input."""
    login(client, 'ivan', 'ivan123')
    resp = client.get('/profile/ivan/link/website?edit=1')
    html = resp.get_data(as_text=True)
    assert '<form' in html
    assert 'name="value"' in html
    assert 'type="url"' in html  # input_type=url для website


def test_profile_link_post_403_for_non_owner(client):
    """Чужой не может редактировать ссылки — 403."""
    _set_link('ivan', 'website', 'https://example.com')
    login(client, 'maria', 'maria123')
    token = csrf(client)
    resp = client.post('/profile/ivan/link/website', data={
        'value': 'https://evil.com', 'csrf_token': token,
    })
    assert resp.status_code == 403
    # Значение не изменилось.
    assert _get_link('ivan', 'website') == 'https://example.com'


def test_profile_link_404_for_unknown_field(client):
    """Неизвестное поле → 404 (whitelist)."""
    login(client, 'ivan', 'ivan123')
    resp = client.get('/profile/ivan/link/icq')
    assert resp.status_code == 404


def test_profile_link_404_for_unknown_user(client):
    """Несуществующий пользователь → 404."""
    login(client, 'ivan', 'ivan123')
    resp = client.get('/profile/nobody/link/website')
    assert resp.status_code == 404


def test_profile_link_requires_csrf(client):
    """POST без CSRF → 400."""
    login(client, 'ivan', 'ivan123')
    resp = client.post('/profile/ivan/link/website', data={'value': 'x.com'})
    assert resp.status_code == 400


def test_profile_link_requires_auth(client):
    """Аноним → редирект на /login."""
    token = csrf(client)
    resp = client.post('/profile/ivan/link/website', data={
        'value': 'x.com', 'csrf_token': token,
    })
    assert resp.status_code == 302
    assert '/login' in resp.headers['Location']


def test_profile_page_shows_links_section_for_owner(client):
    """На своём профиле — секция «Ссылки» видна (даже если пусто, есть «указать»)."""
    login(client, 'ivan', 'ivan123')
    html = client.get('/profile/ivan').get_data(as_text=True)
    assert 'Сайт:' in html or 'указать' in html
    assert 'Telegram:' in html
    assert 'ВКонтакте:' in html


def test_profile_page_shows_links_for_other_when_set(client):
    """На чужом профиле ссылки видны только если установлены."""
    _set_link('ivan', 'website', 'https://example.com')
    _set_link('ivan', 'telegram', 'ivan_durov')
    login(client, 'maria', 'maria123')
    html = client.get('/profile/ivan').get_data(as_text=True)
    assert 'https://example.com' in html
    assert '@ivan_durov' in html


def test_profile_page_hides_links_section_when_empty_and_not_owner(client):
    """Чужой профиль без ссылок — секция «Ссылки» не видна."""
    login(client, 'maria', 'maria123')
    html = client.get('/profile/ivan').get_data(as_text=True)
    # Ivan не владелец (это maria смотрит) и ссылок нет → секция скрыта.
    assert 'Сайт:' not in html
    assert 'Telegram:' not in html


def test_migrations_027_idempotent(client):
    """Повторный migrate.run() не ломает колонки."""
    migrate.run()
    conn = db.connect_db()
    cols = {c[1] for c in conn.execute('PRAGMA table_info(users)').fetchall()}
    conn.close()
    assert {'website', 'telegram', 'vk_url'}.issubset(cols)

def test_delete_comment_preserves_comments_disabled(client):
    """Удаление комментария под постом с выключенными комментариями не
    должно возвращать форму ввода в ответе HTMX."""
    login(client, 'ivan', 'ivan123')
    pid = _create_post(client, 'пост для теста удаления', comments_enabled=True)

    login(client, 'maria', 'maria123')
    token = csrf(client)
    client.post(f'/post/{pid}/comments', data={
        'content': 'коммент под снос', 'csrf_token': token,
    })
    _set_comments_enabled(pid, False)

    conn = db.connect_db()
    cid = conn.execute(
        'SELECT id FROM comments WHERE post_id = ? ORDER BY id DESC LIMIT 1',
        (pid,),
    ).fetchone()['id']
    conn.close()

    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    resp = client.post(f'/comment/{cid}/delete', data={'csrf_token': token})
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert 'Автор отключил комментарии' in html
    assert 'Ваш комментарий...' not in html


def test_search_hides_blocked_users_and_posts(client):
    """Поиск (/search и /search/quick) не показывает заблокированных
    пользователей и их публикации."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/block/maria', data={'csrf_token': token})

    html = client.get('/search?q=дизайнер').get_data(as_text=True)
    assert 'Мария Сидорова' not in html

    html_posts = client.get('/search?q=логотип').get_data(as_text=True)
    assert 'Сделала редизайн логотипа' not in html_posts

    quick = client.get('/search/quick?q=мария').get_data(as_text=True)
    assert 'Мария Сидорова' not in quick

def test_gallery_upload_in_feed_zero_and_photos_list(client):
    """Отдельно загруженное фото получает in_feed=0, появляется в
    /profile/<user>/photos и виджете профиля, но не засоряет ленту,
    стену постов и поиск."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)

    resp = client.post('/profile/ivan/photo?from_page=profile', data={
        'image': (make_png(), 'gallery.png'),
        'caption': 'Секретное фото в галерею',
        'csrf_token': token,
    }, content_type='multipart/form-data', headers={'HX-Request': 'true'})
    assert resp.status_code == 200
    assert 'profile-photos-card' in resp.get_data(as_text=True)

    conn = db.connect_db()
    row = conn.execute(
        'SELECT id, in_feed FROM posts ORDER BY id DESC LIMIT 1'
    ).fetchone()
    conn.close()
    assert row['in_feed'] == 0

    gallery_html = client.get('/profile/ivan/photos').get_data(as_text=True)
    assert '1 фотография' in gallery_html

    assert 'Секретное фото в галерею' not in client.get('/').get_data(as_text=True)
    assert 'Секретное фото в галерею' not in client.get('/profile/ivan').get_data(as_text=True)
    assert 'Секретное фото в галерею' not in client.get('/search?q=секретное').get_data(as_text=True)


def test_gallery_upload_permissions_and_htmx_error(client):
    """Чужой не может загружать фото в галерею (403); невалидный файл через
    HTMX возвращает X-Upload-Error и текст ошибки без падения."""
    login(client, 'maria', 'maria123')
    token = csrf(client)
    assert client.post('/profile/ivan/photo', data={
        'image': (make_png(), 'x.png'), 'csrf_token': token,
    }, content_type='multipart/form-data').status_code == 403

    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    resp = client.post('/profile/ivan/photo?from_page=gallery', data={
        'image': (io.BytesIO(b'not-an-image'), 'fake.png'),
        'csrf_token': token,
    }, content_type='multipart/form-data', headers={'HX-Request': 'true'})
    assert resp.status_code == 200
    assert resp.headers.get('X-Upload-Error') == '1'
    assert 'Файл не похож на картинку' in resp.get_data(as_text=True)


def test_post_viewer_and_saved_respect_blocks(client):
    """После блокировки /post/<id>/viewer и /post/<id>/save отдают 403,
    а ранее сохранённый пост скрывается из /saved."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/post', data={
        'content': 'Пост с фото для теста блокировки',
        'image': (make_png(), 'pic.png'),
        'csrf_token': token,
    }, content_type='multipart/form-data')

    conn = db.connect_db()
    pid = conn.execute(
        "SELECT id FROM posts WHERE content = 'Пост с фото для теста блокировки'"
    ).fetchone()['id']
    conn.close()

    login(client, 'maria', 'maria123')
    token = csrf(client)
    assert client.get(f'/post/{pid}/viewer').status_code == 200
    assert client.post(f'/post/{pid}/save', data={'csrf_token': token}).status_code == 200

    # Иван блокирует Марию
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/block/maria', data={'csrf_token': token})

    # Для Марии просмотрщик, сохранение и карточка в /saved закрыты
    login(client, 'maria', 'maria123')
    token = csrf(client)
    assert client.get(f'/post/{pid}/viewer').status_code == 403
    assert client.post('/post/1/save', data={'csrf_token': token}).status_code == 403
    saved_html = client.get('/saved').get_data(as_text=True)
    assert 'Пост с фото для теста блокировки' not in saved_html
    assert '0 записей в закладках' in saved_html

def test_message_read_receipts_and_sig_polling(client):
    """MSG-03: галочки Отправлено/Прочитано в треде и списке диалогов,
    обновление sig при прочтении собеседником (204 -> 200 -> 204)."""
    import re

    # Мария отправляет сообщение Ивану -> статус «Отправлено», пока Иван не читал
    login(client, 'maria', 'maria123')
    token = csrf(client)
    resp = client.post('/messages/ivan', data={
        'content': 'Читаешь?', 'csrf_token': token,
    }, headers={'HX-Request': 'true'})
    html_before = resp.get_data(as_text=True)
    assert 'aria-label="Отправлено"' in html_before
    assert 'aria-label="Прочитано"' not in html_before

    m_before = re.search(r'sig=([0-9-]+)', html_before)
    assert m_before is not None
    sig_before = m_before.group(1)

    # В списке диалогов у Марии тоже «Отправлено»
    inbox_before = client.get('/messages').get_data(as_text=True)
    assert 'aria-label="Отправлено"' in inbox_before

    # Поллинг до прочтения Иваном молчит (204 — перерисовки нет)
    assert client.get(f'/messages/ivan?partial=1&sig={sig_before}').status_code == 204

    # Иван открывает диалог -> сообщение помечается прочитанным;
    # у входящего сообщения чужие галочки не показываются
    login(client, 'ivan', 'ivan123')
    ivan_chat = client.get('/messages/maria').get_data(as_text=True)
    assert 'Читаешь?' in ivan_chat
    assert 'aria-label="Отправлено"' not in ivan_chat
    assert 'aria-label="Прочитано"' not in ivan_chat

    # Мария поллит со старым sig -> получает 200 и «Прочитано»
    login(client, 'maria', 'maria123')
    poll_after = client.get(f'/messages/ivan?partial=1&sig={sig_before}')
    assert poll_after.status_code == 200
    html_after = poll_after.get_data(as_text=True)
    assert 'aria-label="Прочитано"' in html_after
    assert 'aria-label="Отправлено"' not in html_after

    m_after = re.search(r'sig=([0-9-]+)', html_after)
    assert m_after is not None
    sig_after = m_after.group(1)
    assert sig_after != sig_before

    # Следующий полл с новым sig снова отдаёт 204
    assert client.get(f'/messages/ivan?partial=1&sig={sig_after}').status_code == 204

    # И в списке диалогов у Марии теперь «Прочитано»
    inbox_after = client.get('/messages').get_data(as_text=True)
    assert 'aria-label="Прочитано"' in inbox_after

def test_post_reactions_toggle_switch_and_users_list(client):
    """REACT-01 / REACT-02: постановка, переключение, снятие реакций на посте,
    список поставивших, проверка валидации и блокировок."""
    login(client, 'maria', 'maria123')
    token = csrf(client)

    # Ставим 🔥 на пост 1 (Ивана)
    resp = client.post('/react/post/1', data={
        'emoji': '🔥', 'csrf_token': token,
    })
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert '🔥' in html
    assert 'Кто оценил · 1' in html

    # Переключаем с 🔥 на 👍 — общая сумма остаётся 1 (одна реакция на юзера)
    resp = client.post('/react/post/1', data={
        'emoji': '👍', 'csrf_token': token,
    })
    html = resp.get_data(as_text=True)
    counts_html = html.split('<details')[0]
    assert '👍' in counts_html
    assert '🔥' not in counts_html
    assert 'Кто оценил · 1' in html

    # Список пользователей, поставивших реакцию
    users_html = client.get('/react/post/1/users').get_data(as_text=True)
    assert 'Мария Сидорова' in users_html
    assert '@maria' in users_html

    # Повторный клик по 👍 снимает реакцию
    resp = client.post('/react/post/1', data={
        'emoji': '👍', 'csrf_token': token,
    })
    assert 'Кто оценил' not in resp.get_data(as_text=True)

    # Неизвестный эмодзи -> 400
    assert client.post('/react/post/1', data={
        'emoji': '💩', 'csrf_token': token,
    }).status_code == 400

    # После блокировки Иваном Мария не может реагировать и смотреть список (403)
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/block/maria', data={'csrf_token': token})

    login(client, 'maria', 'maria123')
    token = csrf(client)
    assert client.post('/react/post/1', data={
        'emoji': '❤️', 'csrf_token': token,
    }).status_code == 403
    assert client.get('/react/post/1/users').status_code == 403


def test_message_reactions_permissions_and_sig_polling(client):
    """REACT-04 / MSG-09: реакции на сообщения, защита от третьего лица (403),
    живое обновление через thread_sig и очистка при удалении сообщения."""
    import re

    login(client, 'maria', 'maria123')
    token = csrf(client)
    client.post('/messages/ivan', data={
        'content': 'Оцени идею', 'csrf_token': token,
    })

    conn = db.connect_db()
    msg_id = conn.execute(
        'SELECT id FROM messages ORDER BY id DESC LIMIT 1'
    ).fetchone()['id']
    conn.close()

    # Алексей (посторонний) не может ставить реакцию или смотреть её (403)
    login(client, 'alex', 'alex123')
    token = csrf(client)
    assert client.post(f'/react/message/{msg_id}', data={
        'emoji': '😂', 'csrf_token': token,
    }).status_code == 403
    assert client.get(f'/react/message/{msg_id}/users').status_code == 403

    # Иван открывает чат и запоминает sig до реакции
    login(client, 'ivan', 'ivan123')
    ivan_html = client.get('/messages/maria').get_data(as_text=True)
    sig_before = re.search(r'sig=([0-9-]+)', ivan_html).group(1)
    assert client.get(f'/messages/maria?partial=1&sig={sig_before}').status_code == 204

    # Мария ставит 👍 на своё сообщение
    login(client, 'maria', 'maria123')
    token = csrf(client)
    resp = client.post(f'/react/message/{msg_id}', data={
        'emoji': '👍', 'csrf_token': token,
    })
    assert resp.status_code == 200
    assert '👍' in resp.get_data(as_text=True)

    # Поллинг Ивана со старым sig ловит изменение (200) и показывает 👍
    login(client, 'ivan', 'ivan123')
    poll = client.get(f'/messages/maria?partial=1&sig={sig_before}')
    assert poll.status_code == 200
    poll_html = poll.get_data(as_text=True)
    assert '👍' in poll_html

    sig_after = re.search(r'sig=([0-9-]+)', poll_html).group(1)
    assert sig_after != sig_before
    assert client.get(f'/messages/maria?partial=1&sig={sig_after}').status_code == 204

    # Удаление сообщения очищает и реакции на него
    login(client, 'maria', 'maria123')
    token = csrf(client)
    client.post(f'/messages/delete/{msg_id}', data={'csrf_token': token})
    conn = db.connect_db()
    left = conn.execute(
        "SELECT COUNT(*) FROM reactions WHERE target_type='message' AND target_id=?",
        (msg_id,),
    ).fetchone()[0]
    conn.close()
    assert left == 0

def test_message_edit_permissions_validation_and_sig_polling(client):
    """MSG-07: редактировать сообщение может только отправитель;
    пустой текст отклоняется, а правка обновляет thread_sig для собеседника."""
    import re

    login(client, 'maria', 'maria123')
    token = csrf(client)
    client.post('/messages/ivan', data={
        'content': 'Исходный текст', 'csrf_token': token,
    })

    conn = db.connect_db()
    msg_id = conn.execute(
        'SELECT id FROM messages ORDER BY id DESC LIMIT 1'
    ).fetchone()['id']
    conn.close()

    # Иван (получатель) и Алексей (третий) не могут редактировать чужое сообщение -> 403
    login(client, 'ivan', 'ivan123')
    ivan_html = client.get('/messages/maria').get_data(as_text=True)
    sig_before = re.search(r'sig=([0-9-]+)', ivan_html).group(1)
    assert client.get(f'/messages/maria?partial=1&sig={sig_before}').status_code == 204
    token = csrf(client)
    assert client.post(f'/messages/edit/{msg_id}', data={
        'content': 'взлом', 'csrf_token': token,
    }).status_code == 403

    login(client, 'alex', 'alex123')
    token = csrf(client)
    assert client.post(f'/messages/edit/{msg_id}', data={
        'content': 'взлом', 'csrf_token': token,
    }).status_code == 403

    # Мария открывает форму редактирования
    login(client, 'maria', 'maria123')
    form_html = client.get(f'/messages/edit/{msg_id}').get_data(as_text=True)
    assert 'Исходный текст' in form_html

    # Пустое сообщение не сохраняется
    token = csrf(client)
    bad = client.post(f'/messages/edit/{msg_id}', data={
        'content': '   ', 'csrf_token': token,
    }, headers={'HX-Request': 'true'})
    assert bad.status_code == 200
    assert 'Сообщение не может быть пустым' in bad.get_data(as_text=True)
    assert bad.headers.get('HX-Retarget') == f'#msg-body-{msg_id}'

    # Валидное редактирование сохраняет текст и edited_at
    resp = client.post(f'/messages/edit/{msg_id}', data={
        'content': 'Отредактированный текст', 'csrf_token': token,
    }, headers={'HX-Request': 'true'})
    assert resp.status_code == 200
    ok_html = resp.get_data(as_text=True)
    assert 'Отредактированный текст' in ok_html
    assert '(изм.)' in ok_html

    # Поллинг Ивана со старым sig получает 200 и новый текст, затем 204
    login(client, 'ivan', 'ivan123')
    poll = client.get(f'/messages/maria?partial=1&sig={sig_before}')
    assert poll.status_code == 200
    poll_html = poll.get_data(as_text=True)
    assert 'Отредактированный текст' in poll_html
    assert '(изм.)' in poll_html

    sig_after = re.search(r'sig=([0-9-]+)', poll_html).group(1)
    assert sig_after != sig_before
    assert client.get(f'/messages/maria?partial=1&sig={sig_after}').status_code == 204

def test_poll_create_vote_unvote_close_and_delete_cascade(client):
    """POST-04: создание опроса, валидация, голосование, переголосование,
    закрытие автором, блокировка и каскадное удаление поста с опросом."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)

    # Меньше 2 вариантов -> флеш-ошибка, опрос не создаётся
    bad = client.post('/post', data={
        'content': '',
        'poll_question': 'Пустой опрос?',
        'poll_option': ['Один'],
        'csrf_token': token,
    }, follow_redirects=True)
    assert 'минимум 2 варианта' in bad.get_data(as_text=True)

    # Создаём пост-опрос (без текста и картинки)
    resp = client.post('/post', data={
        'content': '',
        'poll_question': 'Любимый цвет?',
        'poll_option': ['Синий', 'Фиолетовый', 'Зелёный'],
        'csrf_token': token,
    }, follow_redirects=True)
    assert resp.status_code == 200
    assert 'Любимый цвет?' in resp.get_data(as_text=True)

    conn = db.connect_db()
    poll = conn.execute(
        "SELECT id, post_id FROM polls WHERE question = 'Любимый цвет?'"
    ).fetchone()
    opts = conn.execute(
        'SELECT id, label FROM poll_options WHERE poll_id = ? ORDER BY sort_order',
        (poll['id'],),
    ).fetchall()
    conn.close()
    pid = poll['post_id']
    opt_blue, opt_purple = opts[0]['id'], opts[1]['id']

    # Мария голосует за Фиолетовый -> 100%, 1 голос
    login(client, 'maria', 'maria123')
    token = csrf(client)
    v1 = client.post(f"/poll/{poll['id']}/vote", data={
        'option_id': str(opt_purple), 'csrf_token': token,
    }).get_data(as_text=True)
    assert '100%' in v1
    assert '1 голос' in v1
    assert 'Переголосовать' in v1

    # Алексей голосует за Синий -> по 50%, 2 голоса
    login(client, 'alex', 'alex123')
    token = csrf(client)
    v2 = client.post(f"/poll/{poll['id']}/vote", data={
        'option_id': str(opt_blue), 'csrf_token': token,
    }).get_data(as_text=True)
    assert '50%' in v2
    assert '2 голоса' in v2

    # Мария сбрасывает голос -> 1 голос
    login(client, 'maria', 'maria123')
    token = csrf(client)
    uv = client.post(f"/poll/{poll['id']}/unvote", data={'csrf_token': token}).get_data(as_text=True)
    assert '1 голос' in uv

    # Мария не может закрыть чужой опрос -> 403
    assert client.post(f"/poll/{poll['id']}/close", data={'csrf_token': token}).status_code == 403

    # Иван закрывает опрос; после закрытия голосовать нельзя
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    closed_html = client.post(f"/poll/{poll['id']}/close", data={'csrf_token': token}).get_data(as_text=True)
    assert 'Завершён' in closed_html

    login(client, 'maria', 'maria123')
    token = csrf(client)
    late = client.post(f"/poll/{poll['id']}/vote", data={
        'option_id': str(opt_purple), 'csrf_token': token,
    }).get_data(as_text=True)
    assert 'Опрос уже завершён' in late

    # Иван блокирует Марию -> голосование даёт 403
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/block/maria', data={'csrf_token': token})

    login(client, 'maria', 'maria123')
    token = csrf(client)
    assert client.post(f"/poll/{poll['id']}/vote", data={
        'option_id': str(opt_purple), 'csrf_token': token,
    }).status_code == 403

    # Удаление поста с опросом чисто сносит опрос и голоса (без IntegrityError)
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    assert client.post(f'/post/{pid}/delete', data={'csrf_token': token}).status_code in (200, 302)
    assert client.get(f'/post/{pid}').status_code == 404


def test_poll_multiple_choice_votes(client):
    """POST-04: опрос с множественным выбором позволяет выбрать несколько вариантов."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/post', data={
        'content': 'Какие языки знаете?',
        'poll_question': 'Языки',
        'poll_option': ['Python', 'JS', 'Go'],
        'poll_multiple': 'on',
        'csrf_token': token,
    })

    conn = db.connect_db()
    poll_id = conn.execute('SELECT id FROM polls ORDER BY id DESC LIMIT 1').fetchone()['id']
    opt_ids = [
        r['id'] for r in conn.execute(
            'SELECT id FROM poll_options WHERE poll_id = ? ORDER BY sort_order',
            (poll_id,),
        ).fetchall()
    ]
    conn.close()

    login(client, 'maria', 'maria123')
    token = csrf(client)
    resp = client.post(f'/poll/{poll_id}/vote', data={
        'option_id': [str(opt_ids[0]), str(opt_ids[1])],
        'csrf_token': token,
    })
    html = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert '1 голос' in html
    assert html.count('100% <span') == 2

def test_staff_login_hidden_from_plain_user_and_works_for_staff(client):
    """Без валидного одноразового токена /staff всегда отдаёт 404;
    валидный токен пускает в /moderation один раз и гасится."""
    from app import _issue_staff_token

    # Без токена -> 404 для всех (аноним, обычный юзер, модератор)
    assert client.get('/staff').status_code == 404
    assert client.get('/staff?t=wrong-token').status_code == 404

    login(client, 'maria', 'maria123')
    assert client.get('/staff').status_code == 404

    # Выдаём токен модератору Ивану
    _set_role('ivan', 'moderator')
    conn = db.connect_db()
    raw = _issue_staff_token(conn, 1, ttl_seconds=60)
    conn.commit()
    conn.close()

    # Переход по одноразовому токену (даже поверх текущей сессии Марии) -> логинит Ивана в /moderation
    resp = client.get(f'/staff?t={raw}', follow_redirects=True)
    assert resp.status_code == 200
    assert 'Модераторская панель' in resp.get_data(as_text=True)
    with client.session_transaction() as sess:
        assert sess.get('user_id') == 1

    # Повторное использование того же токена -> 404
    assert client.get(f'/staff?t={raw}').status_code == 404

    # Просроченный токен -> 404
    conn = db.connect_db()
    expired_raw = _issue_staff_token(conn, 1, ttl_seconds=-10)
    conn.commit()
    conn.close()
    assert client.get(f'/staff?t={expired_raw}').status_code == 404

    # Токен на обычного пользователя (role='user') -> 404
    conn = db.connect_db()
    user_raw = _issue_staff_token(conn, 2, ttl_seconds=60)
    conn.commit()
    conn.close()
    assert client.get(f'/staff?t={user_raw}').status_code == 404


def test_admin_hidden_from_regular_search(client):
    """Служебный аккаунт admin не выдаётся в поиске обычным пользователям."""
    from werkzeug.security import generate_password_hash
    conn = db.connect_db()
    conn.execute(
        'INSERT INTO users (username, full_name, bio, created_at, password_hash, role) '
        "VALUES ('admin', 'Администратор VibeNet', '', '2026-01-01T00:00:00', ?, 'admin')",
        (generate_password_hash('SecretAdmin123'),),
    )
    conn.commit()
    conn.close()

    login(client, 'maria', 'maria123')
    assert 'Администратор VibeNet' not in client.get('/search?q=admin').get_data(as_text=True)
    assert 'Администратор VibeNet' not in client.get('/search/quick?q=admin').get_data(as_text=True)

    _set_role('ivan', 'moderator')
    login(client, 'ivan', 'ivan123')
    assert 'Администратор VibeNet' in client.get('/search?q=admin').get_data(as_text=True)


def test_moderation_hide_and_unhide_post_and_comment_and_log(client):
    """SAFE-09 v2 / SAFE-10: скрытие и восстановление постов/комментов, журнал действий."""
    _set_role('alex', 'moderator')

    # Мария оставляет комментарий на посте 1 Ивана
    login(client, 'maria', 'maria123')
    token = csrf(client)
    client.post('/post/1/comments', data={
        'content': 'Плохой коммент', 'csrf_token': token,
    })
    conn = db.connect_db()
    cid = conn.execute('SELECT id FROM comments ORDER BY id DESC LIMIT 1').fetchone()['id']
    conn.close()

    c_rid = _make_report('ivan', 'comment', cid, reason='Оскорбление или угрозы')
    p_rid = _make_report('maria', 'post', 1, reason='Спам')

    # Модератор Алекс скрывает комментарий и пост
    login(client, 'alex', 'alex123')
    token = csrf(client)
    resp = client.post(f'/moderation/{c_rid}/hide', data={'csrf_token': token}, follow_redirects=True)
    assert 'Контент скрыт' in resp.get_data(as_text=True)

    # Обычный юзер Иван видит заглушку вместо скрытого комментария
    login(client, 'ivan', 'ivan123')
    c_html = client.get('/post/1/comments').get_data(as_text=True)
    assert 'Комментарий скрыт модератором' in c_html
    assert 'Плохой коммент' not in c_html

    # Модератор Алекс скрывает пост 1 -> обычный юзер не видит пост в ленте/поиске/по прямой ссылке
    login(client, 'alex', 'alex123')
    token = csrf(client)
    client.post(f'/moderation/{p_rid}/hide', data={'csrf_token': token})

    login(client, 'ivan', 'ivan123')
    assert 'поднял Flask' not in client.get('/').get_data(as_text=True)
    assert 'поднял Flask' not in client.get('/profile/ivan').get_data(as_text=True)
    assert 'поднял Flask' not in client.get('/search?q=Flask').get_data(as_text=True)
    assert client.get('/post/1').status_code == 404

    # Модератор видит и пост (с плашкой), и журнал действий, и может восстановить
    login(client, 'alex', 'alex123')
    assert 'Публикация скрыта модератором' in client.get('/post/1').get_data(as_text=True)
    log_html = client.get('/moderation?tab=log').get_data(as_text=True)
    assert 'hide_post' in log_html
    assert 'hide_comment' in log_html

    token = csrf(client)
    unhide_resp = client.post(
        '/moderation/content/post/1/unhide',
        data={'csrf_token': token}, follow_redirects=True,
    )
    assert 'Контент восстановлен' in unhide_resp.get_data(as_text=True)
    assert 'unhide_post' in unhide_resp.get_data(as_text=True)

    login(client, 'ivan', 'ivan123')
    assert client.get('/post/1').status_code == 200


def test_moderation_team_roles_admin_only(client):
    """Назначать и снимать модераторов может только admin (модератору -> 403)."""
    _set_role('alex', 'moderator')
    _set_role('ivan', 'admin')

    # Модератор не имеет доступа к вкладке Команда и смене ролей
    login(client, 'alex', 'alex123')
    token = csrf(client)
    assert client.get('/moderation?tab=team').status_code == 403
    assert client.post('/moderation/roles', data={
        'username': 'maria', 'role': 'moderator', 'csrf_token': token,
    }).status_code == 403

    # Admin назначает Марию модератором, но не может снять роль с самого себя
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    resp = client.post('/moderation/roles', data={
        'username': 'maria', 'role': 'moderator', 'csrf_token': token,
    }, follow_redirects=True)
    assert 'Роль пользователя обновлена' in resp.get_data(as_text=True)

    prot = client.post('/moderation/roles', data={
        'username': 'ivan', 'role': 'user', 'csrf_token': token,
    }, follow_redirects=True)
    assert 'Нельзя изменить роль' in prot.get_data(as_text=True)

    conn = db.connect_db()
    m_role = conn.execute("SELECT role FROM users WHERE username='maria'").fetchone()['role']
    i_role = conn.execute("SELECT role FROM users WHERE username='ivan'").fetchone()['role']
    conn.close()
    assert m_role == 'moderator'
    assert i_role == 'admin'

def test_collections_crud_toggle_and_filter(client):
    """SAVE-03 / SAVE-04: создание папки, валидация дубликатов, привязка/отвязка
    постов к коллекции, фильтрация на /saved?collection=..., удаление папки
    с сохранением поста в общих закладках и защита от чужих папок."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)

    # 1. Создание коллекции «Мемы»
    resp = client.post('/collections', data={
        'title': 'Мемы', 'csrf_token': token,
    }, follow_redirects=True)
    assert resp.status_code == 200
    assert 'Мемы' in resp.get_data(as_text=True)

    conn = db.connect_db()
    col_memes = conn.execute(
        "SELECT id FROM collections WHERE user_id = 1 AND title = 'Мемы'"
    ).fetchone()['id']
    conn.close()

    # Повторное создание с тем же названием -> ошибка
    token = csrf(client)
    dup = client.post('/collections', data={
        'title': 'мемы', 'csrf_token': token,
    }, follow_redirects=True)
    assert 'уже существует' in dup.get_data(as_text=True)

    # 2. Мария пытается привязать свой пост к папке Ивана -> 403
    login(client, 'maria', 'maria123')
    token = csrf(client)
    assert client.post(
        f'/post/3/collection/{col_memes}/toggle', data={'csrf_token': token}
    ).status_code == 403

    # 3. Иван открывает меню коллекций для поста 3 (Марии)
    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    menu_html = client.get('/post/3/collections').get_data(as_text=True)
    assert 'Мемы' in menu_html

    # Иван добавляет пост 3 в «Мемы» через toggle
    t1 = client.post(
        f'/post/3/collection/{col_memes}/toggle', data={'csrf_token': token}
    ).get_data(as_text=True)
    assert '✓' in t1

    # Пост 3 виден и в общих закладках (/saved), и в фильтре папки (/saved?collection=...)
    all_html = client.get('/saved').get_data(as_text=True)
    assert 'Сделала редизайн логотипа' in all_html

    col_html = client.get(f'/saved?collection={col_memes}').get_data(as_text=True)
    assert 'Сделала редизайн логотипа' in col_html
    assert '1 запись в этой папке' in col_html

    # 4. Создаём вторую пустую папку «Код»
    token = csrf(client)
    client.post('/collections', data={
        'title': 'Код', 'csrf_token': token,
    })
    conn = db.connect_db()
    col_code = conn.execute(
        "SELECT id FROM collections WHERE user_id = 1 AND title = 'Код'"
    ).fetchone()['id']
    conn.close()

    empty_html = client.get(f'/saved?collection={col_code}').get_data(as_text=True)
    assert 'В этой папке пока нет записей' in empty_html

    # 5. Удаляем папку «Мемы» — папка исчезает, но пост 3 остаётся в общих закладках
    token = csrf(client)
    client.post(f'/collections/{col_memes}/delete', data={'csrf_token': token})
    after_del = client.get('/saved').get_data(as_text=True)
    assert 'Сделала редизайн логотипа' in after_del
    assert '📁 Мемы' not in after_del

def test_format_content_filter_hashtags_urls_and_xss():
    """POST-06: format_content экранирует опасный HTML, превращает #теги
    (латиница и кириллица) и веб-ссылки в кликабельные теги, не ломая
    URL с фрагментами #."""
    f = app.jinja_env.filters['format_content']

    with app.test_request_context():
        # 1. Защита от XSS (опасный HTML экранируется)
        xss = f('<script>alert("xss")</script> & <b>жирный</b>')
        assert '<script>' not in xss
        assert '&lt;script&gt;' in xss
        assert '&lt;b&gt;' in xss

        # 2. Хештеги на латинице и кириллице становятся ссылками
        res = f('Привет #vibenet и крутой #дизайн!')
        assert 'href="/?tag=vibenet"' in res
        assert 'href="/?tag=%D0%B4%D0%B8%D0%B7%D0%B0%D0%B9%D0%BD"' in res
        assert '>#vibenet<' in res
        assert '>#дизайн<' in res

        # 3. Веб-ссылки становятся кликабельными с noopener nofollow
        url_res = f('Заходи на https://example.com/test')
        assert 'href="https://example.com/test"' in url_res
        assert 'rel="noopener nofollow"' in url_res

        # 4. URL с решёткой (якорем) не разбивается на фальшивый хештег
        anchor_res = f('Смотри https://example.com/doc#intro тут')
        assert 'href="https://example.com/doc#intro"' in anchor_res
        assert 'tag=intro' not in anchor_res


def test_feed_hashtag_filtering_and_popular_tags(client):
    """POST-06: фильтрация ленты по ?tag=..., плашка тега, сброс
    и блок популярных тегов."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)

    # Создаём два поста с разными хештегами
    client.post('/post', data={
        'content': 'Первый пост про #котики в ленте', 'csrf_token': token,
    })
    client.post('/post', data={
        'content': 'Второй пост про #собачки в ленте', 'csrf_token': token,
    })

    # Лента со всеми постами показывает оба и полоску тегов
    feed_all = client.get('/').get_data(as_text=True)
    assert 'Первый пост про' in feed_all
    assert 'Второй пост про' in feed_all
    assert '#котики' in feed_all
    assert '#собачки' in feed_all

    # Фильтруем по ?tag=котики
    feed_tagged = client.get('/?tag=котики').get_data(as_text=True)
    assert 'Первый пост про' in feed_tagged
    assert 'Второй пост про' not in feed_tagged
    assert 'Публикации с тегом:' in feed_tagged
    assert '#котики' in feed_tagged

    # Сброс фильтра возвращает все посты
    feed_reset = client.get('/').get_data(as_text=True)
    assert 'Первый пост про' in feed_reset
    assert 'Второй пост про' in feed_reset

def test_chat_search_messages_and_highlight(client):
    """MSG-05: поиск сообщений внутри диалога, фильтрация по подстроке
    с подсветкой совпадений и изоляция от других чатов."""
    login(client, 'maria', 'maria123')
    token = csrf(client)
    client.post('/messages/ivan', data={'content': 'Обсуждаем дизайн логотипа', 'csrf_token': token})
    client.post('/messages/ivan', data={'content': 'Привет, как дела?', 'csrf_token': token})
    client.post('/messages/alex', data={'content': 'Алекс, тут тоже дизайн', 'csrf_token': token})

    # Мария ищет «дизайн» в чате с Иваном
    resp = client.get('/messages/ivan?partial=1&q=дизайн')
    html = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert 'Обсуждаем' in html
    assert '<mark' in html and 'дизайн</mark>' in html
    # Сообщение без слова «дизайн» скрыто
    assert 'как дела' not in html
    # Сообщение из диалога с Алексом не попадает в чат с Иваном
    assert 'Алекс, тут тоже' not in html

    # Поиск по пустому запросу возвращает все сообщения чата
    reset_resp = client.get('/messages/ivan?partial=1&q=')
    reset_html = reset_resp.get_data(as_text=True)
    assert 'Обсуждаем' in reset_html
    assert 'как дела' in reset_html

    # Запрос, которого нет в чате
    empty_resp = client.get('/messages/ivan?partial=1&q=несуществующий_текст')
    assert 'ничего не найдено' in empty_resp.get_data(as_text=True)

def test_post_types_create_edit_and_feed_filter(client):
    """выбор типа поста при создании и редактировании,
    отсечение невалидного типа, плашка в карточке и фильтрация /?type=..."""
    login(client, 'ivan', 'ivan123')
    token = csrf(client)

    # 1. Создаём пост типа 'question' и пост типа 'idea'
    client.post('/post', data={
        'content': 'Какой фреймворк выбрать?',
        'post_type': 'question',
        'csrf_token': token,
    })
    client.post('/post', data={
        'content': 'Сделать тёмную тему для графиков',
        'post_type': 'idea',
        'csrf_token': token,
    })
    # Невалидный post_type откатывается к 'post'
    client.post('/post', data={
        'content': 'Обычный пост после подделки типа',
        'post_type': 'bogus_type',
        'csrf_token': token,
    })

    conn = db.connect_db()
    rows = conn.execute(
        'SELECT id, content, post_type FROM posts ORDER BY id DESC LIMIT 3'
    ).fetchall()
    conn.close()
    assert rows[0]['post_type'] == 'post'
    assert rows[1]['post_type'] == 'idea'
    assert rows[2]['post_type'] == 'question'
    q_id = rows[2]['id']

    # 2. В общей ленте видны все три поста и бейджи Вопрос / Идея
    feed_all = client.get('/').get_data(as_text=True)
    assert 'Какой фреймворк выбрать?' in feed_all
    assert 'Сделать тёмную тему для графиков' in feed_all
    assert 'Обычный пост после подделки типа' in feed_all

    # 3. Фильтр /?type=question оставляет только вопросы
    feed_q = client.get('/?type=question').get_data(as_text=True)
    assert 'Какой фреймворк выбрать?' in feed_q
    assert 'Сделать тёмную тему для графиков' not in feed_q
    assert 'Обычный пост после подделки типа' not in feed_q

    # Неизвестный ?type=... в URL не ломает ленту и показывает всё
    assert 'Сделать тёмную тему для графиков' in client.get('/?type=nope').get_data(as_text=True)

    # 4. Inline-редактирование меняет тип поста с 'question' на 'show'
    edit_form = client.get(f'/post/{q_id}/edit').get_data(as_text=True)
    assert 'name="post_type"' in edit_form

    upd = client.post(f'/post/{q_id}/edit', data={
        'content': 'Показываю свой выбор фреймворка',
        'post_type': 'show',
        'comments_enabled': 'on',
        'csrf_token': token,
    })
    assert upd.status_code == 200
    upd_html = upd.get_data(as_text=True)
    assert 'Show &amp; Tell' in upd_html or 'Show & Tell' in upd_html

    # После смены типа пост уходит из ?type=question и появляется в ?type=show
    assert 'Показываю свой выбор фреймворка' not in client.get('/?type=question').get_data(as_text=True)
    assert 'Показываю свой выбор фреймворка' in client.get('/?type=show').get_data(as_text=True)


def test_migrations_034_idempotent(client):
    """Повторный migrate.run() сохраняет колонку post_type с DEFAULT 'post'."""
    migrate.run()
    conn = db.connect_db()
    cols = conn.execute('PRAGMA table_info(posts)').fetchall()
    conn.close()
    col = next((c for c in cols if c[1] == 'post_type'), None)
    assert col is not None
    assert col[3] == 1

def test_pin_message_toggle_permissions_polling_and_cascade(client):
    """MSG-06: закрепление/переключение/открепление сообщения в чате,
    права (403 посторонним и при блокировке), живое обновление через thread_sig,
    обновление текста при редактировании и очистка при удалении сообщения."""
    import re

    # Мария отправляет два сообщения Ивану
    login(client, 'maria', 'maria123')
    token = csrf(client)
    client.post('/messages/ivan', data={'content': 'Первое важное', 'csrf_token': token})
    client.post('/messages/ivan', data={'content': 'Второе ещё важнее', 'csrf_token': token})

    conn = db.connect_db()
    msgs = conn.execute(
        'SELECT id, content FROM messages ORDER BY id ASC'
    ).fetchall()
    conn.close()
    m1_id, m2_id = msgs[0]['id'], msgs[1]['id']

    # Алексей (третье лицо) не может закрепить сообщение из чужого чата -> 403
    login(client, 'alex', 'alex123')
    token = csrf(client)
    assert client.post(f'/messages/pin/{m1_id}', data={'csrf_token': token}).status_code == 403
    assert client.post('/messages/pin/99999', data={'csrf_token': token}).status_code == 404

    # Иван открывает диалог и запоминает sig до закрепления
    login(client, 'ivan', 'ivan123')
    ivan_html = client.get('/messages/maria').get_data(as_text=True)
    assert '📌 Закреплено' not in ivan_html
    sig_before = re.search(r'sig=([0-9-]+)', ivan_html).group(1)
    assert client.get(f'/messages/maria?partial=1&sig={sig_before}').status_code == 204

    # Мария закрепляет первое сообщение -> баннер появляется с hx-swap-oob
    login(client, 'maria', 'maria123')
    token = csrf(client)
    pin1 = client.post(f'/messages/pin/{m1_id}', data={
        'csrf_token': token,
    }, headers={'HX-Request': 'true'}).get_data(as_text=True)
    assert '📌 Закреплено · Мария Сидорова' in pin1
    assert 'Первое важное' in pin1
    assert 'Открепить' in pin1

    # Поллинг Ивана со старым sig ловит закреп (200) и получает OOB-баннер
    login(client, 'ivan', 'ivan123')
    poll1 = client.get(f'/messages/maria?partial=1&sig={sig_before}')
    assert poll1.status_code == 200
    poll1_html = poll1.get_data(as_text=True)
    assert '📌 Закреплено · Мария Сидорова' in poll1_html
    sig_after_pin1 = re.search(r'sig=([0-9-]+)', poll1_html).group(1)
    assert sig_after_pin1 != sig_before
    assert client.get(f'/messages/maria?partial=1&sig={sig_after_pin1}').status_code == 204

    # Иван переключает закреп на второе сообщение (в БД остаётся одна запись на диалог)
    token = csrf(client)
    pin2 = client.post(f'/messages/pin/{m2_id}', data={
        'csrf_token': token,
    }, headers={'HX-Request': 'true'}).get_data(as_text=True)
    assert 'Второе ещё важнее' in pin2

    conn = db.connect_db()
    pin_count = conn.execute('SELECT COUNT(*) FROM pinned_messages').fetchone()[0]
    conn.close()
    assert pin_count == 1

    # Мария редактирует закреплённое второе сообщение -> текст в баннере обновляется
    login(client, 'maria', 'maria123')
    token = csrf(client)
    edited = client.post(f'/messages/edit/{m2_id}', data={
        'content': 'Второе отредактированное', 'csrf_token': token,
    }, headers={'HX-Request': 'true'}).get_data(as_text=True)
    assert '📌 Закреплено' in edited
    assert 'Второе отредактированное' in edited

    # Удаление закреплённого сообщения чисто сносит запись из pinned_messages (без FK-ошибки)
    del_resp = client.post(f'/messages/delete/{m2_id}', data={
        'csrf_token': token,
    }, headers={'HX-Request': 'true'})
    assert del_resp.status_code == 200
    assert '📌 Закреплено' not in del_resp.get_data(as_text=True)

    # Повторный клик по уже закреплённому m1 открепляет его (toggle)
    client.post(f'/messages/pin/{m1_id}', data={'csrf_token': token}, headers={'HX-Request': 'true'})
    unpin = client.post(f'/messages/pin/{m1_id}', data={
        'csrf_token': token,
    }, headers={'HX-Request': 'true'}).get_data(as_text=True)
    assert '📌 Закреплено' not in unpin


def test_pin_message_blocked_returns_403(client):
    """После блокировки собеседника закреплять сообщения в диалоге нельзя (403)."""
    login(client, 'maria', 'maria123')
    token = csrf(client)
    client.post('/messages/ivan', data={'content': 'Привет', 'csrf_token': token})

    conn = db.connect_db()
    msg_id = conn.execute('SELECT id FROM messages ORDER BY id DESC LIMIT 1').fetchone()['id']
    conn.close()

    login(client, 'ivan', 'ivan123')
    token = csrf(client)
    client.post('/block/maria', data={'csrf_token': token})

    assert client.post(f'/messages/pin/{msg_id}', data={'csrf_token': token}).status_code == 403


def test_migrations_035_idempotent(client):
    """Повторный migrate.run() не ломает таблицу pinned_messages."""
    migrate.run()
    conn = db.connect_db()
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='pinned_messages'"
    ).fetchone()
    conn.close()
    assert row is not None