"""Дружба, блокировки, mute и подача жалоб.

Эндпоинты:
  POST /friend/<username>          — переключатель дружбы (заявка/отмена/удаление);
  POST /friend/<username>/accept    — принять входящую заявку;
  POST /friend/<username>/decline   — отклонить заявку;
  GET  /friends/<username>         — список друзей (+ входящие заявки — владельцу);
  POST /block/<username>          — блокировка/разблокировка (PRG);
  POST /mute/<username>            — скрыть/показать пользователя (PRG);
  GET  /settings/mutes             — список скрытых;
  GET/POST /report                 — подать жалобу (PRG, ?done=1).
"""

from datetime import datetime

from flask import abort, redirect, render_template, request, url_for

from app import app
from app.config import REPORT_REASONS, REPORT_TARGETS
from app.helpers import _notify
from app.security import (
    current_user,
    friendship_state,
    is_blocked,
    is_blocked_by,
    is_muted_by,
    privacy_allows,
)
from db import get_db


def _friend_button_response(target):
    """Общий хвост роутов дружбы: кнопка + живой счётчик друзей через hx-swap-oob."""
    conn = get_db()
    state = friendship_state(
        conn,
        current_user()['id'] if current_user() else 0,
        target['id'],
    )
    friends_count = conn.execute('''
        SELECT COUNT(*) FROM friendships
        WHERE status = 'accepted'
          AND (requester_id = ? OR addressee_id = ?)
    ''', (target['id'], target['id'])).fetchone()[0]
    return render_template(
        '_friend_button.html', f_user=target, f_state=state,
        friends_count=friends_count, oob_friends_count=True,
    )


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
    if is_blocked(conn, user['id'], target['id']):
        abort(403)

    state = friendship_state(conn, user['id'], target['id'])
    if state == 'none':
        conn.execute(
            'INSERT INTO friendships (requester_id, addressee_id, status, created_at) '
            "VALUES (?, ?, 'pending', ?)",
            (user['id'], target['id'],
             datetime.now().isoformat(timespec='seconds'))
        )
        _notify(conn, target['id'], user['id'], 'friend_request')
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
    if is_blocked(conn, user['id'], target['id']):
        abort(403)

    cur = conn.execute(
        "UPDATE friendships SET status = 'accepted' "
        'WHERE requester_id = ? AND addressee_id = ? AND status = ?',
        (target['id'], user['id'], 'pending')
    )
    if cur.rowcount > 0:
        _notify(conn, target['id'], user['id'], 'friend_accept')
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

    # last_seen_at и status — для online-точки и hover-мини-карточки (PROF-13).
    friends = conn.execute('''
        SELECT users.id, users.username, users.full_name, users.avatar_path,
               users.last_seen_at, users.status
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
    # Если владелец скрыл список друзей настройкой
    # приватности — не отдаём его не-друзьям (сам владелец видит всегда).
    viewer_id = me['id'] if me else 0
    friends_hidden = (not is_owner) and not privacy_allows(
        conn, viewer_id, p_user['id'],
        p_user['privacy_friends_list'] or 'everyone')
    if friends_hidden:
        friends = []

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
        incoming=incoming, is_owner=is_owner, friends_hidden=friends_hidden,
    )


@app.route('/block/<username>', methods=['POST'])
def toggle_block(username):
    """Блокировка или разблокировка пользователя (PRG)."""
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

    already_blocked = is_blocked_by(conn, user['id'], target['id'])
    if already_blocked:
        conn.execute(
            'DELETE FROM user_blocks WHERE blocker_id = ? AND blocked_id = ?',
            (user['id'], target['id'])
        )
    else:
        conn.execute(
            'INSERT INTO user_blocks (blocker_id, blocked_id, created_at) VALUES (?, ?, ?)',
            (user['id'], target['id'], datetime.now().isoformat(timespec='seconds'))
        )
        # Разрываем дружбу в обе стороны, если была
        conn.execute('''
            DELETE FROM friendships
            WHERE (requester_id = ? AND addressee_id = ?)
               OR (requester_id = ? AND addressee_id = ?)
        ''', (user['id'], target['id'], target['id'], user['id']))
        # Удаляем входящие/исходящие уведомления между ними
        conn.execute('''
            DELETE FROM notifications
            WHERE (user_id = ? AND actor_id = ?)
               OR (user_id = ? AND actor_id = ?)
        ''', (user['id'], target['id'], target['id'], user['id']))

    conn.commit()
    return redirect(url_for('profile', username=username))


@app.route('/mute/<username>', methods=['POST'])
def toggle_mute(username):
    """Скрыть/показать пользователя. Односторонний toggle.

    Mute ≠ Block: не разрывает дружбу, не мешает переписке, не скрывает
    контент при прямом заходе на профиль. Только убирает посты этого
    пользователя из МОЕЙ ленты (feed all + friends). Если был friend —
    остаётся friend; если потом un-mute — посты снова в ленте."""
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

    if is_muted_by(conn, user['id'], target['id']):
        conn.execute(
            'DELETE FROM user_mutes WHERE muter_id = ? AND muted_id = ?',
            (user['id'], target['id'])
        )
    else:
        conn.execute(
            'INSERT INTO user_mutes (muter_id, muted_id, created_at) '
            'VALUES (?, ?, ?)',
            (user['id'], target['id'],
             datetime.now().isoformat(timespec='seconds'))
        )
    conn.commit()
    return redirect(url_for('profile', username=username))


@app.route('/settings/mutes', methods=['GET'])
def settings_mutes():
    """Список скрытых пользователей с кнопкой «Показать».

    Одностраничный список: кто скрыт, когда, и un-mute. Дружба и блокировки
    тут не учитываются — только mute. Если скрытый пользователь удалён из
    БД (account deletion в будущем), его посты и так не появятся, но строка
    в user_mutes останется; LEFT JOIN + WHERE users.id IS NOT NULL
    отфильтрует такие призраки."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))
    conn = get_db()
    muted = conn.execute('''
        SELECT user_mutes.muted_id, user_mutes.created_at,
               users.username, users.full_name, users.avatar_path
        FROM user_mutes
        LEFT JOIN users ON users.id = user_mutes.muted_id
        WHERE user_mutes.muter_id = ?
          AND users.id IS NOT NULL
        ORDER BY user_mutes.created_at DESC
    ''', (user['id'],)).fetchall()
    return render_template(
        'settings_mutes.html', muted=muted,
        done=request.args.get('done'),
    )


@app.route('/report', methods=['GET', 'POST'])
def report():
    """Жалоба на публикацию/комментарий/профиль.

    GET /report?type=<post|comment|profile>&id=<int> — форма с выбором причины;
    POST — создаёт запись в reports и редиректит (PRG) на ?done=1. Нельзя
    жаловаться на свой контент (403) и на несуществующий объект (404). На один
    объект — одна жалоба от пользователя (UNIQUE-индекс страхует на уровне БД,
    здесь — pre-check с дружележным сообщением). Rate limit: write-группа."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    is_post = request.method == 'POST'
    src = request.form if is_post else request.args
    target_type = src.get('type', '').strip()
    target_id_raw = src.get('id', '').strip()

    if target_type not in REPORT_TARGETS:
        abort(400)
    try:
        target_id = int(target_id_raw)
    except (TypeError, ValueError):
        abort(400)
    if target_id <= 0:
        abort(400)

    conn = get_db()
    # Загружаем объект + его владельца; 404, если не существует.
    if target_type == 'post':
        row = conn.execute(
            'SELECT id, user_id FROM posts WHERE id = ?', (target_id,)
        ).fetchone()
        owner_id = row['user_id'] if row else None
        label = 'публикацию'
    elif target_type == 'comment':
        row = conn.execute(
            'SELECT id, user_id FROM comments WHERE id = ?', (target_id,)
        ).fetchone()
        owner_id = row['user_id'] if row else None
        label = 'комментарий'
    else:  # profile
        row = conn.execute(
            'SELECT id, username, full_name FROM users WHERE id = ?', (target_id,)
        ).fetchone()
        owner_id = row['id'] if row else None
        label = 'пользователя'
    if not row:
        abort(404)
    if owner_id == user['id']:
        abort(403)

    if is_post:
        reason = request.form.get('reason', '').strip()
        if reason not in REPORT_REASONS:
            return render_template(
                'report.html', target_type=target_type, target_id=target_id,
                label=label, reasons=REPORT_REASONS, done=False,
                error='Выберите причину из списка.',
            )
        already = conn.execute(
            'SELECT 1 FROM reports WHERE reporter_id = ? AND target_type = ? '
            'AND target_id = ?',
            (user['id'], target_type, target_id),
        ).fetchone()
        if already:
            return render_template(
                'report.html', target_type=target_type, target_id=target_id,
                label=label, reasons=REPORT_REASONS, done=False,
                error='Вы уже отправляли жалобу на этот объект.',
            )
        conn.execute(
            'INSERT INTO reports (reporter_id, target_type, target_id, reason, '
            'status, created_at) VALUES (?, ?, ?, ?, ?, ?)',
            (user['id'], target_type, target_id, reason, 'open',
             datetime.now().isoformat(timespec='seconds')),
        )
        conn.commit()
        return redirect(url_for('report', type=target_type, id=target_id, done='1'))

    return render_template(
        'report.html', target_type=target_type, target_id=target_id,
        label=label, reasons=REPORT_REASONS,
        done=request.args.get('done') == '1', error=None,
    )
