"""Мессенджер: личные сообщения 1-на-1.

Эндпоинты:
  GET  /messages                  — список диалогов;
  GET  /messages/<username>       — переписка + 204-поллинг (?partial=1&sig=...);
  POST /messages/<username>       — отправка (с reply_to_id);
  GET/POST /messages/edit/<id>   — inline-редактирование своего сообщения (HTMX);
  POST /messages/delete/<id>     — удаление своего сообщения;
  POST /messages/pin/<id>         — закрепить/открепить сообщение в диалоге.

Хелперы _fetch_reactions_map и _like_pattern — из app.helpers.
_thread_sig — из app.filters (он же зарегистрирован как Jinja-фильтр,
но в Python используется напрямую для сравнения с sig из запроса).
"""

from datetime import datetime

from flask import Response, abort, redirect, render_template, request, url_for

from app import app
from app.config import COMMENTS_MAX_LEN
from app.filters import _thread_sig
from app.helpers import _fetch_reactions_map, _like_pattern
from app.security import current_user, is_blocked, privacy_allows
from db import get_db


def _dialog_pair(user_a_id, user_b_id):
    return (min(user_a_id, user_b_id), max(user_a_id, user_b_id))


def _get_pinned_message(conn, user_a_id, user_b_id):
    """Возвращает закреплённое сообщение диалога или None."""
    u_a, u_b = _dialog_pair(user_a_id, user_b_id)
    return conn.execute('''
        SELECT pm.message_id AS id, pm.pinned_by_id, pm.pinned_at,
               m.content, m.sender_id, u.full_name AS sender_full_name
        FROM pinned_messages pm
        JOIN messages m ON m.id = pm.message_id
        JOIN users u ON u.id = m.sender_id
        WHERE pm.user_a_id = ? AND pm.user_b_id = ?
    ''', (u_a, u_b)).fetchone()


def _get_dialogs(conn, user_id):
    """Список всех диалогов пользователя, отсортированный по свежести."""
    return conn.execute('''
        SELECT u.id, u.username, u.full_name, u.avatar_path,
               m.content AS last_content,
               m.sender_id AS last_sender_id,
               m.is_read AS last_is_read,
               m.created_at AS last_at,
               (SELECT COUNT(*) FROM messages m2
                WHERE m2.sender_id = u.id
                  AND m2.receiver_id = ?
                  AND m2.is_read = 0) AS unread_count
        FROM messages m
        JOIN users u
          ON u.id = CASE WHEN m.sender_id = ? THEN m.receiver_id ELSE m.sender_id END
        WHERE m.id IN (
            SELECT MAX(id)
            FROM messages
            WHERE sender_id = ? OR receiver_id = ?
            GROUP BY CASE WHEN sender_id = ? THEN receiver_id ELSE sender_id END
        )
        ORDER BY m.id DESC
    ''', (user_id, user_id, user_id, user_id, user_id)).fetchall()


def _get_thread(conn, user_id, partner_id, search_q=None):
    """Сообщения диалога с подтянутой цитатой (с поддержкой поиска по тексту)."""
    search_sql = ''
    search_params = ()
    if search_q:
        search_sql = "AND ci_lower(m.content) LIKE ? ESCAPE '!' "
        search_params = (_like_pattern(search_q),)

    return conn.execute(f'''
        SELECT m.*,
               u.username, u.full_name,
               r.content AS reply_content,
               ru.full_name AS reply_author
        FROM messages m
        JOIN users u ON m.sender_id = u.id
        LEFT JOIN messages r ON m.reply_to_id = r.id
        LEFT JOIN users ru ON r.sender_id = ru.id
        WHERE ((m.sender_id = ? AND m.receiver_id = ?)
           OR (m.sender_id = ? AND m.receiver_id = ?))
           {search_sql}
        ORDER BY m.id DESC
        LIMIT 100
    ''', (user_id, partner_id, partner_id, user_id, *search_params)).fetchall()


@app.route('/messages')
def messages_inbox():
    """Страница мессенджера со списком диалогов."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    dialogs = _get_dialogs(get_db(), user['id'])
    return render_template('messages.html', dialogs=dialogs, partner=None, thread=[])


@app.route('/messages/<username>', methods=['GET', 'POST'])
def chat(username):
    """Переписка с <username>: отправка (с reply_to_id) + 204-поллинг."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    partner = conn.execute(
        'SELECT * FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not partner:
        abort(404)
    if partner['id'] == user['id']:
        return redirect(url_for('messages_inbox'))

    is_chat_blocked = is_blocked(conn, user['id'], partner['id'])
    # Получатель мог ограничить круг лиц, которые могут писать ему ЛС.
    can_dm = privacy_allows(
        conn, user['id'], partner['id'], partner['privacy_dm'] or 'everyone')

    if request.method == 'POST':
        if is_chat_blocked or not can_dm:
            abort(403)
        content = request.form.get('content', '').strip()
        reply_to_id = request.form.get('reply_to_id', type=int)

        # Проверяем, что цитируемое сообщение принадлежит именно этому диалогу
        if reply_to_id:
            valid_reply = conn.execute('''
                SELECT id FROM messages
                WHERE id = ?
                  AND ((sender_id = ? AND receiver_id = ?)
                    OR (sender_id = ? AND receiver_id = ?))
            ''', (reply_to_id, user['id'], partner['id'], partner['id'], user['id'])).fetchone()
            if not valid_reply:
                reply_to_id = None

        if content and len(content) <= COMMENTS_MAX_LEN:
            conn.execute(
                'INSERT INTO messages (sender_id, receiver_id, content, reply_to_id, is_read, created_at) '
                'VALUES (?, ?, ?, ?, 0, ?)',
                (user['id'], partner['id'], content, reply_to_id,
                 datetime.now().isoformat(timespec='seconds'))
            )
            conn.commit()
        if request.headers.get('HX-Request'):
            thread = _get_thread(conn, user['id'], partner['id'])
            pinned_msg = _get_pinned_message(conn, user['id'], partner['id'])
            msg_reactions = _fetch_reactions_map(
                conn, 'message', [m['id'] for m in thread], user['id']
            )
            return render_template(
                '_messages_thread.html', partner=partner, thread=thread,
                msg_reactions=msg_reactions, pinned_msg=pinned_msg,
                is_chat_blocked=is_chat_blocked, oob_pin=True,
            )
        return redirect(url_for('chat', username=username))

    conn.execute(
        'UPDATE messages SET is_read = 1 '
        'WHERE sender_id = ? AND receiver_id = ? AND is_read = 0',
        (partner['id'], user['id'])
    )
    conn.commit()

    search_q = request.args.get('q', '').strip()
    thread = _get_thread(conn, user['id'], partner['id'], search_q=search_q)
    pinned_msg = _get_pinned_message(conn, user['id'], partner['id'])

    if request.args.get('partial') == '1':
        latest_id = thread[0]['id'] if thread else 0
        current_sig = _thread_sig(thread, pinned_msg['id'] if pinned_msg else 0)
        sig = request.args.get('sig')
        after = request.args.get('after', type=int)

        if sig is not None and sig == current_sig:
            return '', 204
        if sig is None and after is not None and latest_id == after:
            return '', 204
        msg_reactions = _fetch_reactions_map(
            conn, 'message', [m['id'] for m in thread], user['id']
        )
        return render_template(
            '_messages_thread.html', partner=partner, thread=thread,
            msg_reactions=msg_reactions, search_q=search_q,
            pinned_msg=pinned_msg, is_chat_blocked=is_chat_blocked,
            oob_pin=True,
        )

    dialogs = _get_dialogs(conn, user['id'])
    msg_reactions = _fetch_reactions_map(
        conn, 'message', [m['id'] for m in thread], user['id']
    )
    return render_template(
        'messages.html', dialogs=dialogs, partner=partner, thread=thread,
        is_chat_blocked=is_chat_blocked, can_dm=can_dm,
        msg_reactions=msg_reactions, search_q=search_q,
        pinned_msg=pinned_msg,
    )


@app.route('/messages/edit/<int:msg_id>', methods=['GET', 'POST'])
def edit_message(msg_id):
    """Inline-редактирование своего сообщения в диалоге (HTMX)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    msg = conn.execute(
        'SELECT * FROM messages WHERE id = ?', (msg_id,)
    ).fetchone()
    if not msg:
        abort(404)
    if msg['sender_id'] != user['id']:
        abort(403)
    if is_blocked(conn, msg['sender_id'], msg['receiver_id']):
        abort(403)

    if request.method == 'GET':
        if request.args.get('cancel') == '1':
            return render_template('_message_edit.html', msg=msg, cancel=True)
        return render_template('_message_edit.html', msg=msg, error=None)

    content = request.form.get('content', '').strip()
    error = None
    if not content:
        error = 'Сообщение не может быть пустым'
    elif len(content) > COMMENTS_MAX_LEN:
        error = f'Сообщение длиннее {COMMENTS_MAX_LEN} символов'

    partner = conn.execute(
        'SELECT * FROM users WHERE id = ?', (msg['receiver_id'],)
    ).fetchone()

    if error:
        if request.headers.get('HX-Request'):
            resp = Response(render_template(
                '_message_edit.html', msg=msg, content=content, error=error,
            ))
            resp.headers['HX-Retarget'] = f'#msg-body-{msg_id}'
            resp.headers['HX-Reswap'] = 'innerHTML'
            return resp
        return redirect(url_for('chat', username=partner['username']))

    conn.execute(
        'UPDATE messages SET content = ?, edited_at = ? WHERE id = ?',
        (content, datetime.now().isoformat(timespec='seconds'), msg_id),
    )
    conn.commit()

    if request.headers.get('HX-Request'):
        thread = _get_thread(conn, user['id'], partner['id'])
        pinned_msg = _get_pinned_message(conn, user['id'], partner['id'])
        msg_reactions = _fetch_reactions_map(
            conn, 'message', [m['id'] for m in thread], user['id']
        )
        return render_template(
            '_messages_thread.html', partner=partner, thread=thread,
            msg_reactions=msg_reactions, pinned_msg=pinned_msg,
            is_chat_blocked=False, oob_pin=True,
        )
    return redirect(url_for('chat', username=partner['username']))


@app.route('/messages/delete/<int:msg_id>', methods=['POST'])
def delete_message(msg_id):
    """Удаление своего сообщения из диалога (HTMX -> свежий тред)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    msg = conn.execute(
        'SELECT id, sender_id, receiver_id FROM messages WHERE id = ?',
        (msg_id,)
    ).fetchone()
    if not msg:
        abort(404)
    if msg['sender_id'] != user['id']:
        abort(403)

    partner = conn.execute(
        'SELECT * FROM users WHERE id = ?', (msg['receiver_id'],)
    ).fetchone()

    conn.execute('DELETE FROM pinned_messages WHERE message_id = ?', (msg_id,))
    conn.execute(
        'UPDATE messages SET reply_to_id = NULL WHERE reply_to_id = ?', (msg_id,)
    )
    conn.execute('DELETE FROM messages WHERE id = ?', (msg_id,))
    conn.execute(
        "DELETE FROM reactions WHERE target_type = 'message' AND target_id = ?",
        (msg_id,),
    )
    conn.commit()

    if request.headers.get('HX-Request'):
        thread = _get_thread(conn, user['id'], partner['id'])
        pinned_msg = _get_pinned_message(conn, user['id'], partner['id'])
        msg_reactions = _fetch_reactions_map(
            conn, 'message', [m['id'] for m in thread], user['id']
        )
        return render_template(
            '_messages_thread.html', partner=partner, thread=thread,
            msg_reactions=msg_reactions, pinned_msg=pinned_msg,
            is_chat_blocked=is_blocked(conn, user['id'], partner['id']),
            oob_pin=True,
        )
    return redirect(url_for('chat', username=partner['username']))


@app.route('/messages/pin/<int:msg_id>', methods=['POST'])
def pin_message(msg_id):
    """Закрепляет или открепляет сообщение в диалоге 1-на-1 (HTMX / PRG)."""
    user = current_user()
    if not user:
        return redirect(url_for('login'))

    conn = get_db()
    msg = conn.execute(
        'SELECT id, sender_id, receiver_id FROM messages WHERE id = ?',
        (msg_id,),
    ).fetchone()
    if not msg:
        abort(404)
    if user['id'] not in (msg['sender_id'], msg['receiver_id']):
        abort(403)
    if is_blocked(conn, msg['sender_id'], msg['receiver_id']):
        abort(403)

    partner_id = (
        msg['receiver_id'] if msg['sender_id'] == user['id'] else msg['sender_id']
    )
    partner = conn.execute(
        'SELECT * FROM users WHERE id = ?', (partner_id,)
    ).fetchone()
    u_a, u_b = _dialog_pair(user['id'], partner_id)

    existing = conn.execute(
        'SELECT id, message_id FROM pinned_messages '
        'WHERE user_a_id = ? AND user_b_id = ?',
        (u_a, u_b),
    ).fetchone()

    now = datetime.now().isoformat(timespec='seconds')
    if existing and existing['message_id'] == msg_id:
        conn.execute('DELETE FROM pinned_messages WHERE id = ?', (existing['id'],))
    elif existing:
        conn.execute(
            'UPDATE pinned_messages '
            'SET message_id = ?, pinned_by_id = ?, pinned_at = ? '
            'WHERE id = ?',
            (msg_id, user['id'], now, existing['id']),
        )
    else:
        conn.execute(
            'INSERT INTO pinned_messages '
            '(user_a_id, user_b_id, message_id, pinned_by_id, pinned_at) '
            'VALUES (?, ?, ?, ?, ?)',
            (u_a, u_b, msg_id, user['id'], now),
        )
    conn.commit()

    if request.headers.get('HX-Request'):
        thread = _get_thread(conn, user['id'], partner_id)
        pinned_msg = _get_pinned_message(conn, user['id'], partner_id)
        msg_reactions = _fetch_reactions_map(
            conn, 'message', [m['id'] for m in thread], user['id']
        )
        return render_template(
            '_messages_thread.html', partner=partner, thread=thread,
            msg_reactions=msg_reactions, pinned_msg=pinned_msg,
            is_chat_blocked=False, oob_pin=True,
        )
    return redirect(url_for('chat', username=partner['username']))
