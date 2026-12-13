"""Модераторская панель: очередь жалоб, журнал действий, скрытое
содержимое и команда (только для admin).

Эндпоинты:
  GET  /moderation                                       — главная страница (tab=reports/log/team);
  POST /moderation/<id>/resolve                          — закрыть как обоснованную ('reviewed');
  POST /moderation/<id>/dismiss                          — отклонить ('dismissed');
  POST /moderation/<id>/hide                              — скрыть объект и закрыть жалобу;
  POST /moderation/content/<type>/<id>/unhide             — восстановить скрытое;
  POST /moderation/roles                                 — назначение/снятие модератора (admin only).
"""

from datetime import datetime

from flask import abort, redirect, render_template, request, url_for

from app import app
from app.security import current_user, is_admin, is_moderator
from db import get_db


def _log_mod_action(conn, actor_id, action, target_type, target_id, details=''):
    """Записывает действие модератора/админа в moderation_actions."""
    conn.execute(
        'INSERT INTO moderation_actions '
        '(actor_id, action, target_type, target_id, details, created_at) '
        'VALUES (?, ?, ?, ?, ?, ?)',
        (actor_id, action, target_type, target_id, details,
         datetime.now().isoformat(timespec='seconds')),
    )


@app.route('/moderation')
def moderation():
    """Панель модерации: жалобы, журнал+скрытое, и команда (только для admin)."""
    user = current_user()
    if not is_moderator(user):
        abort(403)

    conn = get_db()
    tab = request.args.get('tab', 'reports').strip()
    if tab not in ('reports', 'log', 'team'):
        tab = 'reports'
    if tab == 'team' and not is_admin(user):
        abort(403)

    status = request.args.get('status', 'open').strip()
    if status not in ('open', 'reviewed', 'dismissed', 'all'):
        status = 'open'

    reports = []
    if tab == 'reports':
        if status == 'all':
            rows = conn.execute('''
                SELECT r.id, r.target_type, r.target_id, r.reason, r.status,
                       r.created_at, r.resolved_by, r.resolved_at,
                       reporter.username AS reporter_username,
                       reporter.full_name AS reporter_full_name,
                       author.username   AS author_username,
                       author.full_name   AS author_full_name
                FROM reports r
                LEFT JOIN users reporter ON reporter.id = r.reporter_id
                LEFT JOIN users author   ON author.id = r.target_id
                                  AND r.target_type = 'profile'
                ORDER BY CASE r.status WHEN 'open' THEN 0 ELSE 1 END,
                         r.created_at DESC
            ''').fetchall()
        else:
            rows = conn.execute('''
                SELECT r.id, r.target_type, r.target_id, r.reason, r.status,
                       r.created_at, r.resolved_by, r.resolved_at,
                       reporter.username AS reporter_username,
                       reporter.full_name AS reporter_full_name,
                       author.username   AS author_username,
                       author.full_name   AS author_full_name
                FROM reports r
                LEFT JOIN users reporter ON reporter.id = r.reporter_id
                LEFT JOIN users author   ON author.id = r.target_id
                                  AND r.target_type = 'profile'
                WHERE r.status = ?
                ORDER BY r.created_at DESC
            ''', (status,)).fetchall()

        for r in rows:
            target = _describe_report_target(conn, r['target_type'], r['target_id'])
            reports.append({
                'id': r['id'],
                'target_type': r['target_type'],
                'target_id': r['target_id'],
                'reason': r['reason'],
                'status': r['status'],
                'created_at': r['created_at'],
                'resolved_by': r['resolved_by'],
                'resolved_at': r['resolved_at'],
                'reporter_username': r['reporter_username'],
                'reporter_full_name': r['reporter_full_name'],
                'author_username': r['author_username'],
                'author_full_name': r['author_full_name'],
                'target_label': target,
            })

    counts = conn.execute('''
        SELECT
            SUM(CASE WHEN status='open' THEN 1 ELSE 0 END)      AS open,
            SUM(CASE WHEN status='reviewed' THEN 1 ELSE 0 END)  AS reviewed,
            SUM(CASE WHEN status='dismissed' THEN 1 ELSE 0 END) AS dismissed,
            COUNT(*) AS total
        FROM reports
    ''').fetchone()

    actions_log = []
    hidden_posts = []
    hidden_comments = []
    if tab == 'log':
        actions_log = conn.execute('''
            SELECT ma.*, u.username AS actor_username
            FROM moderation_actions ma
            LEFT JOIN users u ON u.id = ma.actor_id
            ORDER BY ma.id DESC
            LIMIT 100
        ''').fetchall()
        hidden_posts = conn.execute('''
            SELECT p.id, p.content, p.created_at, u.username, u.full_name
            FROM posts p
            JOIN users u ON u.id = p.user_id
            WHERE p.is_hidden = 1
            ORDER BY p.id DESC
        ''').fetchall()
        hidden_comments = conn.execute('''
            SELECT c.id, c.post_id, c.content, c.created_at, u.username, u.full_name
            FROM comments c
            JOIN users u ON u.id = c.user_id
            WHERE c.is_hidden = 1
            ORDER BY c.id DESC
        ''').fetchall()

    staff_users = []
    if tab == 'team' and is_admin(user):
        staff_users = conn.execute('''
            SELECT id, username, full_name, role, created_at
            FROM users
            WHERE role IN ('admin', 'moderator')
            ORDER BY CASE role WHEN 'admin' THEN 0 ELSE 1 END, username ASC
        ''').fetchall()

    return render_template(
        'moderation.html',
        tab=tab,
        reports=reports,
        status=status,
        counts=counts,
        actions_log=actions_log,
        hidden_posts=hidden_posts,
        hidden_comments=hidden_comments,
        staff_users=staff_users,
    )


def _describe_report_target(conn, target_type, target_id):
    """Описание объекта жалобы для таблицы в /moderation.

    Возвращает dict с ключами: kind (подпись), text (превью содержимого или
    имя пользователя), href (ссылка на объект в сайте — чтобы модератор
    мог одним кликом посмотреть контекст). Для несуществующего объекта
    (например, пост удалили уже после жалобы) — пометку «удалён», чтобы
    модератор понимал, что разбирать, по сути, нечего → dismiss."""
    if target_type == 'post':
        row = conn.execute(
            'SELECT id, user_id, content FROM posts WHERE id = ?',
            (target_id,),
        ).fetchone()
        if not row:
            return {'kind': 'публикация', 'text': '(удалён)',
                    'href': None}
        text = (row['content'] or '').strip().replace('\n', ' ')
        if len(text) > 120:
            text = text[:120].rstrip() + '…'
        return {'kind': 'публикация', 'text': text,
                'href': url_for('post_detail', post_id=row['id'])}
    if target_type == 'comment':
        row = conn.execute(
            'SELECT id, post_id, user_id, content FROM comments WHERE id = ?',
            (target_id,),
        ).fetchone()
        if not row:
            return {'kind': 'комментарий', 'text': '(удалён)',
                    'href': None}
        text = (row['content'] or '').strip().replace('\n', ' ')
        if len(text) > 120:
            text = text[:120].rstrip() + '…'
        return {'kind': f'комментарий к посту #{row["post_id"]}',
                'text': text,
                'href': url_for('post_detail', post_id=row['post_id'])}
    # profile
    row = conn.execute(
        'SELECT id, username, full_name FROM users WHERE id = ?',
        (target_id,),
    ).fetchone()
    if not row:
        return {'kind': 'профиль', 'text': '(удалён)', 'href': None}
    return {'kind': 'профиль',
            'text': f'{row["full_name"]} (@{row["username"]})',
            'href': url_for('profile', username=row['username'])}


def _close_report(report_id, new_status):
    """Общая логика resolve/dismiss + запись в журнал действий."""
    user = current_user()
    if not is_moderator(user):
        abort(403)

    conn = get_db()
    row = conn.execute(
        'SELECT id, status, target_type, target_id FROM reports WHERE id = ?',
        (report_id,),
    ).fetchone()
    if not row:
        abort(404)
    if row['status'] != 'open':
        return redirect(url_for('moderation', done='already-closed'))

    conn.execute(
        'UPDATE reports SET status = ?, resolved_by = ?, resolved_at = ? '
        'WHERE id = ?',
        (new_status, user['id'],
         datetime.now().isoformat(timespec='seconds'), report_id),
    )
    _log_mod_action(
        conn, user['id'], f'report_{new_status}',
        row['target_type'], row['target_id'], f'жалоба #{report_id}',
    )
    conn.commit()
    return redirect(url_for('moderation', done='closed'))


@app.route('/moderation/<int:report_id>/resolve', methods=['POST'])
def moderation_resolve(report_id):
    return _close_report(report_id, 'reviewed')


@app.route('/moderation/<int:report_id>/dismiss', methods=['POST'])
def moderation_dismiss(report_id):
    return _close_report(report_id, 'dismissed')


@app.route('/moderation/<int:report_id>/hide', methods=['POST'])
def moderation_hide(report_id):
    """Скрыть объект жалобы (пост/комментарий) и закрыть открытые жалобы на него."""
    user = current_user()
    if not is_moderator(user):
        abort(403)

    conn = get_db()
    row = conn.execute(
        'SELECT id, status, target_type, target_id, reason FROM reports WHERE id = ?',
        (report_id,),
    ).fetchone()
    if not row:
        abort(404)
    if row['target_type'] not in ('post', 'comment'):
        abort(400)

    table = 'posts' if row['target_type'] == 'post' else 'comments'
    conn.execute(
        f'UPDATE {table} SET is_hidden = 1 WHERE id = ?', (row['target_id'],)
    )
    now = datetime.now().isoformat(timespec='seconds')
    conn.execute(
        "UPDATE reports SET status = 'reviewed', resolved_by = ?, resolved_at = ? "
        "WHERE target_type = ? AND target_id = ? AND status = 'open'",
        (user['id'], now, row['target_type'], row['target_id']),
    )
    _log_mod_action(
        conn, user['id'], f"hide_{row['target_type']}",
        row['target_type'], row['target_id'],
        f"по жалобе #{report_id} ({row['reason']})",
    )
    conn.commit()
    return redirect(url_for('moderation', done='hidden'))


@app.route('/moderation/content/<target_type>/<int:target_id>/unhide', methods=['POST'])
def moderation_unhide(target_type, target_id):
    """Восстановить ранее скрытый пост или комментарий."""
    user = current_user()
    if not is_moderator(user):
        abort(403)
    if target_type not in ('post', 'comment'):
        abort(400)

    conn = get_db()
    table = 'posts' if target_type == 'post' else 'comments'
    cur = conn.execute(
        f'UPDATE {table} SET is_hidden = 0 WHERE id = ?', (target_id,)
    )
    if cur.rowcount == 0:
        abort(404)

    _log_mod_action(conn, user['id'], f'unhide_{target_type}', target_type, target_id)
    conn.commit()
    return redirect(url_for('moderation', tab='log', done='unhidden'))


@app.route('/moderation/roles', methods=['POST'])
def moderation_roles():
    """Назначение/снятие роли moderator (только root-admin)."""
    user = current_user()
    if not is_admin(user):
        abort(403)

    username = request.form.get('username', '').strip().lower().lstrip('@')
    role = request.form.get('role', '').strip()
    if role not in ('user', 'moderator'):
        abort(400)

    conn = get_db()
    target = conn.execute(
        'SELECT id, username, role FROM users WHERE username = ?', (username,)
    ).fetchone()
    if not target:
        return redirect(url_for('moderation', tab='team', done='not-found'))
    if target['id'] == user['id'] or target['role'] == 'admin':
        return redirect(url_for('moderation', tab='team', done='protected'))

    conn.execute('UPDATE users SET role = ? WHERE id = ?', (role, target['id']))
    _log_mod_action(
        conn, user['id'], 'set_role', 'profile', target['id'],
        f"@{target['username']}: {target['role']} -> {role}",
    )
    conn.commit()
    return redirect(url_for('moderation', tab='team', done='role-updated'))
