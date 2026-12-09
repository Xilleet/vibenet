"""
024: колонка posts.comments_enabled — переключатель «разрешить комментарии».
 INTEGER NOT NULL DEFAULT 1: 1 = комментарии разрешены (текущее
поведение, никто ничего не теряет), 0 = автор выключил новые комментарии.

Существующие комментарии при выключении НЕ удаляются — ветка остаётся
читаемой, просто нет формы ввода и POST /post/<id>/comments сервером
отбивается. Это сознательный выбор: «выключить комментарии» ≠ «стереть
историю обсуждения». Автор может вернуть комментарии обратно.

Enforcement на сервере (app.py post_comments): даже crafted POST без
формы не вставит комментарий — проверка post.comments_enabled перед INSERT.
Чекбокс живёт в _post_form.html (создание) и _post_edit.html (inline-правка)
— то же control surface, что у pin/edit.
"""


def _column_exists(conn, table, column):
    cols = conn.execute(f'PRAGMA table_info({table})').fetchall()
    return any(row[1] == column for row in cols)


def up(conn):
    if not _column_exists(conn, 'posts', 'comments_enabled'):
        conn.execute(
            'ALTER TABLE posts ADD COLUMN comments_enabled '
            "INTEGER NOT NULL DEFAULT 1"
        )
