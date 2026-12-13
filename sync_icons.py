"""
Разовый генератор templates/_icons.html из коллекции Solar Bold Duotone (480 Design, CC BY 4.0).
Сохраняет SVG локально в Jinja-макрос — при работе сайта внешние запросы не делаются.
"""

import re
import urllib.request

ICONS = {
    # Навигация
    'user': 'user-bold-duotone',
    'feed': 'document-text-bold-duotone',
    'friends': 'users-group-rounded-bold-duotone',
    'notifications': 'bell-bing-bold-duotone',
    'messages': 'chat-round-dots-bold-duotone',
    'saved': 'bookmark-bold-duotone',
    'moderation': 'shield-check-bold-duotone',
    'search': 'magnifer-bold-duotone',
    'sun': 'sun-bold-duotone',
    'moon': 'moon-bold-duotone',

    # Действия и медиа
    'attach': 'paperclip-bold-duotone',
    'photo': 'gallery-bold-duotone',
    'graffiti': 'pallete-2-bold-duotone',
    'poll': 'chart-bold-duotone',
    'folder': 'folder-bold-duotone',
    'camera': 'camera-bold-duotone',
    'edit': 'pen-new-square-bold-duotone',
    'delete': 'trash-bin-trash-bold-duotone',
    'heart': 'heart-bold-duotone',
    'pin': 'pin-bold-duotone',

    # Типы публикаций (POST-03)
    'question': 'question-circle-bold-duotone',
    'idea': 'lightbulb-bolt-bold-duotone',
    'recommendation': 'star-bold-duotone',
    'announcement': 'volume-loud-bold-duotone',
    'show': 'rocket-2-bold-duotone',
}


def fetch_icon_inner(iconify_name):
    hosts = ('api.iconify.design', 'api.simplesvg.com', 'api.unisvg.com')
    last_err = None
    svg = None
    for host in hosts:
        url = f'https://{host}/solar/{iconify_name}.svg'
        req = urllib.request.Request(url, headers={'User-Agent': 'VibeNet-IconSync/1.0'})
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                svg = resp.read().decode('utf-8').strip()
                break
        except Exception as exc:
            last_err = exc
    if svg is None:
        raise last_err
    vb_match = re.search(r'viewBox="([^"]+)"', svg)
    view_box = vb_match.group(1) if vb_match else '0 0 24 24'
    inner = re.sub(r'^<svg[^>]*>|</svg>$', '', svg).strip()
    return view_box, inner


def main():
    lines = [
        '{# Автогенерируемый файл (sync_icons.py). Solar Icons by 480 Design (CC BY 4.0) #}',
        '{% macro icon(name, cls="w-5 h-5", brand=False, hover=True) %}',
    ]
    for i, (short_name, iconify_name) in enumerate(ICONS.items()):
        print(f'Загрузка {iconify_name}...')
        vb, inner = fetch_icon_inner(iconify_name)
        cond = 'if' if i == 0 else 'elif'
        lines.append(f'{{% {cond} name == "{short_name}" %}}')
        lines.append(
            f'<svg viewBox="{vb}" class="{{{{ cls }}}} shrink-0 '
            f'{{{{ \'icon-brand\' if brand else \'icon-duotone\' }}}} '
            f'{{{{ \'icon-hover\' if hover else \'\' }}}}" aria-hidden="true">'
            f'{inner}</svg>'
        )
    lines.append('{% endif %}')
    lines.append('{% endmacro %}')

    with open('templates/_icons.html', 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines) + '\n')
    print('Готово: templates/_icons.html обновлён.')


if __name__ == '__main__':
    main()