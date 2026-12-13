"""Удобная точка входа для локального запуска VibeNet.

Заменила `python app.py` после разбиения app.py на пакет app/. Делает то
же самое: парсит --port / --admin / --moderator, прогоняет миграции,
настраивает логирование, запускает Flask. Реальная логика — в
app/__main__.py; этот файл — просто тонкая обёртка.

Запуск:
  python run.py
  python run.py --port 8000
  python run.py --admin
  python run.py --moderator ivan
"""

from app.__main__ import main

if __name__ == '__main__':
    main()
