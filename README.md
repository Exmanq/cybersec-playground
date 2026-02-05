# Cybersec Playground

Простой учебный проект по кибербезопасности: порт-сканер на Python с отчётами CSV/Markdown.

## Возможности
- Быстрый TCP connect-скан с потоками
- Попытка захвата баннеров
- Предустановленный список популярных портов или top1000 (из nmap)
- Генерация отчётов в CSV и Markdown

## Требования
- Python 3.9+

## Установка
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
```
(Зависимости только стандартная библиотека.)

## Использование
```bash
python port_scanner.py 192.0.2.10                # дефолтные популярные порты
python port_scanner.py 192.0.2.10 --ports 80,443,8080 --timeout 0.5
python port_scanner.py example.com --top1000 --workers 400
```
Отчёты складываются в `reports/` (CSV + Markdown). Запускать сканер следует только на цели, которую вам разрешено сканировать.

## Лицензия
MIT
